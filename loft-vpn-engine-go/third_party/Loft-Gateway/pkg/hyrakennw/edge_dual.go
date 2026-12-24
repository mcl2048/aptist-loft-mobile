package hyrakennw

import (
	"context"
	"errors"
	"net"
	"time"
)

type splitRoute uint8

const (
	splitH3 splitRoute = iota
	splitH2
	splitAuto // Existing policy, including the strict H3 blockage check.
)

// Plan an OPEN while holding client.mu. A dedicated carrier counts towards
// its route but cannot be shared. Draining carriers keep their permits and
// existing streams, but no longer represent a working route.
type edgeRoutePreference struct {
	target  uint64
	forced  bool
	route   splitRoute
	recover bool
}

func (client *Client) planDualLocked(now time.Time, failed [splitAuto]error, preferences ...edgeRoutePreference) (best, retired *physical, route splitRoute, wake time.Time) {
	var preference edgeRoutePreference
	if len(preferences) != 0 {
		preference = preferences[0]
	}
	peerRank := func(peer *physical) int {
		carrier := peer.raw.(*h2Conn)
		path := splitH2
		if carrier.edge != nil {
			path = splitH3
		}
		if preference.forced {
			if path == preference.route {
				return 0
			}
			return 2
		}
		return client.edgePeerRank(peer, preference.target, now)
	}
	var count [splitAuto]int
	var idleH2 *physical
	draining := false
	for peer := range client.peers {
		carrier := peer.raw.(*h2Conn)
		active := peer.active.Load()
		if peer.retiring.Load() {
			continue // Its original permit remains charged until onClose.
		}
		if peer.ctx.Err() != nil || peer.mux.IsClosed() || !carrier.canReuseHTTP2() {
			if active == 0 {
				return nil, peer, splitAuto, time.Time{}
			}
			draining = true
			continue
		}
		path := splitH2
		if carrier.edge != nil {
			path = splitH3
		}
		count[path]++
		if !preference.forced && path == splitH3 && active == 0 && carrier.observation != nil &&
			client.edgeQuality.endpointPenalty(carrier.observation.endpoint, preference.target, now) != 0 {
			return nil, peer, splitAuto, time.Time{} // An idle poor endpoint must not pin a healthy endpoint out of the pool.
		}
		if path == splitH2 && active == 0 {
			idleH2 = peer
		}
		if preference.forced && preference.route == splitH2 && path == splitH3 && active == 0 {
			return nil, peer, splitAuto, time.Time{} // Free only an idle degraded owner; never migrate a tail.
		}
		if peer.reusable && active < maxStreams {
			if best == nil || peerRank(peer) < peerRank(best) || peerRank(peer) == peerRank(best) && active < best.active.Load() {
				best = peer
				continue
			}
			// A cold dual start prefers the H3 carrier when both paths are
			// equally ready. Once H3 owns a stream, the next OPEN naturally
			// selects the idle H2 sibling and preserves path diversity.
			bestCarrier := best.raw.(*h2Conn)
			if peerRank(peer) == peerRank(best) && active == best.active.Load() && carrier.edge != nil && bestCarrier.edge == nil {
				best = peer
			}
		}
	}

	route = splitAuto
	occupied := len(client.peers)
	hold := splitAuto
	for path, started := range client.dualDialing {
		if !started.IsZero() {
			occupied++
			// Give a cold burst a short opportunity to use the first path.
			// A stalled handshake cannot hold up the healthy sibling
			// indefinitely, but it also must not make both paths race before
			// the existing hedge delay has elapsed.
			if count[path] == 0 && (now.Before(started.Add(h2CandidateDelay)) ||
				(!client.cfg.ElasticMux && splitRoute(path) == splitH3 && client.dualDedicated[path])) {
				readyH2 := preference.forced && preference.route == splitH2 && best != nil && best.raw.(*h2Conn).edge == nil
				if !preference.recover && !readyH2 && now.Before(started.Add(h2CandidateDelay)) && (wake.IsZero() || started.Add(h2CandidateDelay).Before(wake)) {
					wake = started.Add(h2CandidateDelay)
				}
				if best == nil {
					hold = splitRoute(path)
				}
			}
		}
	}
	limit := max(2, client.cfg.Connections)
	if preference.recover && count[splitH3] == 0 && client.dualDialing[splitH3].IsZero() && occupied >= limit && idleH2 != nil {
		return nil, idleH2, splitAuto, time.Time{} // Free capacity without touching an active H2 tail.
	}
	// Keep authenticated tails charged to their permits. With no reusable
	// capacity and a draining tail, allow one replacement above the node cap;
	// repeated GOAWAY cannot accumulate another replacement until a tail exits.
	if !dualCapacityAvailable(occupied, limit, best != nil, draining) {
		return
	}
	retry := [splitAuto]time.Time{splitH3: client.edgeBlockedUntil, splitH2: client.h2Retry}
	for _, path := range []splitRoute{splitH3, splitH2} {
		if preference.forced && path != preference.route && failed[preference.route] == nil && (!preference.recover || path != splitH3) {
			continue
		}
		if failed[path] != nil || !client.dualDialing[path].IsZero() {
			continue
		}
		if hold != splitAuto && path != hold {
			continue
		}
		if now.Before(retry[path]) {
			if best == nil && (wake.IsZero() || retry[path].Before(wake)) {
				wake = retry[path]
			}
			continue
		}
		// Leave room to recover a missing sibling during its cooldown.
		if best != nil && count[path] > 0 {
			if occupied > len(client.peers) || count[splitH3] == 0 || count[splitH2] == 0 || best.active.Load()+1 < peerHTTP2SoftStreams(best) {
				continue
			}
		}
		if route == splitAuto || count[path] < count[route] {
			route = path
		}
	}
	return
}

// Both the planner and a caller's delayed hedge charge established carriers
// and pending setups. Only a draining tail permits one temporary overlap.
func dualCapacityAvailable(occupied, limit int, reusable, draining bool) bool {
	return occupied < limit || !reusable && draining && occupied < limit+1
}

func (client *Client) acquireDualHTTP2(ctx context.Context) (*physical, error) {
	var failed [splitAuto]error // Try each route at most once before logical OPEN.
	recoveryClaimed := false
	preference := edgeRoutePreference{target: edgeTargetFromContext(ctx)}
	if client.edgeQuality.preferH2(preference.target, time.Now()) {
		preference.forced, preference.route = true, splitH2
		preference.recover = client.edgeQuality.recoveryDue(preference.target, time.Now())
	}
	client.mu.Lock()
	coldStart := len(client.peers) == 0
	client.mu.Unlock()
	for {
		client.mu.Lock()
		if client.closed {
			client.mu.Unlock()
			return nil, net.ErrClosed
		}
		if err := ctx.Err(); err != nil {
			client.mu.Unlock()
			return nil, err
		}
		now := time.Now()
		readyH3 := client.readyHTTP3Locked()
		if recoveryClaimed && preference.route == splitH3 && readyH3 == nil && client.dualDialing[splitH3].IsZero() {
			preference.route, preference.recover = splitH2, false // A failed trial cannot become an unlimited warmup loop.
		}
		if preference.recover && preference.route == splitH2 {
			preference.recover = client.edgeQuality.recoveryDue(preference.target, now)
			if readyH3 != nil && client.edgeQuality.claimH3Recovery(preference.target, now) {
				preference.route, preference.recover, recoveryClaimed = splitH3, false, true
			}
			if preference.recover {
				preference.recover = client.edgeQuality.warmDue(preference.target, now)
			}
		}
		best, retired, route, wake := client.planDualLocked(now, failed, preference)
		if retired != nil {
			client.retireIdleLocked(retired)
			client.mu.Unlock()
			continue
		}
		changed := client.changed
		if route != splitAuto && best != nil && !coldStart {
			// Grow outside the caller's deadline, but only with an immediate
			// permit. Close cancels and joins warmups through the client root.
			select {
			case physicalSlots <- struct{}{}:
				if preference.recover && route == splitH3 && !client.edgeQuality.claimH3Warm(preference.target, now) {
					releasePhysicalSlot()
					preference.recover = false
					client.mu.Unlock()
					continue
				}
				client.dualDialing[route] = now
				client.signalLocked()
				client.wg.Add(1)
				client.mu.Unlock()
				go client.warmDual(route, now, preference.target)
				continue
			default:
			}
		}
		if route != splitAuto && best == nil {
			client.mu.Unlock()
			select {
			case physicalSlots <- struct{}{}:
			case <-changed:
				continue
			case <-ctx.Done():
				return nil, ctx.Err()
			}
			client.mu.Lock()
			if changed != client.changed || ctx.Err() != nil {
				client.mu.Unlock()
				releasePhysicalSlot()
				continue
			}
			if client.closed || ctx.Err() != nil {
				client.mu.Unlock()
				releasePhysicalSlot()
				if err := ctx.Err(); err != nil {
					return nil, err
				}
				return nil, net.ErrClosed
			}
			if preference.recover && route == splitH3 {
				if !client.edgeQuality.claimH3SetupTrial(preference.target, time.Now()) {
					releasePhysicalSlot()
					preference.recover = false
					client.mu.Unlock()
					continue
				}
				preference.route, preference.recover, recoveryClaimed = splitH3, false, true
			}
			if coldStart && !client.cfg.ElasticMux && route == splitH3 {
				ready := make(chan dualConnectResult)
				cancel := client.startDualAttemptLocked(ctx, route, now, ready)
				client.signalLocked()
				client.mu.Unlock()
				return client.raceColdDedicated(ctx, ready, cancel)
			}
			client.dualDialing[route] = now
			client.signalLocked()
			if client.cfg.ElasticMux {
				client.wg.Add(1)
			}
			client.mu.Unlock()
			if !client.cfg.ElasticMux {
				peer, err := client.connectCarrierWithSlot(ctx, now, route)
				client.finishDualDial(ctx, route, err)
				if err == nil {
					return peer, nil
				}
				failed[route] = err
				continue
			}
			// Keep both route attempts outside the caller's OPEN goroutine.
			// The caller can take the first verified carrier that completes,
			// while a silent H3 setup leaves the existing 250 ms hedge for H2.
			go client.warmDual(route, now, preference.target)
			continue
		}
		// A short caller must retain time for its own OPEN over the ready path.
		if deadline, ok := ctx.Deadline(); ok && best != nil && deadline.Sub(now) <= h2CandidateDelay {
			wake = time.Time{}
		}
		if best != nil && wake.IsZero() {
			best.active.Add(1)
			client.mu.Unlock()
			return best, nil
		}
		pending := !client.dualDialing[splitH3].IsZero() || !client.dualDialing[splitH2].IsZero()
		client.mu.Unlock()
		if !pending && wake.IsZero() && (failed[splitH3] != nil || failed[splitH2] != nil) {
			return nil, errors.Join(failed[:]...)
		}
		var timeout <-chan time.Time
		if !wake.IsZero() {
			timeout = time.After(time.Until(wake))
		}
		select {
		case <-changed:
		case <-timeout:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

// Client.mu protects logical reservations and retirement while taking this
// snapshot. Network draining remains an independent, rechecked condition.
func (client *Client) readyHTTP3Locked() *physical {
	for peer := range client.peers {
		if carrier, ok := peer.raw.(*h2Conn); ok && carrier.edge != nil && peer.reusable && !peer.retiring.Load() &&
			peer.active.Load() < maxStreams && peer.ctx.Err() == nil && !peer.mux.IsClosed() && carrier.canReuseHTTP2() {
			return peer
		}
	}
	return nil
}

func (client *Client) warmDual(route splitRoute, started time.Time, target ...uint64) {
	defer client.wg.Done()
	ctx, cancel := context.WithTimeout(client.ctx, client.edgeSweepBudget()+handshakeTimeout)
	defer cancel()
	if len(target) != 0 && target[0] != 0 {
		ctx = context.WithValue(ctx, edgeTargetContextKey{}, target[0])
	}
	peer, err := client.connectCarrierWithSlot(ctx, started, route)
	if err == nil {
		// Drop the setup reservation before waking OPENs so the new
		// carrier is scored with its real stream count.
		peer.release()
	}
	client.finishDualDial(ctx, route, err)
}

// startDualAttemptLocked transfers one physical permit to a caller-scoped
// setup worker. The unbuffered result hands a dedicated carrier to exactly
// one OPEN owner and lets cancellation reclaim any losing candidate.
func (client *Client) startDualAttemptLocked(parent context.Context, route splitRoute, started time.Time, ready chan dualConnectResult) context.CancelFunc {
	ctx, cancel := context.WithCancel(parent)
	stopRoot := context.AfterFunc(client.ctx, cancel)
	client.dualDialing[route], client.dualDedicated[route] = started, true
	client.wg.Add(1)
	go func() {
		defer client.wg.Done()
		defer cancel()
		defer stopRoot()
		peer, err := client.connectCarrierWithSlot(ctx, started, route)
		result := dualConnectResult{peer: peer, err: err}
		select {
		case ready <- result:
		case <-ctx.Done():
			if peer != nil {
				peer.close()
			}
		}
		client.finishDualDial(ctx, route, err)
	}()
	return cancel
}

func (client *Client) raceColdDedicated(ctx context.Context, h3Ready <-chan dualConnectResult, h3Cancel context.CancelFunc) (*physical, error) {
	var h2Ready <-chan dualConnectResult
	var h2Cancel context.CancelFunc
	var h3Err, h2Err error
	h2WaitingForSlot := false
	var h2RouteChanged <-chan struct{}
	timer := time.NewTimer(h2CandidateDelay)
	defer timer.Stop()
	launchH2 := func() {
		client.mu.Lock()
		if client.closed || ctx.Err() != nil {
			client.mu.Unlock()
			releasePhysicalSlot()
			return
		}
		occupied := len(client.peers)
		draining := false
		for peer := range client.peers {
			if peer.active.Load() != 0 && (peer.ctx.Err() != nil || peer.mux.IsClosed() || !peer.raw.(*h2Conn).canReuseHTTP2()) {
				draining = true
			}
		}
		for _, started := range client.dualDialing {
			if !started.IsZero() {
				occupied++
			}
		}
		if !client.dualDialing[splitH2].IsZero() || !dualCapacityAvailable(occupied, max(2, client.cfg.Connections), false, draining) {
			// A sibling caller retains its result and cancellation authority.
			// Subscribe under mu so its completion cannot race this wait, then
			// retry our own H2 setup only after route/node capacity changes.
			h2RouteChanged = client.changed
			// GOAWAY may change carrier reuse without a client notification.
			// Reuse the bounded hedge timer while waiting for route capacity;
			// there is no polling once our one H2 setup actually starts.
			timer.Reset(h2CandidateDelay)
			client.mu.Unlock()
			releasePhysicalSlot()
			return
		}
		started := time.Now()
		ready := make(chan dualConnectResult)
		h2Ready = ready
		h2Cancel = client.startDualAttemptLocked(ctx, splitH2, started, ready)
		timer.Stop()
		client.signalLocked()
		client.mu.Unlock()
	}
	startH2 := func() {
		if h2Err != nil || h2Ready != nil || h2WaitingForSlot || h2RouteChanged != nil {
			return
		}
		select {
		case physicalSlots <- struct{}{}:
			launchH2()
		default:
			h2WaitingForSlot = true
		}
	}
	cancelAttempt := func(cancel context.CancelFunc) {
		if cancel != nil {
			cancel()
		}
	}
	for {
		var availablePhysicalSlot chan<- struct{}
		if h2WaitingForSlot {
			availablePhysicalSlot = physicalSlots
		}
		select {
		case <-h2RouteChanged:
			h2RouteChanged = nil
			startH2()
		case availablePhysicalSlot <- struct{}{}:
			h2WaitingForSlot = false
			launchH2()
		case result := <-h3Ready:
			h3Ready = nil
			if result.err == nil {
				cancelAttempt(h2Cancel)
				return result.peer, nil
			}
			h3Err = result.err
			startH2()
		case result := <-h2Ready:
			h2Ready = nil
			if result.err == nil {
				cancelAttempt(h3Cancel)
				return result.peer, nil
			}
			h2Err = result.err
			if h3Err != nil {
				return nil, errors.Join(h3Err, h2Err)
			}
		case <-timer.C:
			h2RouteChanged = nil
			startH2()
		case <-ctx.Done():
			cancelAttempt(h3Cancel)
			cancelAttempt(h2Cancel)
			return nil, ctx.Err()
		case <-client.ctx.Done():
			cancelAttempt(h3Cancel)
			cancelAttempt(h2Cancel)
			return nil, net.ErrClosed
		}
		if h3Err != nil && h2Err != nil {
			return nil, errors.Join(h3Err, h2Err)
		}
	}
}

func (client *Client) finishDualDial(ctx context.Context, route splitRoute, err error) {
	client.mu.Lock()
	client.dualDialing[route], client.dualDedicated[route] = time.Time{}, false
	if !errors.Is(ctx.Err(), context.Canceled) && client.ctx.Err() == nil {
		// An internally timed-out warmup is a failed route, not permission
		// to redial on every OPEN. Explicit cancellation never changes policy.
		var retry time.Time
		if err != nil {
			retry = time.Now().Add(time.Second)
		}
		if route == splitH2 {
			client.h2Retry = retry
		} else {
			if allEdgeAttemptsBlocked(err) {
				retry = time.Now().Add(edgeFirstReplyTimeout)
			}
			client.edgeBlockedUntil = retry
		}
	}
	client.signalLocked()
	client.mu.Unlock()
}
