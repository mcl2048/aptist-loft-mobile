package hyrakennw

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"time"
)

const h2CandidateDelay = 250 * time.Millisecond

var errEdgeHandshakeBlocked = errors.New("N(W): UDP blocked during edge HTTP/3 handshake")

// quic-go wraps a packet reader failure together with net.ErrClosed. Only
// that closure bookkeeping may accompany the parent's terminal evidence.
func edgeBlockageOnly(err error) bool {
	if err == nil || err == errEdgeUDPBlocked {
		return err != nil
	}
	if group, ok := err.(interface{ Unwrap() []error }); ok {
		blocked := false
		for _, child := range group.Unwrap() {
			if child == net.ErrClosed {
				continue
			}
			if !edgeBlockageOnly(child) {
				return false
			}
			blocked = true
		}
		return blocked
	}
	return edgeBlockageOnly(errors.Unwrap(err))
}

// Only this sentinel from the QUIC dial phase permits a downgrade. A joined
// certificate, policy, cancellation or HTTP error vetoes the entire fallback.
func allEdgeAttemptsBlocked(err error) bool {
	if group, ok := err.(interface{ Unwrap() []error }); ok {
		children := group.Unwrap()
		for _, child := range children {
			if !allEdgeAttemptsBlocked(child) {
				return false
			}
		}
		return len(children) != 0
	}
	return err == errEdgeHandshakeBlocked
}

func (client *Client) edgeSweepBudget() time.Duration {
	// Even without a spare hedge permit, each of at most eight hints and
	// the managed hostname can complete a first-flight silence probe.
	return handshakeTimeout + time.Duration(len(client.cfg.ServerAddresses))*edgeFirstReplyTimeout
}

func normalizeHTTP2Addresses(addresses []string, enabled bool) ([]string, error) {
	if len(addresses) == 0 {
		return nil, nil
	}
	if !enabled || len(addresses) > 8 {
		return nil, errors.New("N(W): invalid HTTP/2 candidate count")
	}
	result := make([]string, 0, len(addresses))
	for _, value := range addresses {
		address, err := netip.ParseAddr(value)
		if err != nil || address.Zone() != "" || address.IsUnspecified() || address.IsMulticast() {
			return nil, errors.New("N(W): invalid HTTP/2 candidate address")
		}
		value = address.Unmap().String()
		duplicate := false
		for _, previous := range result {
			duplicate = duplicate || previous == value
		}
		if !duplicate {
			result = append(result, value)
		}
	}
	return result, nil
}

// A TCP accept alone is not CDN readiness. Race at most two complete verified
// carriers using the parent's approved addresses, in the original setup clock.
// The extra socket owns an existing physical permit. No permit means no hedge;
// an actual failure can still move sequentially to the next approved address.
func (client *Client) dialHTTP2(caller context.Context) (net.Conn, error) {
	if err := caller.Err(); err != nil {
		return nil, err
	}
	if client.ctx.Err() != nil {
		return nil, net.ErrClosed
	}
	edge := client.cfg.HTTP2.EdgeHTTP3
	target := edgeTargetFromContext(caller)
	if edge && client.cfg.DialEdgeHTTP2 != nil && client.cfg.MobileReserve != nil {
		client.mu.Lock()
		prepared := client.prepared
		client.mu.Unlock()
		if prepared != nil {
			if carrier, ok := prepared.raw.(*h2Conn); ok && carrier.edge == nil {
				return client.dialSplitCandidates(caller, false, handshakeTimeout)
			}
		}
	} else if edge && client.cfg.DialEdgeHTTP2 != nil {
		preferH2 := client.edgeQuality.preferH2(target, time.Now())
		if preferH2 && client.edgeQuality.claimH3SetupTrial(target, time.Now()) {
			preferH2 = false
		} else if !preferH2 {
			preferH2 = client.edgeQuality.claimH2Trial(target, time.Now())
		}
		if preferH2 {
			// This is a new, separately authorized H2 carrier. No accepted
			// stream or uncertain POST is moved or replayed between protocols.
			return client.dialSplitCandidates(caller, false, handshakeTimeout)
		}
	}
	budget := handshakeTimeout
	if edge && client.cfg.DialEdgeHTTP2 != nil {
		budget = client.edgeSweepBudget()
	}
	started := time.Now()
	conn, err := client.dialSplitCandidates(caller, edge, budget)
	if conn == nil && edge && client.cfg.EdgeHTTP3CandidateRetry && allEdgeAttemptsBlocked(err) && caller.Err() == nil {
		// A hostname-backed bridge may have selected the first fresh DNS
		// address successfully at UDP level while that edge stays silent at
		// QUIC level. Give the bridge one new carrier attempt to select the
		// next bounded candidate before permitting H2 fallback. The retry is
		// still governed by the caller's deadline and never replays a stream.
		// The parent's three-second silence clock starts only after its UDP
		// Initial was written. Keep the complete bounded setup budget here;
		// making it three seconds would expire during setup/probing and veto
		// a genuine blockage with an unrelated context deadline error.
		if candidate, retryErr := client.dialSplitCandidates(caller, true, budget); retryErr == nil {
			return candidate, nil
		} else {
			err = errors.Join(err, retryErr)
		}
	}
	if !edge || client.cfg.DialEdgeHTTP2 == nil || !allEdgeAttemptsBlocked(err) || caller.Err() != nil || client.ctx.Err() != nil {
		return conn, err
	}
	logPhase(client.cfg.HydraScope, "edge_h2_fallback", started, err, 0)
	conn, h2Err := client.dialSplitCandidates(caller, false, handshakeTimeout)
	if h2Err != nil {
		return nil, errors.Join(err, h2Err)
	}
	return conn, nil
}

func (client *Client) dialSplitCandidates(caller context.Context, edge bool, budget time.Duration) (net.Conn, error) {
	setup, cancelSetup := context.WithTimeout(caller, budget)
	defer cancelSetup()
	stopParent := context.AfterFunc(client.ctx, cancelSetup)
	defer stopParent()
	addresses := client.cfg.ServerAddresses
	if len(addresses) == 0 {
		return client.dialHTTP2Attempt(setup, client.cfg.Server, edge)
	}
	host, port, _ := net.SplitHostPort(client.cfg.Server)
	_, literalErr := netip.ParseAddr(host)
	hasHostname := literalErr != nil
	preferHostname := hasHostname && client.h2HostnameFirst.Load()
	endpoints := make([]string, 0, len(addresses)+1)
	if preferHostname {
		endpoints = append(endpoints, client.cfg.Server)
	}
	for _, address := range addresses {
		endpoints = append(endpoints, net.JoinHostPort(address, port))
	}
	if edge && !hasHostname && !slices.Contains(endpoints, client.cfg.Server) {
		endpoints = append(endpoints, client.cfg.Server)
	}
	if edge {
		client.edgeQuality.orderH3(endpoints, edgeTargetFromContext(caller), time.Now())
	}
	conn, err := client.dialHTTP2Candidates(setup, endpoints, edge)
	if err == nil || !hasHostname || caller.Err() != nil || client.ctx.Err() != nil {
		return conn, err
	}
	// The immutable hints can outlive a DNS rotation. Prefer the original,
	// already-authorized hostname next time, retaining hints as hedges rather
	// than declaring unattempted addresses invalid. Caller cancellation does
	// not change this preference. A new Client starts with its fresh snapshot.
	client.h2HostnameFirst.Store(true)
	if setup.Err() != nil {
		return nil, setup.Err()
	}
	if preferHostname {
		return nil, err
	}
	// The candidate helper has canceled/joined all workers and returned its
	// extra permit. The same setup clock and base permit own this final attempt;
	// managed dialers resolve the hostname in the original parent policy path.
	conn, refreshErr := client.dialHTTP2Attempt(setup, client.cfg.Server, edge)
	if refreshErr != nil {
		return nil, errors.Join(err, refreshErr)
	}
	return conn, nil
}

func (client *Client) dialHTTP2Candidates(setup context.Context, endpoints []string, edge bool) (net.Conn, error) {
	if len(endpoints) == 1 {
		return client.dialHTTP2Attempt(setup, endpoints[0], edge)
	}
	type result struct {
		conn net.Conn
		err  error
	}
	results := make(chan result, len(endpoints))
	attempts, cancelAttempts := context.WithCancel(setup)
	defer cancelAttempts()
	next, active := 0, 0
	extraPermit := false
	defer func() {
		if extraPermit {
			releasePhysicalSlot()
		}
	}()
	launch := func() {
		endpoint := endpoints[next]
		next++
		active++
		go func() {
			conn, err := client.dialHTTP2Attempt(attempts, endpoint, edge)
			results <- result{conn, err}
		}()
	}
	launch()
	timer := time.NewTimer(h2CandidateDelay)
	defer timer.Stop()
	var failures []error
	var selected net.Conn
	for active != 0 && selected == nil {
		select {
		case candidate := <-results:
			active--
			if candidate.err == nil && candidate.conn != nil {
				selected = candidate.conn
				break
			}
			if candidate.conn != nil {
				_ = candidate.conn.Close()
			}
			failures = append(failures, candidate.err)
			if next < len(endpoints) && setup.Err() == nil && (active == 0 || extraPermit) {
				launch()
			}
		case <-timer.C:
			if next < len(endpoints) && active == 1 {
				select {
				case physicalSlots <- struct{}{}:
					extraPermit = true
					launch()
				default:
					// Optional work cannot wait for or increase physical capacity.
				}
			}
		case <-setup.Done():
			cancelAttempts()
			// All workers below are joined, including failed or late READYs.
			goto joined
		}
	}
joined:
	cancelAttempts()
	for active != 0 {
		candidate := <-results
		active--
		// READY has detached its setup cancellation. Explicitly close each
		// unselected result before releasing the extra socket's permit.
		if candidate.conn != nil {
			_ = candidate.conn.Close()
		}
		failures = append(failures, candidate.err)
	}
	if err := setup.Err(); err != nil {
		if selected != nil {
			_ = selected.Close()
		}
		return nil, err
	}
	if selected != nil {
		return selected, nil
	}
	return nil, errors.Join(failures...)
}
