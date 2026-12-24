package hyrakennw

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"slices"
	"sync"
	"time"
)

const (
	bondSetupTimeout   = (3*bondPaths + 1) * handshakeTimeout
	bondAttachSize     = 68
	bondJoinReplySize  = 35
	bondTombstoneLimit = 1024
	bondTombstoneTTL   = 2 * bondSetupTimeout
)

type bondDialKey struct{}
type bondDial struct {
	path   *physical
	target string
	open   []byte
	sentAt time.Time
}
type serverBond struct {
	conn            *bondConn
	stream          *Stream
	network, target string
	join            [32]byte
	paths           [bondPaths]*Stream // Reserved under Server.mu, before success ACK.
	ready           [bondPaths]bool    // Complete join replies and deadline handoff, under Server.mu.
	changed         chan struct{}
	offered         int
	committed       bool
	timer           *time.Timer
}

func bondPeerUsable(p *physical) bool {
	if !p.reusable || p.retiring.Load() || p.ctx.Err() != nil || p.mux.IsClosed() || p.active.Load() >= maxStreams {
		return false
	}
	if h2, ok := p.raw.(*h2Conn); ok {
		return h2.canReuseHTTP2()
	}
	return true
}

// Live mux keepalives can outlast every application stream. Limit the idle
// lifetime of each warm bond path so other nodes can eventually use its permit.
// The same client lock protects both this check and a new stream reservation.
func (c *Client) armBondIdleLocked(p *physical, idle time.Duration) {
	if c.closed || p.retiring.Load() {
		return
	}
	if !bondPeerUsable(p) {
		c.retireIdleLocked(p)
		return
	}
	if p.bondIdle != nil {
		p.bondIdle.Stop()
	}
	c.markBondCarrierIdle(p)
	var timer *time.Timer
	timer = time.AfterFunc(idle, func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		if p.bondIdle != timer {
			return // A later release owns a fresh idle interval.
		}
		p.bondIdle = nil
		if !c.closed && p.active.Load() == 0 {
			c.retireIdleLocked(p)
		}
	})
	p.bondIdle = timer
}

// Reserve warm peers together, then dial only the missing carriers. The
// per-client gate owns both the pool limit and publication of the batch.
func (c *Client) prepareBondCarriers(ctx context.Context, target string, ready func(int, *physical, bool)) ([bondPaths]*physical, error) {
	var peers [bondPaths]*physical
	var modes [bondPaths]splitRoute
	var pressure *time.Timer
	defer func() {
		if pressure != nil {
			pressure.Stop()
		}
	}()
	if c.edgeQuality != nil {
		ctx = edgeTargetContext(ctx, target)
	}
	for {
		select {
		case c.dialGate <- struct{}{}:
		case <-ctx.Done():
			return peers, ctx.Err()
		}
		c.mu.Lock()
		if c.closed {
			c.mu.Unlock()
			<-c.dialGate
			return peers, net.ErrClosed
		}
		if err := ctx.Err(); err != nil {
			c.mu.Unlock()
			<-c.dialGate
			return peers, err
		}
		now := time.Now()
		qualityTarget := edgeTargetFromContext(ctx)
		preferH2 := c.edgeQuality != nil && c.edgeQuality.preferH2(qualityTarget, now)
		missing := 0
		for i := range peers {
			wantH2 := c.cfg.MobileReserve == nil && (c.cfg.HTTP2.EdgeHTTP2HTTP3 && i == 1 || preferH2)
			modes[i] = splitAuto
			if wantH2 && c.cfg.HTTP2.HTTP2CDNMode {
				modes[i] = splitH2
			}
			bestRank := 0
			for p := range c.peers {
				if !bondPeerUsable(p) || slices.Contains(peers[:i], p) {
					continue
				}
				if !p.multipath {
					c.mu.Unlock()
					<-c.dialGate
					return [bondPaths]*physical{}, errors.New("N(W): peer has no multipath capability")
				}
				rank := c.edgePeerRank(p, qualityTarget, now)
				if h2, ok := p.raw.(*h2Conn); ok && c.cfg.HTTP2.EdgeHTTP2HTTP3 && (h2.edge == nil) != wantH2 {
					rank += 2
				}
				if best := peers[i]; best == nil || rank < bestRank || rank == bestRank && p.active.Load() < best.active.Load() {
					peers[i], bestRank = p, rank
				}
			}
			if peers[i] == nil {
				missing++
			}
		}
		limit := c.cfg.Connections
		if len(c.peers)+missing > limit {
			// One charged replacement can coexist with the draining carrier.
			// Existing flows keep their original paths until they release them.
			for peer := range c.peers {
				if carrier, ok := peer.raw.(*h2Conn); ok && peer.active.Load() > 0 && !carrier.canReuseHTTP2() {
					limit++
					break
				}
			}
		}
		if len(c.peers)+missing <= limit {
			reserved, idle, changed := c.reserveBondCarriers(missing)
			if reserved {
				for _, peer := range peers {
					if peer != nil {
						peer.active.Add(1)
					}
				}
				c.mu.Unlock()
				break
			}
			localChanged := (<-chan struct{})(c.changed)
			clear(peers[:])
			c.mu.Unlock()
			<-c.dialGate
			if pressure == nil {
				pressure = time.NewTimer(handshakeTimeout)
			}
			if idle.reclaim() {
				// Wait for the actual slot return before reclaiming another.
				changed, localChanged = idle.peer.done, nil
			}
			select {
			case <-changed:
			case <-localChanged:
			case <-pressure.C:
				return peers, fmt.Errorf("%w: physical carriers", ErrMultipathBusy)
			case <-ctx.Done():
				return peers, ctx.Err()
			}
			continue
		}
		for p := range c.peers {
			if p.active.Load() == 0 && !p.retiring.Load() && !bondPeerUsable(p) {
				c.retireIdleLocked(p)
			}
		}
		changed := c.changed
		clear(peers[:])
		c.mu.Unlock()
		<-c.dialGate
		select {
		case <-changed:
		case <-ctx.Done():
			return peers, ctx.Err()
		}
	}
	defer func() { <-c.dialGate }()
	for i, peer := range peers {
		if peer != nil {
			ready(i, peer, true)
		}
	}
	if slices.Contains(peers[:], nil) {
		timeout := handshakeTimeout
		if c.cdnCarrierEnabled() {
			timeout = 3 * handshakeTimeout
			if c.cfg.HTTP2.EdgeHTTP3 && c.cfg.DialEdgeHTTP2 != nil {
				timeout += c.edgeSweepBudget()
			}
		}
		dialCtx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		var workers sync.WaitGroup
		var failures [bondPaths]error
		for i := range peers {
			if peers[i] != nil {
				continue
			}
			workers.Go(func() {
				peers[i], failures[i] = c.connectReservedCarrier(dialCtx, time.Now(), modes[i])
				if failures[i] == nil && !peers[i].multipath {
					failures[i] = errors.New("N(W): peer has no multipath capability")
				}
				if failures[i] != nil {
					cancel()
				} else {
					ready(i, peers[i], false)
				}
			})
		}
		workers.Wait()
		return peers, errors.Join(failures[:]...)
	}
	return peers, nil
}

func (c *Client) acquireBond(path *physical) (*physical, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed || path == nil || !bondPeerUsable(path) {
		return nil, net.ErrClosed
	}
	path.active.Add(1)
	return path, nil
}

func (c *Client) dialBond(caller context.Context, network, target string) (conn net.Conn, dialErr error) {
	if network != "tcp" && network != "udp" {
		return nil, errors.New("N(W): invalid network")
	}
	var destination bytes.Buffer
	if err := writeOpen(&destination, network, target); err != nil {
		return nil, err
	}
	if err := caller.Err(); err != nil {
		return nil, err
	}
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil, net.ErrClosed
	}
	c.wg.Add(1)
	c.mu.Unlock()
	defer c.wg.Done()
	ctx, cancel := context.WithTimeout(caller, bondSetupTimeout)
	defer cancel()
	stop := context.AfterFunc(c.ctx, cancel)
	defer stop()
	defer func() {
		if dialErr != nil {
			if caller.Err() != nil {
				dialErr = caller.Err()
			} else if c.ctx.Err() != nil {
				dialErr = c.ctx.Err()
			} else if ctx.Err() != nil {
				dialErr = ctx.Err()
			}
		}
	}()
	var b *bondConn
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil, net.ErrClosed
	}
	window, release, ok := TryReserveMultipath(MultipathWindow())
	if !ok {
		c.mu.Unlock()
		logPhase(c.cfg.HydraScope, "bond_admission_full", time.Now(), ErrMultipathBusy, 0)
		return nil, ErrMultipathBusy
	}
	b = newBondConn(c.ctx, func() {
		c.mu.Lock()
		delete(c.bonds, b)
		release()
		c.signalLocked()
		c.mu.Unlock()
	})
	c.bonds[b] = struct{}{}
	c.mu.Unlock()
	success := false
	var paths [bondPaths]*Stream
	var peers [bondPaths]*physical
	var reused [bondPaths]bool
	defer func() {
		for _, peer := range peers {
			if peer != nil {
				peer.release()
			}
		}
		if !success {
			c.mu.Lock()
			for index, peer := range peers {
				// Only this attempt's new carriers belong to its rollback.
				if peer != nil && peer.active.Load() == 0 && !reused[index] {
					c.retireIdleLocked(peer)
				}
			}
			c.mu.Unlock()
		}
	}()
	defer func() {
		if !success {
			for _, path := range paths {
				if path != nil {
					_ = path.Close()
				}
			}

			_ = b.Close()
		}
	}()
	var id, join [32]byte
	if _, err := rand.Read(id[:]); err != nil {
		return nil, err
	}
	trace := newBondTrace(c.cfg.HydraScope, id)
	stage := "bond_attach"
	var timing *[bondPaths]bondSetupTiming
	if trace.id != "" {
		timing = new([bondPaths]bondSetupTiming)
	}
	defer func() { trace.log(stage, dialErr, bondPhaseDetails{Window: window, Setup: timing}) }()

	offered := window
	var estimates [bondPaths]time.Duration
	setup, stopSetup := context.WithCancel(ctx)
	defer stopSetup()
	offerReady := make(chan struct{})
	var workers sync.WaitGroup
	var attachErrors [bondPaths]error
	// Send the offer as soon as the primary is ready. Backup carriers dial
	// concurrently, then send OPEN and JOIN together once they have the
	// ticket. The existing receiver consumes their bytes in wire order.
	ready := func(i int, peer *physical, warm bool) {
		reused[i] = warm
		if timing != nil {
			timing[i].CarrierReadyMS = time.Since(trace.started).Milliseconds()
		}
		workers.Go(func() {
			attachErrors[i] = func() error {
				var ticket [32]byte
				if i != 0 {
					select {
					case <-offerReady:
						ticket = join
					case <-setup.Done():
						return setup.Err()
					}
				}
				request := &bondDial{path: peer, target: target, open: bondOpenPacket(id, ticket, i, offered, destination.Bytes())}
				raw, err := c.DialContext(context.WithValue(setup, bondDialKey{}, request), "tcp", target)
				if err != nil {
					return err
				}
				paths[i] = raw.(*Stream)
				if timing != nil {
					timing[i].OpenMS = time.Since(trace.started).Milliseconds()
				}
				reply, err := readBondAttachment(setup, paths[i])
				if err != nil {
					return err
				}
				credit := int(binary.BigEndian.Uint16(reply[33:]))
				if i == 0 {
					copy(join[:], reply[1:33])
					window = min(offered, credit)
					close(offerReady)
				} else if !hmac.Equal(join[:], reply[1:33]) || credit != window {
					return errBondProtocol
				}
				estimates[i] = time.Since(request.sentAt)
				if timing != nil {
					timing[i].AttachMS = time.Since(trace.started).Milliseconds()
				}
				return nil
			}()
			if attachErrors[i] != nil {
				stopSetup()
			}
		})
	}
	peers, err := c.prepareBondCarriers(setup, target, ready)
	if err != nil {
		stopSetup()
	}
	// prepareBondCarriers has joined all producers of ready before Wait.
	workers.Wait()
	if err = errors.Join(err, errors.Join(attachErrors[:]...)); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	// Attachments have no application-side effect. A single commit lets the
	// server publish the destination once; no uncertain OPEN is ever replayed.
	first := paths[0]
	stage = "bond_commit"
	interrupt := context.AfterFunc(ctx, func() { _ = first.SetDeadline(time.Now()) })
	err = writeFull(first, []byte{1})
	if err == nil {
		var ack [1]byte
		_, err = io.ReadFull(first, ack[:])
		if err == nil && ack[0] != 0 {
			err = errors.New("N(W): multipath commit rejected")
		}
	}
	if !interrupt() && err == nil {
		err = ctx.Err()
	}
	if err == nil {
		err = ctx.Err()
	}
	if err != nil {
		return nil, err
	}
	b.mu.Lock()
	b.window = window
	b.trace = trace
	b.mu.Unlock()
	for _, path := range paths {
		if err = path.SetDeadline(time.Time{}); err != nil {
			return nil, err
		}
	}
	if err = b.addPaths(paths, estimates); err != nil {
		return nil, err
	}
	if c.ctx.Err() != nil {
		return nil, net.ErrClosed
	}
	st := newStream(b, nil, network, target, true, nil)
	success = true
	return st, nil
}

func bondOpenPacket(id, ticket [32]byte, index, window int, destination []byte) []byte {
	// Three unframed OPEN bytes precede one logical DATA frame. The target
	// is the same nested TCP or UDP OPEN which acceptBond already reads.
	const prefix = 3 + 2
	packet := make([]byte, prefix+bondAttachSize+len(destination))
	packet[0], packet[1] = 1, bondOpenCommand
	binary.BigEndian.PutUint16(packet[3:prefix], uint16(len(packet)-prefix))
	header := packet[prefix:]
	copy(header[:32], id[:])
	copy(header[32:64], ticket[:])
	header[64], header[65] = 1, byte(index)
	binary.BigEndian.PutUint16(header[66:68], uint16(window))
	copy(header[bondAttachSize:], destination)
	return packet
}

func readBondAttachment(ctx context.Context, path *Stream) (reply [bondJoinReplySize]byte, err error) {
	deadline, _ := ctx.Deadline()
	if err = path.SetDeadline(deadline); err != nil {
		return reply, err
	}
	interrupted := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		_ = path.SetDeadline(time.Now())
		close(interrupted)
	})
	defer func() {
		if !stop() {
			<-interrupted
		}
		if err == nil {
			err = ctx.Err()
		}
	}()
	_, err = io.ReadFull(path, reply[:1])
	if err == nil && reply[0] != 0 {
		err = errors.New("N(W): multipath attachment rejected")
	}
	if err == nil {
		_, err = io.ReadFull(path, reply[1:])
		if credit := int(binary.BigEndian.Uint16(reply[33:])); err == nil && (credit < bondMinWindow || credit > bondWindow) {
			err = errBondProtocol
		}
	}
	return reply, err
}

func (s *Server) retireBondLocked(id [32]byte) {
	if len(s.bondTombstones) >= bondTombstoneLimit {
		var oldest [32]byte
		var earliest time.Time
		for token, expiry := range s.bondTombstones {
			if earliest.IsZero() || expiry.Before(earliest) {
				oldest, earliest = token, expiry
			}
		}
		delete(s.bondTombstones, oldest)
	}
	s.bondTombstones[id] = time.Now().Add(bondTombstoneTTL)
}

func (s *Server) acceptBond(path *Stream) {
	owned := false
	defer func() {
		if !owned {
			_ = path.Close()
		}
	}()
	if path.SetDeadline(time.Now().Add(handshakeTimeout)) != nil {
		return
	}
	var header [bondAttachSize]byte
	if _, err := io.ReadFull(path, header[:]); err != nil || header[64] != 1 || header[65] >= bondPaths {
		return
	}
	offered := int(binary.BigEndian.Uint16(header[66:]))
	if offered < bondMinWindow || offered > bondWindow {
		return
	}
	network, target, err := readOpen(path)
	if err != nil {
		return
	}
	var id [32]byte
	copy(id[:], header[:32])
	trace := newBondTrace(s.cfg.HydraScope, id)
	index := int(header[65])
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	if expiry, closed := s.bondTombstones[id]; closed && time.Now().Before(expiry) {
		s.mu.Unlock()
		_ = writeFull(path, []byte{1})
		return
	}
	entry := s.bonds[id]
	created := false
	if entry == nil {
		var empty [32]byte
		if index != 0 || !hmac.Equal(empty[:], header[32:64]) {
			s.mu.Unlock()
			_ = writeFull(path, []byte{1})
			return
		}
		window, release, ok := TryReserveMultipath(offered)
		if !ok {
			s.mu.Unlock()
			trace.log("bond_admission_full", ErrMultipathBusy, bondPhaseDetails{})
			_ = writeFull(path, []byte{1})
			return
		}
		delete(s.bondTombstones, id)
		entry = &serverBond{network: network, target: target, offered: offered, changed: make(chan struct{})}
		if _, err = rand.Read(entry.join[:]); err != nil {
			s.mu.Unlock()
			release()
			return
		}
		entry.conn = newBondConn(s.ctx, func() {
			s.mu.Lock()
			if s.bonds[id] == entry {
				delete(s.bonds, id)
				s.retireBondLocked(id)
			}
			if entry.timer != nil {
				entry.timer.Stop()
			}
			paths := entry.paths
			s.mu.Unlock()
			for _, p := range paths {
				if p != nil {
					_ = p.Close()
				}
			}
			release()
		})
		entry.conn.mu.Lock()
		entry.conn.window = window
		entry.conn.trace = trace
		entry.conn.mu.Unlock()
		entry.stream = newStream(entry.conn, nil, network, target, false, nil)
		entry.stream.source = path.Source()
		entry.timer = time.AfterFunc(bondSetupTimeout, func() { entry.conn.stop(context.DeadlineExceeded); _ = entry.conn.Close() })
		s.bonds[id] = entry
		created = true
	}
	valid := !entry.committed && entry.conn.ctx.Err() == nil && entry.network == network && entry.target == target && entry.offered == offered && entry.paths[index] == nil
	if !created {
		valid = valid && index != 0 && hmac.Equal(entry.join[:], header[32:64])
	}
	for _, sibling := range entry.paths {
		if sibling != nil && sibling.peer == path.peer {
			valid = false
		}
	}
	if !valid {
		s.mu.Unlock()
		_ = writeFull(path, []byte{1})
		return
	}
	entry.paths[index] = path // Reserve before ACK; a sibling cannot steal it.
	s.mu.Unlock()
	var reply [bondJoinReplySize]byte
	copy(reply[1:33], entry.join[:])
	binary.BigEndian.PutUint16(reply[33:], uint16(entry.conn.window))
	if err = writeFull(path, reply[:]); err != nil {
		entry.conn.stop(err)
		_ = entry.conn.Close()
		return
	}
	owned = true
	if index != 0 {
		if path.SetDeadline(time.Time{}) != nil {
			entry.conn.stop(net.ErrClosed)
			_ = entry.conn.Close()
			return
		}
	}
	// A reserved index is not yet a completed join. Publish readiness only
	// after all fallible join work; the commit cannot expose a destination
	// while a sibling's setup cleanup still owns the entire logical session.
	s.mu.Lock()
	valid = !s.closed && s.bonds[id] == entry && entry.conn.ctx.Err() == nil
	if valid {
		entry.ready[index] = true
		close(entry.changed)
		entry.changed = make(chan struct{})
	}
	s.mu.Unlock()
	if !valid || index != 0 {
		return
	}
	committed := false
	defer func() {
		if !committed {
			entry.conn.stop(io.ErrUnexpectedEOF)
			_ = entry.conn.Close()
		}
	}()
	if err = path.SetDeadline(time.Now().Add(bondSetupTimeout)); err != nil {
		return
	}
	var commit [1]byte
	if _, err = io.ReadFull(path, commit[:]); err != nil || commit[0] != 1 {
		return
	}
	var paths [bondPaths]*Stream
	for {
		s.mu.Lock()
		valid = !s.closed && entry.conn.ctx.Err() == nil && !entry.committed
		paths = entry.paths
		ready := true
		for i, p := range paths {
			valid = valid && p != nil && !p.closed.Load() && p.peer.ctx.Err() == nil
			ready = ready && entry.ready[i]
		}
		if !valid {
			s.mu.Unlock()
			_ = writeFull(path, []byte{1})
			return
		}
		if ready {
			entry.committed = true
			entry.timer.Stop()
			s.mu.Unlock()
			break
		}
		changed := entry.changed
		s.mu.Unlock()
		select {
		case <-changed:
		case <-entry.conn.ctx.Done(): // The original setup timer bounds this wait.
			return
		}
	}
	if writeFull(path, []byte{0}) != nil {
		return
	}
	for _, p := range paths {
		if p.SetDeadline(time.Time{}) != nil {
			return
		}
	}
	if entry.conn.addPaths(paths, [bondPaths]time.Duration{}) != nil {
		return
	}
	if entry.conn.ctx.Err() != nil {
		return
	}
	select {
	case s.pending <- entry.stream:
		committed = true
		entry.conn.trace.log("bond_commit", nil, bondPhaseDetails{Window: entry.conn.window})
	case <-entry.conn.ctx.Done():
		_ = entry.conn.Close()
	}
}

// Delivery completion is independent of consumed receive credit. Both peers
// can SHUT_WR before reading, and FIN cannot leapfrog an earlier logical block.
func (b *bondConn) flush() error {
	b.mu.Lock()
	target := b.txNext
	b.mu.Unlock()
	for {
		b.mu.Lock()
		if b.txDelivered >= target {
			b.mu.Unlock()
			return nil
		}
		if b.ctx.Err() != nil {
			err := b.err
			if err == nil {
				err = net.ErrClosed
			}
			b.mu.Unlock()
			return err
		}
		if !b.wd.IsZero() && !time.Now().Before(b.wd) {
			b.mu.Unlock()
			return os.ErrDeadlineExceeded
		}
		changed, deadline := b.waitLocked(), b.wd
		b.mu.Unlock()
		if err := bondWait(b.ctx, changed, deadline); err != nil {
			return err
		}
	}
}
