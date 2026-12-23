package hyrakennw

import (
	"context"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"sync"
	"time"
)

// Native sessions share a process-wide budget, including handshakes. At most
// eight bounded assemblies and eight complete packets belong to each session.
var nativeSlots = make(chan struct{}, protocolResources.native)

type nativePeer struct {
	source string
	id     [8]byte
}
type nativeEntry struct {
	ctx             context.Context
	cancel          context.CancelFunc
	created         time.Time
	peer            net.Addr
	hs              *nativeHandshake
	mu              sync.Mutex
	native          *nativeConn
	early           [][]byte
	cancelHandshake context.CancelFunc
	retryDone       chan struct{}
}
type nativeHub struct {
	ctx       context.Context
	cancel    context.CancelFunc
	server    *Server
	pc        net.PacketConn
	key       [32]byte
	mu        sync.Mutex
	writeGate chan struct{}
	entries   map[nativePeer]*nativeEntry
	wg        sync.WaitGroup
	once      sync.Once
}

func nativeFragmentKey(seed, shell, name string) [32]byte {
	return authMAC([]byte(seed), "native-fragment-key", shell, name)
}
func nativeBinding(shell string, id [8]byte) string { return "native/" + shell + "/" + string(id[:]) }

// ServeNative owns the UDP socket alongside Serve's TCP socket on the same
// public port. It never dials a business destination; Accept returns plaintext
// only after both key confirmation and authenticated target decoding.
func (s *Server) ServeNative(pc net.PacketConn) error {
	if pc == nil {
		return errors.New("N(W): missing native UDP listener")
	}
	if conn, ok := pc.(net.Conn); ok {
		if err := ApplyUDP(conn, s.cfg.Mode, s.cfg.BandwidthMbps); err != nil {
			pc.Close()
			return err
		}
	}
	ctx, cancel := context.WithCancel(s.ctx)
	h := &nativeHub{ctx: ctx, cancel: cancel, server: s, pc: pc, key: nativeFragmentKey(s.cfg.Seed, s.cfg.ObfsMode, s.cfg.ServerName), entries: make(map[nativePeer]*nativeEntry)}
	h.writeGate = make(chan struct{}, 1)
	s.mu.Lock()
	if s.closed || s.native != nil {
		s.mu.Unlock()
		cancel()
		pc.Close()
		return net.ErrClosed
	}
	s.native = h
	s.wg.Add(1)
	s.mu.Unlock()
	defer s.wg.Done()
	return h.run()
}
func (h *nativeHub) close() { h.once.Do(func() { h.cancel(); _ = h.pc.Close() }) }
func (h *nativeHub) send(ctx context.Context, p []byte, peer net.Addr, deadline time.Time) error {
	handshake := nativeWrites{set: h.pc.SetWriteDeadline}
	if err := handshake.wait(ctx, h.writeGate, deadline, time.Time{}); err != nil {
		return err
	}
	defer func() { <-h.writeGate }()
	if _, err := handshake.bind(ctx, deadline, false); err != nil {
		return err
	}
	// Cancellation interrupts only this bound writer. Unbind under the same
	// mutex before releasing the shared gate, so a late callback cannot expire
	// a sibling's DATA/ACK socket deadline. Keep the original two-second ceiling.
	stop := context.AfterFunc(ctx, handshake.interrupt)
	defer func() { stop(); handshake.unbind() }()
	err := h.writeTo(p, peer)
	if ctx.Err() != nil {
		return net.ErrClosed
	}
	return err
}
func (h *nativeHub) writeTo(p []byte, peer net.Addr) error {
	n, err := h.pc.WriteTo(p, peer)
	if err == nil && n != len(p) {
		err = io.ErrShortWrite
	}
	return err
}
func (h *nativeHub) run() (retErr error) {
	stop := context.AfterFunc(h.ctx, func() { _ = h.pc.Close() })
	defer stop()
	h.wg.Add(1)
	go h.reap()
	defer func() {
		h.close()
		h.mu.Lock()
		for _, e := range h.entries {
			e.cancel()
		}
		h.mu.Unlock()
		h.wg.Wait()
	}()
	buffer := make([]byte, nativeMTU+1)
	for {
		n, peer, err := h.pc.ReadFrom(buffer)
		if err != nil {
			if h.ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		if n > nativeMTU || peer == nil {
			continue
		}
		frame := buffer[:n]
		if fragment, valid := parseNativeHS(frame, h.key); valid {
			if fragment.step%2 != 0 {
				continue
			}
			key := nativePeer{peer.String(), fragment.id}
			h.mu.Lock()
			e := h.entries[key]
			if e == nil && fragment.step == 0 && len(h.entries) < 64 {
				select {
				case nativeSlots <- struct{}{}:
					ctx, cancel := context.WithCancel(h.ctx)
					hsctx, _cancelHandshake := context.WithTimeout(ctx, handshakeTimeout)
					e = &nativeEntry{ctx: ctx, cancel: cancel, created: time.Now(), peer: peer,
						cancelHandshake: _cancelHandshake, retryDone: make(chan struct{})}
					e.hs = newNativeHandshake(hsctx, fragment.id, h.key, false, func(p []byte, deadline time.Time) error { return h.send(hsctx, p, peer, deadline) })
					h.entries[key] = e
					h.wg.Add(1)
					go func() {
						defer h.wg.Done()
						go func() { defer close(e.retryDone); e.hs.retryResponses() }()
						defer func() {
							e.cancel()
							e.cancelHandshake()
							<-e.retryDone
							// Keep admission until every writer is joined. Releasing
							// early would let failed entries exceed the worker budget.
							h.mu.Lock()
							delete(h.entries, key)
							h.mu.Unlock()
							<-nativeSlots
						}()
						h.serve(key, e)
					}()
				default:
				}
			}
			h.mu.Unlock()
			if e != nil {
				e.hs.offer(fragment)
			}
			continue
		}
		if len(frame) < 55 {
			continue
		}
		var id [8]byte
		copy(id[:], frame[:8])
		h.mu.Lock()
		e := h.entries[nativePeer{peer.String(), id}]
		h.mu.Unlock()
		if e == nil {
			continue
		}
		e.mu.Lock()
		nc := e.native
		if nc == nil && len(e.early) < nativeMaxFragments {
			e.early = append(e.early, append([]byte{}, frame...))
		}
		e.mu.Unlock()
		if nc != nil {
			nc.consume(frame)
		}
	}
}
func (h *nativeHub) serve(key nativePeer, e *nativeEntry) {
	s := h.server
	keys, _, err := serverKeys(e.hs, []byte(s.cfg.Seed), nativeBinding(s.cfg.ObfsMode, key.id), s.cfg.ServerName)
	if err != nil || e.ctx.Err() != nil {
		return
	}
	shape := nodeWireSeed(s.cfg.Seed, s.cfg.HydraScope, s.cfg.ServerName, h.pc.LocalAddr().String(), s.cfg.ObfsMode+"/"+s.cfg.Mode+"/server/native", s.cfg.Profile)
	nc, err := newNativeConn(e.ctx, key.id, keys, false, h.pc.LocalAddr(), e.peer, "", func(p []byte, _ time.Time) error { return h.writeTo(p, e.peer) }, s.limiter, s.cfg.Hydra, shape, s.cfg.Profile)
	if err != nil {
		return
	}
	nc.writes.gate = h.writeGate
	nc.writes.set = h.pc.SetWriteDeadline
	defer func() { nc.Close(); nc.wg.Wait() }()
	stop := context.AfterFunc(e.ctx, func() { _ = nc.Close() })
	defer stop()
	e.mu.Lock()
	e.native = nc
	early := e.early
	e.early = nil
	e.mu.Unlock()
	for _, p := range early {
		nc.consume(p)
	}
	select {
	case <-nc.first:
	case <-nc.ctx.Done():
		return
	}
	// Authenticated first DATA proves the client received our confirmation.
	// Before that point a lost confirmation must still be recoverable; after it,
	// retire and join cached-response writes before publishing business streams.
	e.cancelHandshake()
	<-e.retryDone
	select {
	case streamSlots <- struct{}{}:
	default:
		return
	}
	st := newStream(nc, nil, "udp", nc.targetName(), false, func() { <-streamSlots })
	st.native = nc
	nc.mu.Lock()
	if nc.ctx.Err() != nil {
		nc.mu.Unlock()
		st.release()
		return
	}
	nc.onClose = func() { st.closed.Store(true); st.release() }
	nc.mu.Unlock()
	select {
	case s.pending <- st:
	case <-s.ctx.Done():
		st.Close()
		return
	default:
		st.Close()
		return
	}
	<-nc.ctx.Done()
}
func (h *nativeHub) reap() {
	defer h.wg.Done()
	tick := time.NewTicker(15 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-h.ctx.Done():
			return
		case now := <-tick.C:
			h.mu.Lock()
			for _, e := range h.entries {
				e.mu.Lock()
				nc := e.native
				e.mu.Unlock()
				if nc == nil {
					if now.Sub(e.created) > handshakeTimeout {
						e.cancel()
					}
				} else if now.Sub(time.Unix(0, nc.lastActivity.Load())) > nativeIdle {
					e.cancel()
				}
			}
			h.mu.Unlock()
		}
	}
}

func (c *Client) dialNative(ctx context.Context, target string) (stream *Stream, retErr error) {
	var release func()
	if c.cfg.MobileReserve != nil {
		release, retErr = c.cfg.MobileReserve(true)
		if retErr != nil {
			return nil, retErr
		}
		defer func() {
			if retErr != nil {
				release()
			}
		}()
	}
	select {
	case nativeSlots <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	owned := false
	defer func() {
		if !owned {
			<-nativeSlots
		}
	}()
	dial := c.cfg.NativeDialContext
	if dial == nil {
		dial = (&net.Dialer{}).DialContext
	}
	raw, err := dial(ctx, "udp", c.cfg.Server)
	if err != nil {
		if raw != nil {
			_ = raw.Close()
		}
		return nil, err
	}
	if raw == nil {
		return nil, errors.New("N(W): missing native UDP socket")
	}
	if err := ApplyUDP(raw, c.cfg.Mode, c.cfg.BandwidthMbps); err != nil {
		raw.Close()
		return nil, err
	}
	var id [8]byte
	if _, err = rand.Read(id[:]); err != nil {
		raw.Close()
		return nil, err
	}
	shape := nodeWireSeed(c.cfg.Seed, c.cfg.HydraScope, c.cfg.ServerName, c.cfg.Server, c.cfg.ObfsMode+"/"+c.cfg.Mode+"/client/native", c.cfg.Profile)
	nc, err := newNativeConn(c.ctx, id, handshakeKeys{}, true, raw.LocalAddr(), raw.RemoteAddr(), target, func(p []byte, _ time.Time) error {
		n, err := raw.Write(p)
		if err == nil && n != len(p) {
			err = io.ErrShortWrite
		}
		return err
	}, c.limiter, c.cfg.Hydra, shape, c.cfg.Profile)
	if err != nil {
		raw.Close()
		return nil, err
	}
	nc.writes.set = raw.SetWriteDeadline
	nc.closeSocket = func() { _ = raw.Close() }
	nc.onClose = func() { c.mu.Lock(); delete(c.natives, nc); c.mu.Unlock(); <-nativeSlots }
	owned = true
	defer func() {
		if retErr != nil {
			nc.Close()
			nc.wg.Wait()
		}
	}()
	var handshakeWriteMu sync.Mutex
	handshakeComplete := false
	hs := newNativeHandshake(ctx, id, nativeFragmentKey(c.cfg.Seed, c.cfg.ObfsMode, c.cfg.ServerName), true, func(frame []byte, deadline time.Time) error {
		handshakeWriteMu.Lock()
		defer handshakeWriteMu.Unlock()
		if handshakeComplete {
			return net.ErrClosed
		}
		if err := raw.SetWriteDeadline(deadline); err != nil {
			return err
		}
		return nc.send(frame, deadline)
	})
	stop := context.AfterFunc(nc.ctx, func() { _ = nc.Close() })
	defer func() {
		if retErr != nil {
			stop()
		}
	}()
	stopDial := context.AfterFunc(ctx, func() { _ = nc.Close() })
	defer stopDial()
	nc.wg.Add(1)
	go func() {
		defer nc.wg.Done()
		defer nc.Close()
		buffer := make([]byte, nativeMTU+1)
		for {
			n, err := raw.Read(buffer)
			if err != nil {
				return
			}
			if n > nativeMTU {
				continue
			}
			p := buffer[:n]
			if f, valid := parseNativeHS(p, hs.key); valid && f.id == id {
				hs.offer(f)
			} else {
				nc.consume(p)
			}
		}
	}()
	keys, err := clientKeys(hs, []byte(c.cfg.Seed), nativeBinding(c.cfg.ObfsMode, id), c.cfg.ServerName, false)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, err
	}
	// Confirmation proves the server received our finish. Retire the handshake
	// writer under its send lock before DATA can own the socket deadline; this
	// also waits for an already started cached response to finish. Late valid
	// replies must not shorten or extend a delivered Stream's write deadline.
	handshakeWriteMu.Lock()
	handshakeComplete = true
	handshakeWriteMu.Unlock()
	if !stopDial() || ctx.Err() != nil {
		return nil, ctx.Err()
	}
	nc.receiveMu.Lock()
	nc.recvKey = keys.recv
	nc.keysReady = true
	nc.receiveMu.Unlock()
	// Client DATA has no writer until the fully confirmed Stream is published
	// below; handshake sends use the separate authenticated handshake framing.
	nc.sendKey = keys.send
	c.mu.Lock()
	nc.mu.Lock()
	if c.closed || nc.ctx.Err() != nil {
		nc.mu.Unlock()
		c.mu.Unlock()
		return nil, net.ErrClosed
	}
	stream = newStream(nc, nil, "udp", target, true, func() { <-streamSlots })
	stream.native = nc
	nc.onClose = func() {
		c.mu.Lock()
		delete(c.natives, nc)
		c.mu.Unlock()
		<-nativeSlots
		stream.closed.Store(true)
		stream.release()
	}
	c.natives[nc] = struct{}{}
	if release != nil {
		c.wg.Go(func() { nc.wg.Wait(); release() })
	}
	nc.mu.Unlock()
	c.mu.Unlock()
	return stream, nil
}
