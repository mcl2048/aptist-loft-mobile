// Package hyrakennw integrates OpenSnell framing with authenticated hybrid keys.
package hyrakennw

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"golang.org/x/time/rate"
	"io"
	"loft.local/hydra"
	smux "loft.local/hyrakennw/mux"
	"loft.local/hyrakennw/obfs"
	"loft.local/trafficprofile"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

// EdgeHTTP3Conn owns one verified QUIC session to the configured CDN edge.
// RoundTrip must retain the session for the carrier GET and ordered POSTs.
type EdgeHTTP3Conn interface {
	http.RoundTripper
	io.Closer
	Reusable() bool
}

// MaxPacket is a safe caller buffer for every permitted domain address. The
// actual UDP-over-TCP ceiling is maxFrame minus the original address header.
const MaxPacket = 16000
const UDPTarget = "udp.hyraken-nw.invalid:1"
const maxStreams = 64
const handshakeTimeout = 8 * time.Second
const physicalIdleTimeout = 90 * time.Second

var carrierMemory = newCarrierBudget(protocolResources)
var physicalSlots = make(chan struct{}, carrierMemory.slots)
var streamSlots = make(chan struct{}, 256)
var openingSlots = make(chan struct{}, 64)

type ClientConfig struct {
	MobileReserve                            func(native bool) (func(), error)
	Multipath                                bool
	Server, Seed, ObfsMode, ServerName, Mode string
	// ServerAddresses is an optional parent-approved IP snapshot for H2 only.
	// It changes physical dialing, never the configured Host/SNI or key identity.
	ServerAddresses []string
	BandwidthMbps   uint64
	DialContext     func(context.Context, string, string) (net.Conn, error)
	DialEdgeHTTP3   func(context.Context, net.Conn, *tls.Config) (EdgeHTTP3Conn, error)
	// DialEdgeHTTP2 is a separate, parent-authorized TCP route to the same edge.
	// Without it the caller gets the original strict H3 behavior.
	DialEdgeHTTP2 func(context.Context, string, string) (net.Conn, error)
	// EdgeHTTP3CandidateRetry permits one bounded retry after the managed edge
	// reports UDP silence. GhostX enables it only for hostname routes whose
	// fresh DNS candidates are selected inside the parent-owned bridge.
	EdgeHTTP3CandidateRetry bool
	NativeDialContext       func(context.Context, string, string) (net.Conn, error)
	Profile                 *trafficprofile.Profile
	Connections             int
	ElasticMux              bool
	Hydra                   *hydra.Config
	HydraScope              string
	UDPTransport            string
	WebSocket               WebSocketOptions
	HTTP2                   HTTP2Options
	ECH                     ECHOptions
}
type ServerConfig struct {
	Multipath                        bool
	Seed, ObfsMode, ServerName, Mode string
	BandwidthMbps                    uint64
	Profile                          *trafficprofile.Profile
	Hydra                            *hydra.Config
	HydraScope                       string
	WebSocket                        WebSocketOptions
	HTTP2                            HTTP2Options
	OnDecoyAuth                      func(context.Context, netip.AddrPort)
	Fallback                         http.Handler // Managed Pages only; no business destination dialer.
}
type Client struct {
	closeDone        chan struct{}
	prepared         *physical
	bonds            map[*bondConn]struct{}
	cfg              ClientConfig
	ctx              context.Context
	cancel           context.CancelFunc
	mu               sync.Mutex
	peers            map[*physical]struct{}
	natives          map[*nativeConn]struct{}
	closed           bool
	dialGate         chan struct{}
	wsRetry          time.Time
	wsTarget         int32
	h2Retry          time.Time
	edgeBlockedUntil time.Time            // H3 retry deadline, protected by mu
	dualDialing      [splitAuto]time.Time // one concurrent setup per edge protocol, under mu
	dualDedicated    [splitAuto]bool      // pending caller-owned setup; results/cancel never leave the caller
	changed          chan struct{}
	wg               sync.WaitGroup
	limiter          *rate.Limiter
	stop             func() bool

	h2Sessions tls.ClientSessionCache
	h3Sessions tls.ClientSessionCache
	ech        *echClient
	// Failed generation hints prefer the parent's current DNS on subsequent
	// new carriers. Old hints remain available; there is no resolver/timer here.
	h2HostnameFirst atomic.Bool
	edgeQuality     *edgeQualityController
}

type dualConnectResult struct {
	peer *physical
	err  error
}

type Server struct {
	bonds          map[[32]byte]*serverBond
	bondTombstones map[[32]byte]time.Time
	cfg            ServerConfig
	ctx            context.Context
	cancel         context.CancelFunc
	mu             sync.Mutex
	closed         bool
	ln             net.Listener
	native         *nativeHub
	peers          map[*physical]struct{}
	pending        chan *Stream
	wg             sync.WaitGroup
	limiter        *rate.Limiter
	stop           func() bool
	front          *httpFront
	h2front        *http2Front
}
type physical struct {
	multipath          bool
	raw                net.Conn
	ctx                context.Context
	cancel             context.CancelFunc
	mux                *smux.Session
	active             atomic.Int32
	reusable           bool
	retiring           atomic.Bool // Mark under Client.mu before releasing an idle owner.
	done               chan struct{}
	once               sync.Once
	retired            chan *smux.Stream
	wg                 sync.WaitGroup
	onClose, onRelease func()
	failed             <-chan struct{}
	streamMu           sync.Mutex
	streams            map[*Stream]struct{}
	closing            bool
	draining           bool
	server             bool
	http2              bool
	drainTimer         *time.Timer
	bondIdle           *time.Timer // Client.mu guards reusable multipath carriers between logical flows.
	wsWriter           *webSocketWriter
}

func newLimiter(mode string, mbps uint64) *rate.Limiter {
	return rate.NewLimiter(rate.Limit(NominalBytesPerSecond(mode, mbps)), 256<<10)
}
func muxConfig() *smux.Config {
	return muxConfigForReceive(protocolResources.receive)
}

func muxConfigForReceive(limit int) *smux.Config {
	c := smux.DefaultConfig()
	c.Version = 2
	c.MaxFrameSize = 32768
	c.MaxReceiveBuffer = min(protocolResources.receive, limit)
	// Every carrier shares the decoder/bucket. Reserve sibling/frame headroom
	// on small-memory profiles; the normal 8/4-MiB credit remains intact.
	// Multiple paused streams can still fill the bucket, so this is not an
	// independent control channel or a larger process memory promise.
	c.MaxStreamBuffer = min(4<<20, c.MaxReceiveBuffer-2*c.MaxFrameSize)
	c.KeepAliveInterval = 15 * time.Second
	c.KeepAliveTimeout = physicalIdleTimeout
	return c
}

func NewClient(parent context.Context, c ClientConfig) (*Client, error) {
	if parent == nil {
		return nil, errors.New("N(W): missing client context")
	}
	if err := normalizeCommon(c.Seed, &c.ObfsMode, &c.ServerName, &c.Mode, c.BandwidthMbps, &c.Profile, &c.Hydra); err != nil {
		return nil, err
	}
	host, port, err := net.SplitHostPort(c.Server)
	n, e := strconv.Atoi(port)
	if err != nil || host == "" || e != nil || n < 1 || n > 65535 {
		return nil, errors.New("N(W): invalid endpoint")
	}
	if c.Connections == 0 {
		c.Connections = 4
	}
	if c.Connections < 1 || c.Connections > 8 {
		return nil, errors.New("N(W): connections must be 1..8")
	}
	if c.Multipath && (!c.ElasticMux || c.Connections < bondPaths) {
		return nil, errors.New("N(W): multipath requires elastic mux and at least three connections")
	}
	if c.Multipath && carrierMemory.slots < bondPaths {
		return nil, errors.New("N(W): memory profile cannot admit three multipath carriers")
	}
	if c.UDPTransport == "" {
		c.UDPTransport = "tcp"
	}
	if c.Multipath && c.UDPTransport != "tcp" {
		return nil, errors.New("N(W): multipath requires UDP-over-TCP")
	}
	if c.UDPTransport != "tcp" && c.UDPTransport != "native" {
		return nil, errors.New("N(W): invalid UDP transport")
	}
	if err := NormalizeWebSocket(&c.WebSocket, host); err != nil {
		return nil, err
	}
	if err := NormalizeHTTP2(&c.HTTP2, host); err != nil {
		return nil, err
	}
	if c.WebSocket.WebSocketCDNMode && c.HTTP2.HTTP2CDNMode {
		return nil, errors.New("N(W): CDN carrier modes are mutually exclusive")
	}
	if c.WebSocket.WebSocketCDNMode && c.UDPTransport != "tcp" {
		return nil, errors.New("N(W): WebSocket CDN mode requires UDP-over-TCP")
	}
	if c.HTTP2.HTTP2CDNMode && c.UDPTransport != "tcp" {
		return nil, errors.New("N(W): HTTP/2 CDN mode requires UDP-over-TCP")
	}
	if c.HTTP2.EdgeHTTP3 && (c.DialEdgeHTTP3 == nil || c.DialContext == nil) {
		return nil, errors.New("N(W): edge HTTP/3 requires a managed packet transport")
	}
	if c.HTTP2.EdgeHTTP2HTTP3 && c.DialEdgeHTTP2 == nil {
		return nil, errors.New("N(W): dual edge mode requires a managed HTTP/2 route")
	}
	outerName := c.WebSocket.WSServerName
	if c.HTTP2.HTTP2CDNMode {
		outerName = c.HTTP2.H2ServerName
	}
	ech, err := newECHClient(c.ECH, c.WebSocket.WebSocketCDNMode || c.HTTP2.HTTP2CDNMode, outerName)
	if err != nil {
		return nil, err
	}
	c.ServerAddresses, err = normalizeHTTP2Addresses(c.ServerAddresses, c.HTTP2.HTTP2CDNMode)
	if err != nil {
		return nil, err
	}
	if c.DialContext == nil {
		c.DialContext = (&net.Dialer{}).DialContext
	}
	ctx, cancel := context.WithCancel(parent)
	x := &Client{bonds: make(map[*bondConn]struct{}), cfg: c, ctx: ctx, cancel: cancel, peers: make(map[*physical]struct{}), natives: make(map[*nativeConn]struct{}), dialGate: make(chan struct{}, 1), changed: make(chan struct{}), limiter: newLimiter(c.Mode, c.BandwidthMbps)}
	x.ech = ech
	x.closeDone = make(chan struct{})
	if c.WebSocket.RootCAs != nil {
		x.cfg.WebSocket.RootCAs = c.WebSocket.RootCAs.Clone()
	}
	if c.MobileReserve == nil && c.WebSocket.WebSocketCDNMode && c.ElasticMux && c.Connections > 1 {
		x.wsTarget = webSocketPoolTarget(c.Mode, c.BandwidthMbps)
	}
	if c.HTTP2.HTTP2CDNMode {
		// Tickets belong to this immutable endpoint and trust snapshot only.
		// A trust change creates a new Client; it never inherits warm tickets.
		if c.HTTP2.RootCAs != nil {
			x.cfg.HTTP2.RootCAs = c.HTTP2.RootCAs.Clone()
		}
		x.h2Sessions = tls.NewLRUClientSessionCache(1)
		if c.HTTP2.EdgeHTTP3 {
			if c.MobileReserve == nil {
				x.h3Sessions = tls.NewLRUClientSessionCache(1)
			}
			if c.DialEdgeHTTP2 != nil {
				x.edgeQuality = newEdgeQualityController(c.HydraScope)
			}
		}
	}
	x.mu.Lock()
	x.stop = context.AfterFunc(ctx, func() { _ = x.Close() })
	x.mu.Unlock()
	return x, nil
}

func (c *Client) cdnCarrierEnabled() bool {
	return c.cfg.WebSocket.WebSocketCDNMode || c.cfg.HTTP2.HTTP2CDNMode
}

func (s *Server) cdnCarrierEnabled() bool {
	return s.cfg.WebSocket.WebSocketCDNMode || s.cfg.HTTP2.HTTP2CDNMode
}
func (c *Client) signalLocked() { close(c.changed); c.changed = make(chan struct{}) }
func (c *Client) Close() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		<-c.closeDone
		return nil
	}
	c.closed = true
	defer close(c.closeDone)
	c.cancel()
	if c.stop != nil {
		c.stop()
	}
	c.signalLocked()
	peers := make([]*physical, 0, len(c.peers))
	for p := range c.peers {
		peers = append(peers, p)
	}
	natives := make([]*nativeConn, 0, len(c.natives))
	for n := range c.natives {
		natives = append(natives, n)
	}
	bonds := make([]*bondConn, 0, len(c.bonds))
	for b := range c.bonds {
		bonds = append(bonds, b)
	}
	c.mu.Unlock()
	for _, n := range natives {
		_ = n.Close()
	}
	for _, p := range peers {
		p.close()
	}
	for _, b := range bonds {
		_ = b.Close()
	}
	c.wg.Wait()
	for _, p := range peers {
		p.wg.Wait()
	}
	for _, n := range natives {
		n.wg.Wait()
	}
	return nil
}

// A canceled caller never retries an uncertain business OPEN. A bounded SYN
// worker keeps ownership until delivery or cleanup, even if its caller leaves.
func (c *Client) DialContext(caller context.Context, network, target string) (conn net.Conn, dialErr error) {
	if caller != nil && c.cfg.Multipath {
		if _, internal := caller.Value(bondDialKey{}).(*bondDial); !internal {
			return c.dialBond(caller, network, target)
		}
	}

	phaseStarted := time.Now()
	if c.cdnCarrierEnabled() {
		defer func() { logPhase(c.cfg.HydraScope, "logical_dial", phaseStarted, dialErr, 0) }()
	}
	if caller == nil {
		return nil, errors.New("N(W): missing dial context")
	}
	if network != "tcp" && network != "udp" {
		return nil, errors.New("N(W): invalid network")
	}
	if _, _, err := splitTarget(target); err != nil {
		return nil, err
	}
	if network == "tcp" && c.edgeQuality != nil {
		qualityTarget := target
		if request, ok := caller.Value(bondDialKey{}).(*bondDial); ok {
			qualityTarget = request.target
		}
		caller = edgeTargetContext(caller, qualityTarget)
	}
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil, net.ErrClosed
	}
	c.wg.Add(1)
	c.mu.Unlock()
	defer c.wg.Done()
	setupTimeout := handshakeTimeout
	if c.cdnCarrierEnabled() {
		// The optional carrier adds TLS/HTTP establishment ahead of the
		// original hybrid keys and logical OPEN. Each phase keeps its
		// eight-second bound; cold setup has a finite sum of those bounds.
		setupTimeout = 3 * handshakeTimeout
		if c.cfg.HTTP2.EdgeHTTP3 && c.cfg.DialEdgeHTTP2 != nil {
			setupTimeout += c.edgeSweepBudget()
		}
	}
	ctx, cancel := context.WithTimeout(caller, setupTimeout)
	defer cancel()
	stop := context.AfterFunc(c.ctx, cancel)
	defer stop()
	// Normalize before either internally owned context is canceled by cleanup.
	// Otherwise an ordinary EOF/rejection would become context.Canceled.
	normalizeError := func(errorContext context.Context) {
		if dialErr == nil {
			return
		}
		if err := caller.Err(); err != nil {
			dialErr = err
			return
		}
		// Close can interrupt the mux before its AfterFunc has canceled this
		// setup context. Forwarding a root deadline through cancel() produces
		// context.Canceled locally, so consult its original owner first. An
		// explicitly canceled/deadlined caller retains precedence above.
		if err := c.ctx.Err(); err != nil {
			dialErr = err
			return
		}
		if err := errorContext.Err(); err != nil {
			dialErr = err
			return
		}
		// The socket deadline can fire before the context timer is scheduled.
		// Preserve DialContext's caller deadline identity without changing the
		// OPEN budget, retrying business data or retiring a healthy sibling.
		var timeout net.Error
		if errors.As(dialErr, &timeout) && timeout.Timeout() {
			if deadline, ok := errorContext.Deadline(); ok && !time.Now().Before(deadline) {
				dialErr = context.DeadlineExceeded
			}
		}
	}
	defer normalizeError(ctx)
	select {
	case streamSlots <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	reserved := true
	defer func() {
		if reserved {
			<-streamSlots
		}
	}()
	if network == "udp" && c.cfg.UDPTransport == "native" {
		st, err := c.dialNative(ctx, target)
		if err != nil {
			return nil, err // Never return a typed nil *Stream as net.Conn.
		}
		reserved = false
		return st, nil
	}
	p, err := c.acquire(ctx)
	if err != nil {
		return nil, err
	}
	bondRequest, internalBond := ctx.Value(bondDialKey{}).(*bondDial)
	if internalBond && !p.multipath {
		p.release()
		return nil, errors.New("N(W): peer has no multipath capability")
	}
	if c.cdnCarrierEnabled() {
		openContext, cancelOpen := context.WithTimeout(ctx, handshakeTimeout)
		ctx = openContext
		defer cancelOpen()
		// Capture this phase's context now and normalize before cancelOpen.
		// The earlier defer retains the uncanceled outer setup context.
		defer normalizeError(ctx)
		// A reused physical connection retains the original OPEN limit.
	}
	select {
	case openingSlots <- struct{}{}:
	case <-ctx.Done():
		p.release()
		return nil, ctx.Err()
	}
	type result struct {
		s   *smux.Stream
		err error
	}
	opened := make(chan result, 1)
	claimed := make(chan struct{})
	const delivered, abandoned = 1, 2
	var handoff atomic.Uint32
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		<-openingSlots
		p.release()
		return nil, net.ErrClosed
	}
	c.wg.Add(1)
	c.mu.Unlock()
	go func() {
		defer c.wg.Done()
		defer func() { <-openingSlots }()
		raw, err := p.mux.OpenStream()
		if err != nil {
			p.release()
			opened <- result{err: err}
			return
		}
		opened <- result{s: raw}
		select {
		case <-claimed:
		case <-ctx.Done():
			// Cancellation and delivery can become ready together. Only the
			// winner of this ownership transfer can retire/release the raw
			// stream; a delivered stream outlives the setup context.
			if handoff.CompareAndSwap(0, abandoned) {
				p.retire(raw)
				p.release()
			}
		}
	}()
	var raw *smux.Stream
	select {
	case r := <-opened:
		if r.err != nil {
			return nil, r.err
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if !handoff.CompareAndSwap(0, delivered) {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			return nil, net.ErrClosed
		}
		raw = r.s
		close(claimed)
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	var s *Stream
	s = newStream(raw, p, network, target, true, func() { p.untrack(s); <-streamSlots; p.release() })
	s.bondCarrier = internalBond
	reserved = false
	if !p.track(s) {
		_ = s.Close()
		return nil, net.ErrClosed
	}
	deadline, _ := ctx.Deadline()
	_ = raw.SetDeadline(deadline)
	// Install the normal deadline first, so a concurrent cancellation's
	// expired deadline cannot be overwritten by setup's future deadline.
	interrupt := context.AfterFunc(ctx, func() { _ = raw.SetDeadline(time.Now()) })
	if internalBond {
		// A command outside the legacy grammar avoids reserving any valid
		// destination name. Never emit it to an unconfirmed old reader.
		open := bondRequest.open
		if len(open) == 0 {
			open = []byte{1, bondOpenCommand, 0}
		}
		bondRequest.sentAt = time.Now()
		err = writeFull(raw, open)
	} else {
		err = writeOpen(raw, network, target)
	}
	if err == nil {
		var ack [1]byte
		_, err = io.ReadFull(raw, ack[:])
		if err == nil && ack[0] != 0 {
			err = errors.New("N(W): OPEN rejected")
		}
	}
	if !interrupt() {
		err = ctx.Err()
	}
	if err == nil {
		err = ctx.Err()
	}
	if err != nil {
		_ = s.Close()
		return nil, err
	}
	_ = raw.SetDeadline(time.Time{})
	c.mu.Lock()
	if c.closed || c.ctx.Err() != nil {
		c.mu.Unlock()
		_ = s.Close()
		return nil, net.ErrClosed
	}
	c.mu.Unlock()
	return s, nil
}
func (c *Client) acquire(ctx context.Context) (*physical, error) {
	if request, ok := ctx.Value(bondDialKey{}).(*bondDial); ok {
		return c.acquireBond(request.path)
	}
	if c.cfg.MobileReserve != nil && !c.cfg.ElasticMux {
		return c.connect(ctx)
	}
	if c.cfg.MobileReserve == nil && c.cfg.HTTP2.EdgeHTTP2HTTP3 {
		return c.acquireDualHTTP2(ctx)
	}
	if c.cfg.MobileReserve == nil && c.cfg.HTTP2.HTTP2CDNMode && c.cfg.ElasticMux {
		return c.acquireHTTP2(ctx)
	}
	if c.cfg.MobileReserve == nil && c.cfg.WebSocket.WebSocketCDNMode && c.cfg.ElasticMux {
		return c.acquireWebSocket(ctx)
	}
	for {
		select {
		case c.dialGate <- struct{}{}:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		c.mu.Lock()
		if c.closed {
			c.mu.Unlock()
			<-c.dialGate
			return nil, net.ErrClosed
		}
		var best *physical
		for p := range c.peers {
			if p.retiring.Load() || p.mux.IsClosed() {
				continue
			}
			if p.reusable && p.active.Load() < maxStreams && (best == nil || p.active.Load() < best.active.Load()) {
				best = p
			}
		}
		grow := len(c.peers) < c.cfg.Connections && (best == nil || best.active.Load() >= 8)
		if best != nil && !grow {
			best.active.Add(1)
			c.mu.Unlock()
			<-c.dialGate
			return best, nil
		}
		if !grow {
			changed := c.changed
			c.mu.Unlock()
			<-c.dialGate
			select {
			case <-changed:
				continue
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		c.mu.Unlock()
		p, err := c.connect(ctx)
		<-c.dialGate
		if err != nil {
			return nil, err
		}
		return p, nil
	}
}
func (c *Client) connect(ctx context.Context) (*physical, error) {
	phaseStarted := time.Now()
	select {
	case physicalSlots <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	return c.connectWithSlot(ctx, phaseStarted)
}
func (c *Client) connectWithSlot(ctx context.Context, phaseStarted time.Time) (*physical, error) {
	return c.connectCarrierWithSlot(ctx, phaseStarted, splitAuto)
}

func (c *Client) connectCarrierWithSlot(ctx context.Context, phaseStarted time.Time, route splitRoute) (*physical, error) {
	if err := carrierMemory.acquire(ctx, c.cfg.Multipath); err != nil {
		releasePhysicalSlot()
		return nil, err
	}
	return c.connectReservedCarrier(ctx, phaseStarted, route)
}

func (c *Client) connectReservedCarrier(ctx context.Context, phaseStarted time.Time, route splitRoute) (*physical, error) {
	owned := false
	var release func()
	defer func() {
		if !owned {
			if release != nil {
				release()
			}
			releaseCarrier(c.cfg.Multipath)
		}
	}()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var raw net.Conn
	var err error
	if c.cfg.MobileReserve != nil {
		release, err = c.cfg.MobileReserve(false)
		if err != nil {
			return nil, err
		}
	}
	if c.cfg.HTTP2.HTTP2CDNMode {
		switch route {
		case splitH3:
			raw, err = c.dialSplitCandidates(ctx, true, c.edgeSweepBudget())
		case splitH2:
			raw, err = c.dialSplitCandidates(ctx, false, handshakeTimeout)
		default:
			raw, err = c.dialHTTP2(ctx)
		}
		logPhase(c.cfg.HydraScope, "carrier", phaseStarted, err, 0)
	} else if c.cfg.WebSocket.WebSocketCDNMode {
		raw, err = c.dialWebSocket(ctx)
		logPhase(c.cfg.HydraScope, "carrier", phaseStarted, err, 0)
	} else {
		raw, err = c.cfg.DialContext(ctx, "tcp", c.cfg.Server)
	}
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { _ = raw.Close() })
	defer stop()
	deadline, _ := ctx.Deadline()
	if c.cdnCarrierEnabled() {
		keyDeadline := time.Now().Add(handshakeTimeout)
		if deadline.IsZero() || keyDeadline.Before(deadline) {
			deadline = keyDeadline
		}
	}
	_ = raw.SetDeadline(deadline)
	wrapped := raw
	if !c.cdnCarrierEnabled() {
		if err := ApplyTCP(raw, c.cfg.Mode, c.cfg.BandwidthMbps); err != nil {
			raw.Close()
			return nil, err
		}
		wrapped = trafficprofile.WrapTCPWithBudget(raw, c.cfg.Profile, 64, 512)
	}
	_, port, _ := net.SplitHostPort(c.cfg.Server)
	shellMode := c.cfg.ObfsMode
	if c.cfg.HTTP2.HTTP2CDNMode {
		// Genuine verified HTTP/2 is the new shell. Repeating HTTP/TLS
		// camouflage inside it adds request round trips without another
		// security boundary. Both new endpoints bind the canonical binary
		// shell in the unchanged authenticated hybrid transcript.
		shellMode = "none"
	}
	shell, err := obfs.NewClient(&fullWriteConn{Conn: wrapped}, c.cfg.ServerName, port, shellMode)
	if err != nil {
		raw.Close()
		return nil, err
	}
	keys, err := clientKeys(shell, []byte(c.cfg.Seed), shellMode, c.cfg.ServerName, c.cfg.ElasticMux, c.cfg.Multipath)
	if c.cdnCarrierEnabled() {
		logPhase(c.cfg.HydraScope, "keys", phaseStarted, err, 0, h2Trace(raw))
	}
	if err != nil {
		raw.Close()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		raw.Close()
		return nil, err
	}
	_ = raw.SetDeadline(time.Time{})
	pctx, cancel := context.WithCancel(c.ctx)
	shape := nodeWireSeed(c.cfg.Seed, c.cfg.HydraScope, c.cfg.ServerName, c.cfg.Server+"/"+c.cfg.WebSocket.WSHost, c.cfg.ObfsMode+"/"+c.cfg.Mode+"/client/tcp", c.cfg.Profile)
	if c.cfg.HTTP2.HTTP2CDNMode {
		shape = nodeWireSeed(c.cfg.Seed, c.cfg.HydraScope, c.cfg.ServerName, c.cfg.Server+"/"+c.cfg.HTTP2.H2Host, c.cfg.ObfsMode+"/"+c.cfg.Mode+"/client/http2", c.cfg.Profile)
	}
	records, err := newRecordConn(pctx, shell, keys, c.cfg.Hydra, shape, c.limiter, c.cfg.Profile)
	if err != nil {
		cancel()
		raw.Close()
		return nil, err
	}
	if carrier, ok := raw.(*websocketConn); ok {
		records.wsWriteGuard = carrier.writeGuard
	}
	if c.cfg.WebSocket.WebSocketCDNMode && c.cfg.ObfsMode != "tls" {
		records.enableWebSocketBatch(shape)
	}
	if c.cfg.HTTP2.HTTP2CDNMode {
		if err := records.configureHTTP2(c.cfg.Hydra, shape, shellMode); err != nil {
			cancel()
			_ = raw.Close()
			return nil, err
		}
	}
	var writer *webSocketWriter
	if c.cfg.WebSocket.WebSocketCDNMode && c.cfg.ElasticMux {
		writer = &webSocketWriter{Conn: records.Conn}
		records.Conn = writer
	}
	settings := muxConfigForReceive(carrierMemory.receive(c.cfg.Multipath))
	if c.cfg.MobileReserve != nil {
		settings.MaxReceiveBuffer = MobileMuxWindow
		settings.MaxStreamBuffer = MobileMuxWindow / 2
		settings.KeepAliveInterval = 30 * time.Second
	}
	mux, err := smux.Client(records, settings)
	if err != nil {
		cancel()
		raw.Close()
		return nil, err
	}
	p := &physical{multipath: keys.multipath, raw: raw, ctx: pctx, cancel: cancel, mux: mux, reusable: c.cfg.ElasticMux, http2: c.cfg.HTTP2.HTTP2CDNMode, done: make(chan struct{}), retired: make(chan *smux.Stream, maxStreams)}
	p.failed = records.failed
	if p.http2 {
		p.failed = mux.EnableReceiveDrain()
	}
	p.wsWriter = writer
	p.active.Store(1)
	if carrier, ok := raw.(*h2Conn); ok && carrier.observation != nil {
		carrier.observation.active = func() int { return int(p.active.Load()) }
	}
	p.onClose = func() {
		c.mu.Lock()
		if p.bondIdle != nil {
			p.bondIdle.Stop()
			p.bondIdle = nil
		}
		if p.multipath {
			forgetBondCarrier(p)
		}
		delete(c.peers, p)
		c.signalLocked()
		c.mu.Unlock()
		releaseCarrier(c.cfg.Multipath)
	}
	p.onRelease = func() {
		c.mu.Lock()
		carrier, split := raw.(*h2Conn)
		closeIdle := c.cfg.HTTP2.EdgeHTTP3 && !c.cfg.HTTP2.EdgeHTTP2HTTP3 && split && carrier.edge == nil && p.active.Load() == 0 && c.edgeQuality == nil
		if c.cfg.HTTP2.EdgeHTTP3 && !c.cfg.HTTP2.EdgeHTTP2HTTP3 && split && carrier.edge == nil && p.active.Load() == 0 && len(c.peers) > c.cfg.Connections {
			for sibling := range c.peers {
				if owner, ok := sibling.raw.(*h2Conn); ok && owner.edge != nil && sibling.reusable && !sibling.retiring.Load() &&
					sibling.active.Load() < maxStreams && sibling.ctx.Err() == nil && !sibling.mux.IsClosed() && owner.canReuseHTTP2() {
					closeIdle = true // Return a temporary overlap once the H2 tail drains.
					break
				}
			}
		}
		if closeIdle {
			c.retireIdleLocked(p)
		} else if p.multipath && p != c.prepared && p.active.Load() == 0 {
			c.armBondIdleLocked(p, physicalIdleTimeout)
		}
		c.signalLocked()
		c.mu.Unlock()
	}
	c.mu.Lock()
	if c.closed || ctx.Err() != nil {
		c.mu.Unlock()
		mux.Close()
		cancel()
		mux.Wait()
		return nil, net.ErrClosed
	}
	c.peers[p] = struct{}{}
	owned = true
	p.start()
	if release != nil {
		c.wg.Go(func() { p.wg.Wait(); mux.Wait(); release() })
	}
	c.mu.Unlock()
	return p, nil
}

func releaseCarrier(multipath bool) {
	carrierMemory.release(multipath)
	releasePhysicalSlot()
}

// Client.mu and active==0 establish exclusive retirement ownership. Closing
// can wait for QUIC's final packet or the POST sender; keep that optional work
// out of a healthy sibling's OPEN deadline, and join it in Client.Close.
func (c *Client) retireIdleLocked(p *physical) {
	if !p.retiring.CompareAndSwap(false, true) || c.closed {
		return
	}
	if p.multipath {
		forgetBondCarrier(p)
	}
	c.wg.Add(1)
	go func() {
		defer c.wg.Done()
		p.close()
		p.wg.Wait()
	}()
	c.signalLocked()
}

func (p *physical) start() {
	p.wg.Add(2)
	go func() {
		defer p.wg.Done()
		select {
		case <-p.mux.CloseChan():
		case <-p.ctx.Done():
		case <-p.failed:
			if p.http2 && !p.server {
				p.streamMu.Lock()
				p.draining = len(p.streams) != 0 && !p.closing
				drain := p.draining
				if drain && p.drainTimer == nil {
					// The decoder has already queued authenticated DATA before
					// announcing read EOF. Retain its buffers and original permit
					// until callers close, with the existing idle budget as the
					// ceiling. Explicit client cancellation still aborts at once.
					p.drainTimer = time.AfterFunc(physicalIdleTimeout, p.close)
				}
				p.streamMu.Unlock()
				if drain {
					select {
					case <-p.ctx.Done():
					case <-p.mux.CloseChan():
					}
				}
			}
		}
		p.close()
	}()
	go func() {
		defer p.wg.Done()
		for {
			select {
			case s := <-p.retired:
				_ = s.Close()
			case <-p.ctx.Done():
				for {
					select {
					case s := <-p.retired:
						_ = s.Close()
					default:
						return
					}
				}
			}
		}
	}()
}
func (p *physical) close() {
	p.retiring.Store(true)
	var streams []*Stream
	p.once.Do(func() {
		// Logical permits belong to this physical connection, including streams
		// already delivered to callers. Snapshot under the same lock as track.
		p.streamMu.Lock()
		p.closing = true
		if p.drainTimer != nil {
			p.drainTimer.Stop()
		}
		for s := range p.streams {
			streams = append(streams, s)
		}
		p.streamMu.Unlock()
		p.cancel()
		_ = p.raw.Close()
		_ = p.mux.Close()
		if p.onClose != nil {
			p.onClose()
		}
		close(p.done)
	})
	// Close outside once.Do: a dedicated stream's release can re-enter close.
	for _, s := range streams {
		_ = s.Close()
	}
}
func (p *physical) track(s *Stream) bool {
	p.streamMu.Lock()
	defer p.streamMu.Unlock()
	if p.retiring.Load() || p.closing || p.draining {
		return false
	}
	if p.streams == nil {
		p.streams = make(map[*Stream]struct{})
	}
	p.streams[s] = struct{}{}
	return true
}
func (p *physical) untrack(s *Stream) {
	p.streamMu.Lock()
	delete(p.streams, s)
	finished := p.draining && !p.closing && len(p.streams) == 0
	p.streamMu.Unlock()
	if finished {
		p.close()
	}
}
func (p *physical) retire(s *smux.Stream) {
	_ = s.SetDeadline(time.Now())
	select {
	case p.retired <- s:
	case <-p.ctx.Done():
		_ = s.Close()
	default:
		p.close()
		_ = s.Close()
	}
}
func (p *physical) release() {
	p.releaseAfterFIN(false)
}
func (p *physical) releaseAfterFIN(graceful bool) {
	remaining := p.active.Add(-1)
	if p.onRelease != nil {
		p.onRelease()
	}
	if remaining == 0 && p.http2 && !p.server {
		if carrier, ok := p.raw.(*h2Conn); ok && !carrier.canReuseHTTP2() {
			p.close()
			return
		}
	}
	if !p.reusable {
		if p.server && graceful {
			// A dedicated reply can still be in the receiver's buffers when
			// its logical FIN is written. Let the ordered smux retirement and
			// peer close finish first. A short fixed grace truncates normal
			// consumers and slow carriers. Retain only the original physical
			// permit and use its existing idle budget as the drain ceiling;
			// peer close, cancellation and transport failure still finish early.
			p.streamMu.Lock()
			if !p.closing && p.drainTimer == nil {
				p.drainTimer = time.AfterFunc(physicalIdleTimeout, p.close)
			}
			p.streamMu.Unlock()
		} else {
			p.close()
		}
	}
}
func NewServer(parent context.Context, c ServerConfig) (*Server, error) {
	if parent == nil {
		return nil, errors.New("N(W): missing server context")
	}
	if err := normalizeCommon(c.Seed, &c.ObfsMode, &c.ServerName, &c.Mode, c.BandwidthMbps, &c.Profile, &c.Hydra); err != nil {
		return nil, err
	}
	if err := NormalizeWebSocket(&c.WebSocket, c.ServerName); err != nil {
		return nil, err
	}
	if err := NormalizeHTTP2(&c.HTTP2, c.ServerName); err != nil {
		return nil, err
	}
	if c.WebSocket.WebSocketCDNMode && c.HTTP2.HTTP2CDNMode {
		return nil, errors.New("N(W): CDN carrier modes are mutually exclusive")
	}
	if c.WebSocket.WebSocketCDNMode {
		certificate, err := HTTP2OriginCertificate(c.Seed, c.WebSocket.WSServerName)
		if err != nil {
			return nil, err
		}
		// WSS and H2 use the same deterministic origin identity export. Their
		// carrier framing and inner handshake remain separate. WSS requires H1.
		c.WebSocket.originTLS = &tls.Config{Certificates: []tls.Certificate{certificate}, MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"}}
	}
	c.WebSocket.fallback, c.HTTP2.fallback = c.Fallback, c.Fallback
	ctx, cancel := context.WithCancel(parent)
	s := &Server{bonds: make(map[[32]byte]*serverBond), bondTombstones: make(map[[32]byte]time.Time), cfg: c, ctx: ctx, cancel: cancel, peers: make(map[*physical]struct{}), pending: make(chan *Stream, maxStreams), limiter: newLimiter(c.Mode, c.BandwidthMbps)}
	s.mu.Lock()
	s.stop = context.AfterFunc(ctx, func() { _ = s.Close() })
	s.mu.Unlock()
	return s, nil
}
func (s *Server) Serve(ln net.Listener) error {
	if ln == nil {
		return errors.New("N(W): missing listener")
	}
	s.mu.Lock()
	if s.closed || s.ln != nil {
		s.mu.Unlock()
		ln.Close()
		return net.ErrClosed
	}
	if s.cfg.HTTP2.HTTP2CDNMode {
		front, err := newHTTP2Front(s.ctx, ln, s.cfg.HTTP2, s.cfg.Seed, s.cfg.Mode, s.cfg.BandwidthMbps, s.cfg.OnDecoyAuth, s.cfg.HydraScope)
		if err != nil {
			s.mu.Unlock()
			_ = ln.Close()
			return err
		}
		s.h2front, ln = front, front.data
	} else {
		var rawHTTP net.Listener
		if s.cfg.WebSocket.WebSocketCDNMode {
			rawHTTP = ln
		}
		s.front = newHTTPFront(s.ctx, rawHTTP, s.cfg.WebSocket, s.cfg.Mode, s.cfg.BandwidthMbps, s.cfg.OnDecoyAuth)
		if rawHTTP != nil {
			ln = s.front.data
		}
	}
	s.ln = ln
	s.wg.Add(1)
	s.mu.Unlock()
	defer s.wg.Done()
	for {
		raw, err := ln.Accept()
		if err != nil {
			if s.ctx.Err() != nil {
				return nil
			}
			return err
		}
		select {
		case physicalSlots <- struct{}{}:
		default:
			raw.Close()
			continue
		}
		if !carrierMemory.tryAcquire(s.cfg.Multipath) {
			releasePhysicalSlot()
			raw.Close()
			continue
		}
		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			raw.Close()
			releaseCarrier(s.cfg.Multipath)
			return nil
		}
		s.wg.Add(1)
		s.mu.Unlock()
		go s.servePeer(raw)
	}
}
func (s *Server) servePeer(raw net.Conn) {
	defer s.wg.Done()
	released := false
	defer func() {
		if !released {
			raw.Close()
			releaseCarrier(s.cfg.Multipath)
		}
	}()
	ctx, cancel := context.WithTimeout(s.ctx, handshakeTimeout)
	defer cancel()
	physicalSocket := raw
	stop := context.AfterFunc(ctx, func() { physicalSocket.Close() })
	defer stop()
	deadline, _ := ctx.Deadline()
	_ = raw.SetDeadline(deadline)
	if ApplyTCP(raw, s.cfg.Mode, s.cfg.BandwidthMbps) != nil {
		return
	}
	if !s.cdnCarrierEnabled() {
		classified, probe, err := splitHTTPProbe(raw, s.cfg.ObfsMode)
		if err != nil {
			return
		}
		if probe {
			// Transfer ownership only after cancelling the handshake timer. It
			// must never close a socket already given to the HTTP cover owner.
			if !stop() {
				return
			}
			_ = raw.SetDeadline(time.Time{})
			if !s.front.listener.offer(classified) {
				return
			}
			released = true
			releaseCarrier(s.cfg.Multipath)
			return
		}
		raw = classified
	}
	shellMode := s.cfg.ObfsMode
	if s.cfg.HTTP2.HTTP2CDNMode {
		shellMode = "none"
	}
	shell, err := obfs.NewServer(&fullWriteConn{Conn: raw}, shellMode, s.cfg.ServerName)
	if err != nil {
		return
	}
	keys, reusable, err := serverKeys(shell, []byte(s.cfg.Seed), shellMode, s.cfg.ServerName, s.cfg.Multipath)
	if err != nil || ctx.Err() != nil {
		return
	}
	if !stop() {
		return
	}
	_ = raw.SetDeadline(time.Time{})
	pctx, pcancel := context.WithCancel(s.ctx)
	shape := nodeWireSeed(s.cfg.Seed, s.cfg.HydraScope, s.cfg.ServerName, s.ln.Addr().String(), s.cfg.ObfsMode+"/"+s.cfg.Mode+"/server/tcp", s.cfg.Profile)
	if s.cfg.HTTP2.HTTP2CDNMode {
		shape = nodeWireSeed(s.cfg.Seed, s.cfg.HydraScope, s.cfg.ServerName, s.ln.Addr().String(), s.cfg.ObfsMode+"/"+s.cfg.Mode+"/server/http2", s.cfg.Profile)
	}
	records, err := newRecordConn(pctx, shell, keys, s.cfg.Hydra, shape, s.limiter, s.cfg.Profile)
	if err != nil {
		pcancel()
		return
	}
	if carrier, ok := raw.(*websocketConn); ok {
		records.wsWriteGuard = carrier.writeGuard
	}
	if s.cfg.WebSocket.WebSocketCDNMode && s.cfg.ObfsMode != "tls" {
		records.enableWebSocketBatch(shape)
	}
	if s.cfg.HTTP2.HTTP2CDNMode {
		if err := records.configureHTTP2(s.cfg.Hydra, shape, shellMode); err != nil {
			pcancel()
			return
		}
	}
	mux, err := smux.Server(records, muxConfigForReceive(carrierMemory.receive(s.cfg.Multipath)))
	if err != nil {
		pcancel()
		return
	}
	p := &physical{multipath: keys.multipath, raw: raw, ctx: pctx, cancel: pcancel, mux: mux, reusable: reusable, server: true, http2: s.cfg.HTTP2.HTTP2CDNMode, done: make(chan struct{}), retired: make(chan *smux.Stream, maxStreams)}
	p.failed = records.failed
	p.onClose = func() { s.mu.Lock(); delete(s.peers, p); s.mu.Unlock(); releaseCarrier(s.cfg.Multipath) }
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		mux.Close()
		pcancel()
		return
	}
	s.peers[p] = struct{}{}
	released = true
	s.mu.Unlock()
	p.start()
	defer func() { p.close(); p.wg.Wait() }()
	count := 0
	for {
		c, err := mux.AcceptStream()
		if err != nil {
			return
		}
		count++
		if !reusable && count > 1 {
			p.retire(c)
			return
		}
		if p.active.Add(1) > maxStreams {
			p.active.Add(-1)
			p.retire(c)
			continue
		}
		select {
		case streamSlots <- struct{}{}:
		default:
			p.active.Add(-1)
			p.retire(c)
			continue
		}
		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			<-streamSlots
			p.active.Add(-1)
			p.retire(c)
			return
		}
		s.wg.Add(1)
		s.mu.Unlock()
		go s.acceptStream(p, c)
	}
}
func (s *Server) acceptStream(p *physical, raw *smux.Stream) {
	defer s.wg.Done()
	_ = raw.SetDeadline(time.Now().Add(handshakeTimeout))
	network, target, err := readOpenWithBond(raw, p.multipath && s.cfg.Multipath)
	if err != nil {
		<-streamSlots
		p.release()
		p.retire(raw)
		return
	}
	bonded := network == "bond"
	if bonded {
		network = "tcp" // Internal attachment bytes use the ordinary stream framing.
	}
	var st *Stream
	st = newStream(raw, p, network, target, false, func() { p.untrack(st); <-streamSlots; p.releaseAfterFIN(network == "tcp" && st.finWritten.Load()) })
	st.bondCarrier = bonded
	if !p.track(st) {
		st.Close()
		return
	}
	if err := writeFull(raw, []byte{0}); err != nil {
		st.Close()
		return
	}
	_ = raw.SetDeadline(time.Time{})
	if bonded {
		s.acceptBond(st)
		return
	}
	select {
	case s.pending <- st:
		if s.ctx.Err() != nil {
			st.Close()
		}
	case <-s.ctx.Done():
		st.Close()
	case <-p.ctx.Done():
		st.Close()
	}
}
func (s *Server) Accept(caller context.Context) (*Stream, error) {
	if caller == nil {
		return nil, errors.New("N(W): missing accept context")
	}
	if s.ctx.Err() != nil {
		return nil, net.ErrClosed
	}
	if caller.Err() != nil {
		return nil, caller.Err()
	}
	select {
	case st := <-s.pending:
		if s.ctx.Err() != nil || caller.Err() != nil {
			st.Close()
			if caller.Err() != nil {
				return nil, caller.Err()
			}
			return nil, net.ErrClosed
		}
		return st, nil
	case <-s.ctx.Done():
		return nil, net.ErrClosed
	case <-caller.Done():
		return nil, caller.Err()
	}
}
func (s *Server) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	s.cancel()
	if s.stop != nil {
		s.stop()
	}
	ln := s.ln
	front := s.front
	h2front := s.h2front
	native := s.native
	bonds := make([]*bondConn, 0, len(s.bonds))
	for _, b := range s.bonds {
		bonds = append(bonds, b.conn)
	}
	peers := make([]*physical, 0, len(s.peers))
	for p := range s.peers {
		peers = append(peers, p)
	}
	s.mu.Unlock()
	if native != nil {
		native.close()
	}
	if ln != nil {
		ln.Close()
	}
	if front != nil {
		front.Close()
	}
	if h2front != nil {
		h2front.Close()
	}
	for _, p := range peers {
		p.close()
	}
	for _, b := range bonds {
		_ = b.Close()
	}
	s.wg.Wait()
	for {
		select {
		case st := <-s.pending:
			st.Close()
		default:
			return nil
		}
	}
}

type fullWriteConn struct{ net.Conn }

func (c *fullWriteConn) Write(p []byte) (int, error) {
	total := 0
	for total < len(p) {
		n, err := c.Conn.Write(p[total:])
		if n < 0 || n > len(p)-total {
			return total, io.ErrShortWrite
		}
		total += n
		if err != nil {
			return total, err
		}
		if n == 0 {
			return total, io.ErrShortWrite
		}
	}
	return total, nil
}
func splitTarget(target string) (string, uint16, error) {
	h, p, err := net.SplitHostPort(target)
	n, e := strconv.Atoi(p)
	if err != nil || e != nil || n < 1 || n > 65535 || !validName(h) {
		return "", 0, errors.New("N(W): invalid target")
	}
	return h, uint16(n), nil
}
func writeOpen(w io.Writer, network, target string) error {
	h, p, err := splitTarget(target)
	if err != nil {
		return err
	}
	cmd := byte(1)
	if network == "udp" {
		// Keep OpenSnell's three-byte UDP ASSOCIATE command unchanged. The
		// authenticated bootstrap packet supplies the initial destination to
		// the parent before any business datagram is forwarded.
		if err := writeFull(w, []byte{1, 6, 0}); err != nil {
			return err
		}
		packet, err := encodeUDPRequest(target, []byte{0})
		if err != nil {
			return err
		}
		return writeLogicalPacket(w, packet)
	}
	data := []byte{1, cmd, 0, byte(len(h))}
	data = append(data, h...)
	data = binary.BigEndian.AppendUint16(data, p)
	return writeFull(w, data)
}
func readOpen(r io.Reader) (string, string, error) {
	return readOpenWithBond(r, false)
}

// Keep the ordinary parser strict for native and nested OPEN readers. Only the
// authenticated physical acceptor can enable the internal attachment command.
func readOpenWithBond(r io.Reader, allowBond bool) (string, string, error) {
	var h [3]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return "", "", err
	}
	if h[0] == 1 && h[2] == 0 && h[1] == bondOpenCommand && allowBond {
		return "bond", "", nil
	}
	if h[0] != 1 || h[2] != 0 || (h[1] != 1 && h[1] != 6) {
		return "", "", errors.New("N(W): invalid Snell command")
	}
	if h[1] == 6 {
		packet, err := readLogicalPacket(r)
		if err != nil {
			return "", "", err
		}
		addr, payload, err := decodeUDPRequest(packet)
		if err != nil || len(payload) != 1 || payload[0] != 0 {
			return "", "", errors.New("N(W): invalid UDP bootstrap")
		}
		return "udp", addr.String(), nil
	}
	var size [1]byte
	if _, err := io.ReadFull(r, size[:]); err != nil {
		return "", "", err
	}
	if size[0] == 0 {
		return "", "", errors.New("N(W): empty Snell host")
	}
	p := make([]byte, int(size[0])+2)
	if _, err := io.ReadFull(r, p); err != nil {
		return "", "", err
	}
	target := net.JoinHostPort(string(p[:len(p)-2]), strconv.Itoa(int(binary.BigEndian.Uint16(p[len(p)-2:]))))
	if _, _, err := splitTarget(target); err != nil {
		return "", "", err
	}
	network := "tcp"
	if h[1] == 6 {
		network = "udp"
	}
	return network, target, nil
}
