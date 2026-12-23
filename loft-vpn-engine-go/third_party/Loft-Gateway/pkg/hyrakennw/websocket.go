package hyrakennw

import (
	"cmp"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"
	"loft.local/trafficprofile"
)

const DefaultWebSocketPath = "/hyraken.nw/ws"
const websocketMessageLimit = 64 << 10

// The CDN switch changes only the physical carrier. Its zero value retains
// direct OpenSnell. Outer certificate verification is disabled only by the
// explicit client option; the hybrid handshake is always authenticated.
type WebSocketOptions struct {
	WebSocketCDNMode bool           `json:"websocket_cdn_mode,omitempty"`
	WSPath           string         `json:"ws_path,omitempty"`
	WSHost           string         `json:"ws_host,omitempty"`
	WSServerName     string         `json:"ws_server_name,omitempty"`
	AllowInsecure    bool           `json:"allow_insecure,omitempty"`
	RootCAs          *x509.CertPool `json:"-"` // optional explicit trust roots for local TLS fixtures
	originTLS        *tls.Config
	fallback         http.Handler
}

func NormalizeWebSocket(options *WebSocketOptions, fallbackHost string) error {
	if !options.WebSocketCDNMode {
		*options = WebSocketOptions{}
		return nil
	}
	if options.WSPath == "" {
		options.WSPath = DefaultWebSocketPath
	}
	if len(options.WSPath) > 256 || !strings.HasPrefix(options.WSPath, "/") {
		return errors.New("N(W): invalid WebSocket path")
	}
	for _, r := range options.WSPath {
		if r <= 32 || r == 127 || strings.ContainsRune("?#\\", r) {
			return errors.New("N(W): invalid WebSocket path")
		}
	}
	options.WSHost = cmp.Or(options.WSHost, options.WSServerName, fallbackHost)
	options.WSServerName = cmp.Or(options.WSServerName, options.WSHost)
	if !validName(options.WSHost) || !validName(options.WSServerName) {
		return errors.New("N(W): invalid WebSocket Host or TLS Server Name")
	}
	return nil
}

type websocketConn struct {
	conn            *websocket.Conn
	writeGuard      *websocketDeadlineConn
	reader          io.Reader
	readMu, writeMu sync.Mutex
}

func newWebSocketConn(conn *websocket.Conn, guard *websocketDeadlineConn) *websocketConn {
	conn.SetReadLimit(websocketMessageLimit)
	_ = guard.applicationDeadline(time.Time{})
	return &websocketConn{conn: conn, writeGuard: guard}
}

// Gorilla's write deadline field belongs to its single writer and cannot be
// changed concurrently with WriteMessage. Keep application deadlines at the
// physical socket instead, so setting an expired deadline interrupts a blocked
// write immediately and later message writes cannot clear that deadline.
type websocketDeadlineConn struct {
	net.Conn
	mu               sync.Mutex
	managed          bool
	deadline         time.Time
	recordDeadline   time.Time
	protocolDeadline time.Time
}

func (c *websocketDeadlineConn) websocketGuard() *websocketDeadlineConn { return c }
func (c *websocketDeadlineConn) SetWriteDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.protocolDeadline = t
	if c.managed {
		t = minWebSocketDeadline(t, c.deadline, c.recordDeadline)
	}
	return c.Conn.SetWriteDeadline(t)
}
func (c *websocketDeadlineConn) applicationDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.managed, c.deadline = true, t
	return c.Conn.SetWriteDeadline(minWebSocketDeadline(t, c.protocolDeadline, c.recordDeadline))
}

// Record writes have a finite operation budget, independent of an explicit
// application deadline. Retiring that budget must preserve a concurrent Pong's
// own deadline and any caller cancellation. Otherwise an idle Ping can inherit
// an expired completed write and permanently poison Gorilla's single writer.
// The record writer is serialized; protocol/caller deadline changes use mu.
func (c *websocketDeadlineConn) recordWriteDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.managed, c.recordDeadline = true, t
	return c.Conn.SetWriteDeadline(minWebSocketDeadline(t, c.deadline, c.protocolDeadline))
}

func minWebSocketDeadline(t time.Time, other ...time.Time) time.Time {
	for _, deadline := range other {
		if !deadline.IsZero() && (t.IsZero() || deadline.Before(t)) {
			t = deadline
		}
	}
	return t
}

func (c *websocketConn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	c.readMu.Lock()
	defer c.readMu.Unlock()
	for {
		if c.reader == nil {
			kind, reader, err := c.conn.NextReader()
			if err != nil {
				return 0, err
			}
			if kind != websocket.BinaryMessage {
				_ = c.Close()
				return 0, errors.New("N(W): binary WebSocket message required")
			}
			c.reader = reader
		}
		n, err := c.reader.Read(p)
		if err == io.EOF {
			c.reader = nil
			if n > 0 {
				return n, nil
			}
			continue
		}
		return n, err
	}
}

func (c *websocketConn) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	total := 0
	for total < len(p) {
		end := min(len(p), total+websocketMessageLimit)
		if err := c.conn.WriteMessage(websocket.BinaryMessage, p[total:end]); err != nil {
			_ = c.Close()
			return total, err
		}
		total = end
	}
	return total, nil
}
func (c *websocketConn) Close() error         { return c.conn.Close() }
func (c *websocketConn) LocalAddr() net.Addr  { return c.conn.LocalAddr() }
func (c *websocketConn) RemoteAddr() net.Addr { return c.conn.RemoteAddr() }
func (c *websocketConn) SetDeadline(t time.Time) error {
	return errors.Join(c.conn.SetReadDeadline(t), c.writeGuard.applicationDeadline(t))
}
func (c *websocketConn) SetReadDeadline(t time.Time) error { return c.conn.SetReadDeadline(t) }
func (c *websocketConn) SetWriteDeadline(t time.Time) error {
	return c.writeGuard.applicationDeadline(t)
}

func websocketHost(host string) string {
	if net.ParseIP(host) != nil && strings.Contains(host, ":") {
		return "[" + host + "]"
	}
	return host
}

func (c *Client) dialWebSocket(ctx context.Context) (net.Conn, error) {
	if c.ech == nil {
		return c.dialWebSocketOnce(ctx)
	}
	setup, cancel := context.WithTimeout(ctx, handshakeTimeout)
	defer cancel()
	stopParent := context.AfterFunc(c.ctx, cancel)
	defer stopParent()
	for attempt := 0; ; attempt++ {
		conn, err := c.dialWebSocketOnce(setup)
		if attempt != 0 || !c.retryECH(setup, err) {
			return conn, err
		}
	}
}

func (c *Client) dialWebSocketOnce(ctx context.Context) (net.Conn, error) {
	phaseStarted := time.Now()
	// The managed parent still owns endpoint DNS, routing, source binding and
	// raw socket tuning. Gorilla's environment proxy path is deliberately nil.
	options := c.cfg.WebSocket
	var guard *websocketDeadlineConn
	var stopDial func() bool
	defer func() {
		if stopDial != nil {
			stopDial()
		}
	}()
	dialer := websocket.Dialer{Proxy: nil, HandshakeTimeout: handshakeTimeout,
		// A complete bounded message fits in the client's masking buffer. A
		// smaller buffer imposes the same 16-KiB continuation frames on every
		// node, hiding Hydra's message geometry. This is a ceiling, not a target;
		// small writes still flush immediately with fresh RFC6455 masks.
		ReadBufferSize: 4096, WriteBufferSize: websocketMessageLimit, EnableCompression: false,
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, ServerName: options.WSServerName, RootCAs: options.RootCAs,
			InsecureSkipVerify: options.AllowInsecure, // Explicit outer TLS choice; the inner HMAC/KEM is unchanged.
			VerifyConnection: func(state tls.ConnectionState) error {
				stage := "tls_verified"
				if options.AllowInsecure {
					stage = "tls_unverified"
				}
				logPhase(c.cfg.HydraScope, stage, phaseStarted, nil, 0)
				if state.ECHAccepted {
					logPhase(c.cfg.HydraScope, "ech_accepted", phaseStarted, nil, 0)
				}
				return nil
			}},
		NetDialContext: func(dialContext context.Context, network, _ string) (net.Conn, error) {
			raw, err := c.cfg.DialContext(dialContext, "tcp", c.cfg.Server)
			if err == nil && raw == nil {
				err = errors.New("N(W): missing WebSocket socket")
			}
			if err == nil {
				err = ApplyTCP(raw, c.cfg.Mode, c.cfg.BandwidthMbps)
			}
			logPhase(c.cfg.HydraScope, "tcp_dial", phaseStarted, err, 0)
			if err != nil {
				if raw != nil {
					_ = raw.Close()
				}
				return nil, err
			}
			// Slice the raw outgoing TCP prefix before TLS. Applying the
			// policy above websocketConn would create one WS message per
			// tiny slice instead of preserving the carrier's framing.
			raw = trafficprofile.WrapTCPWithBudget(raw, c.cfg.Profile, 64, 512)
			// Gorilla observes cancellation during dial/TLS, but not while
			// reading HTTP 101. Watch the outer operation context here; its
			// internal timeout child is cancelled on successful handoff.
			stopDial = context.AfterFunc(ctx, func() { _ = raw.Close() })
			guard = &websocketDeadlineConn{Conn: raw}
			return guard, nil
		},
	}
	if err := c.configureECH(ctx, dialer.TLSClientConfig); err != nil {
		return nil, err
	}
	// A limit below TLS would count ciphertext and handshake bytes, not HTTP
	// headers. Own the same verified TLS handshake, then bound only the plaintext
	// Upgrade prefix before handing the connection to Gorilla's normal parser.
	dialer.NetDialTLSContext = func(dialContext context.Context, network, address string) (net.Conn, error) {
		raw, err := dialer.NetDialContext(dialContext, network, address)
		if err != nil {
			return nil, err
		}
		tlsConn := tls.Client(raw, dialer.TLSClientConfig)
		if err := tlsConn.HandshakeContext(dialContext); err != nil {
			_ = raw.Close()
			return nil, err
		}
		return &websocketUpgradeConn{Conn: tlsConn, remaining: websocketUpgradeHeaderLimit}, nil
	}
	endpoint := url.URL{Scheme: "wss", Host: c.cfg.Server, Path: options.WSPath}
	conn, response, err := dialer.DialContext(ctx, endpoint.String(), http.Header{"Host": []string{websocketHost(options.WSHost)}})
	status := 0
	if response != nil {
		status = response.StatusCode
	}
	logPhase(c.cfg.HydraScope, "ws_upgrade", phaseStarted, err, status)
	if response != nil && response.Body != nil {
		_ = response.Body.Close()
	}
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return newWebSocketConn(conn, guard), nil
}
