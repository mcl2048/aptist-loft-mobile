package hyrakennw

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"
	"loft.local/trafficprofile/coverhttp"
)

// Both plaintext cover and WS use a standard bounded HTTP server. It has no
// business target dialer. A successful WS upgrade still needs the complete
// N(W) hybrid handshake before any target can be admitted.
type httpFront struct {
	ctx       context.Context
	cancel    context.CancelFunc
	http      *http.Server
	listener  *frontListener
	data      *frontQueue
	options   WebSocketOptions
	mode      string
	bandwidth uint64
	mu        sync.Mutex
	closed    bool
	requests  chan struct{}
	handlers  sync.WaitGroup
	done      chan struct{}
	once      sync.Once
}

func newHTTPFront(parent context.Context, raw net.Listener, options WebSocketOptions, mode string, bandwidth uint64, observer func(context.Context, netip.AddrPort)) *httpFront {
	ctx, cancel := context.WithCancel(parent)
	limit := 8
	if raw != nil {
		limit += protocolResources.physical
	}
	f := &httpFront{ctx: ctx, cancel: cancel, options: options, mode: mode, bandwidth: bandwidth, requests: make(chan struct{}, 8), done: make(chan struct{})}
	f.listener = newFrontListener(ctx, raw, limit)
	if options.originTLS != nil {
		f.listener.wrap = func(c net.Conn) net.Conn { return &websocketOriginConn{Conn: c, ctx: ctx, config: options.originTLS} }
	}
	f.listener.configure = func(c net.Conn) error { return ApplyTCP(c, mode, bandwidth) }
	if raw != nil {
		f.data = newFrontQueue(ctx, raw.Addr())
	}
	base := coverhttp.WithObserver(ctx, func(peer netip.AddrPort) {
		if observer != nil {
			observer(ctx, peer)
		}
	})
	f.http = &http.Server{Handler: http.HandlerFunc(f.serveHTTP), ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 3 * time.Second, WriteTimeout: 2 * time.Second, IdleTimeout: 5 * time.Second, MaxHeaderBytes: 8 << 10,
		BaseContext: func(net.Listener) context.Context { return base }, ConnContext: coverhttp.ConnContext, ErrorLog: log.New(io.Discard, "", 0)}
	if options.originTLS != nil {
		f.http.ReadHeaderTimeout, f.http.ReadTimeout = handshakeTimeout, handshakeTimeout
	}
	go func() {
		defer close(f.done)
		_ = f.http.Serve(f.listener)
		f.cancel()
		_ = f.listener.Close()
		if f.data != nil {
			_ = f.data.Close()
		}
	}()
	return f
}

func (f *httpFront) Close() {
	f.once.Do(func() {
		f.mu.Lock()
		f.closed = true
		f.mu.Unlock()
		f.cancel()
		_ = f.listener.Close()
		if f.data != nil {
			_ = f.data.Close()
		}
		_ = f.http.Close()
		<-f.done
		f.handlers.Wait()
	})
}

func (f *httpFront) serveHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	if f.closed || f.ctx.Err() != nil {
		f.mu.Unlock()
		return
	}
	f.handlers.Add(1)
	f.mu.Unlock()
	defer f.handlers.Done()
	select {
	case f.requests <- struct{}{}:
		defer func() { <-f.requests }()
	default:
		controller := http.NewResponseController(w)
		_ = controller.SetReadDeadline(time.Now())
		_ = controller.SetWriteDeadline(time.Now().Add(2 * time.Second))
		r.Close = true
		w.Header().Set("Connection", "close")
		w.Header().Set("Cache-Control", "no-store")
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return
	}
	if f.options.WebSocketCDNMode && r.Method == http.MethodGet && r.URL.Path == f.options.WSPath && websocket.IsWebSocketUpgrade(r) {
		// WSHost is the client's outer authority, not an origin routing key:
		// a trusted edge can rewrite it. This fixed listener still requires
		// the inner authenticated Name/Seed and never trusts forwarded peers.
		upgrader := websocket.Upgrader{HandshakeTimeout: 3 * time.Second, ReadBufferSize: 4096, WriteBufferSize: 16 << 10, EnableCompression: false}
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		owner, ok := conn.UnderlyingConn().(interface{ websocketGuard() *websocketDeadlineConn })
		if !ok || owner.websocketGuard() == nil {
			_ = conn.Close()
			return
		}
		if !f.data.offer(newWebSocketConn(conn, owner.websocketGuard())) {
			_ = conn.Close()
		}
		return
	}
	if servePageFallback(f.options.fallback, w, r, f.options.WSPath) {
		return
	}
	if r.URL.Path == "/" {
		r = r.Clone(r.Context())
		r.URL.Path = "/api/v1/status"
		r.URL.RawPath = ""
	}
	coverhttp.ServeFinance(w, r)
	coverhttp.Reject(r.Context())
}

type frontQueue struct {
	ctx     context.Context
	cancel  context.CancelFunc
	queue   chan net.Conn
	address net.Addr
	once    sync.Once
	mu      sync.Mutex
	closed  bool
}

func newFrontQueue(parent context.Context, address net.Addr) *frontQueue {
	ctx, cancel := context.WithCancel(parent)
	return &frontQueue{ctx: ctx, cancel: cancel, queue: make(chan net.Conn, 8), address: address}
}
func (q *frontQueue) offer(c net.Conn) bool {
	// Admission and draining share one owner. An Upgrade must never enqueue
	// after Close has drained the queue and relinquished its sockets.
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.closed || q.ctx.Err() != nil {
		return false
	}
	select {
	case q.queue <- c:
		return true
	default:
		return false
	}
}
func (q *frontQueue) Accept() (net.Conn, error) {
	select {
	case <-q.ctx.Done():
		return nil, net.ErrClosed
	case c := <-q.queue:
		if q.ctx.Err() != nil {
			_ = c.Close()
			return nil, net.ErrClosed
		}
		return c, nil
	}
}
func (q *frontQueue) Addr() net.Addr { return q.address }
func (q *frontQueue) Close() error {
	q.once.Do(func() {
		q.mu.Lock()
		defer q.mu.Unlock()
		q.closed = true
		q.cancel()
		for {
			select {
			case c := <-q.queue:
				_ = c.Close()
			default:
				return
			}
		}
	})
	return nil
}

type frontListener struct {
	ctx         context.Context
	cancel      context.CancelFunc
	raw         net.Listener
	queue       chan net.Conn
	limit       int
	mu          sync.Mutex
	closed      bool
	connections map[*frontConn]struct{}
	configure   func(net.Conn) error
	wrap        func(net.Conn) net.Conn
}
type frontConn struct {
	net.Conn
	owner *frontListener
	once  sync.Once
}

func newFrontListener(parent context.Context, raw net.Listener, limit int) *frontListener {
	ctx, cancel := context.WithCancel(parent)
	return &frontListener{ctx: ctx, cancel: cancel, raw: raw, queue: make(chan net.Conn, 8), limit: limit, connections: make(map[*frontConn]struct{})}
}
func (l *frontListener) own(c net.Conn) *frontConn {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed || len(l.connections) >= l.limit {
		return nil
	}
	if l.raw != nil {
		if l.wrap != nil {
			c = l.wrap(c)
		}
		c = &websocketDeadlineConn{Conn: c}
	}
	owned := &frontConn{Conn: c, owner: l}
	l.connections[owned] = struct{}{}
	return owned
}
func (l *frontListener) offer(c net.Conn) bool {
	owned := l.own(c)
	if owned == nil {
		return false
	}
	select {
	case l.queue <- owned:
		return true
	default:
		_ = owned.Close()
		return false
	}
}
func (l *frontListener) Accept() (net.Conn, error) {
	if l.raw == nil {
		select {
		case <-l.ctx.Done():
			return nil, net.ErrClosed
		case c := <-l.queue:
			if l.ctx.Err() != nil {
				_ = c.Close()
				return nil, net.ErrClosed
			}
			return c, nil
		}
	}
	for {
		c, err := l.raw.Accept()
		if err != nil {
			return nil, err
		}
		if l.configure != nil {
			if err := l.configure(c); err != nil {
				_ = c.Close()
				continue
			}
		}
		owned := l.own(c)
		if owned == nil {
			_ = c.Close()
			if l.ctx.Err() != nil {
				return nil, net.ErrClosed
			}
			continue
		}
		return owned, nil
	}
}
func (l *frontListener) Addr() net.Addr {
	if l.raw != nil {
		return l.raw.Addr()
	}
	return address("127.0.0.1:0")
}
func (l *frontListener) Close() error {
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		return nil
	}
	l.closed = true
	var all []*frontConn
	for c := range l.connections {
		all = append(all, c)
	}
	l.mu.Unlock()
	l.cancel()
	var err error
	if l.raw != nil {
		err = l.raw.Close()
	}
	for _, c := range all {
		_ = c.Close()
	}
	return err
}
func (c *frontConn) Close() error {
	var err error
	c.once.Do(func() { err = c.Conn.Close(); c.owner.mu.Lock(); delete(c.owner.connections, c); c.owner.mu.Unlock() })
	return err
}
func (c *frontConn) websocketGuard() *websocketDeadlineConn {
	guard, _ := c.Conn.(*websocketDeadlineConn)
	return guard
}

type prefixConn struct {
	net.Conn
	reader io.Reader
}

func (c *prefixConn) Read(p []byte) (int, error) { return c.reader.Read(p) }

// The original HTTP shell itself is GET+Upgrade+Sec-WebSocket-Key. Its absence
// of Sec-WebSocket-Version distinguishes it from RFC6455; path alone cannot.
func splitHTTPProbe(raw net.Conn, mode string) (net.Conn, bool, error) {
	reader := bufio.NewReaderSize(raw, 8192)
	prefix, err := reader.Peek(4)
	if err != nil {
		return nil, false, err
	}
	method := string(prefix)
	if method != "GET " && method != "POST" && method != "HEAD" && method != "OPTI" && method != "PUT " && method != "DELE" && method != "PATC" {
		return &prefixConn{Conn: raw, reader: reader}, false, nil
	}
	var header []byte
	for len(header) < 8192 {
		line, err := reader.ReadSlice('\n')
		if err != nil {
			return nil, false, err
		}
		if len(header)+len(line) > 8192 {
			return nil, false, errors.New("N(W): HTTP probe header exceeds limit")
		}
		header = append(header, line...)
		if bytes.HasSuffix(header, []byte("\r\n\r\n")) {
			break
		}
	}
	request, err := http.ReadRequest(bufio.NewReader(bytes.NewReader(header)))
	if err != nil {
		return nil, false, err
	}
	conn := &prefixConn{Conn: raw, reader: io.MultiReader(bytes.NewReader(header), reader)}
	legacy := mode == "http" && strings.EqualFold(request.Header.Get("Upgrade"), "websocket") && request.Header.Get("Sec-WebSocket-Version") == ""
	return conn, !legacy, nil
}
