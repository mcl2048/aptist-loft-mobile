package hyrakennw

import (
	"context"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"time"

	"loft.local/trafficprofile/coverhttp"
)

type h2Session struct {
	conn   *h2Conn
	upload sync.Mutex
	next   uint64
}

type http2Front struct {
	ctx        context.Context
	cancel     context.CancelFunc
	listener   *frontListener
	http       *http.Server
	data       *frontQueue
	seed, path string
	requests   chan struct{}
	mu         sync.Mutex
	live       map[h2ID]*h2Session
	seen       map[h2ID]int64
	closed     bool
	once       sync.Once
	done       chan struct{}
	handlers   sync.WaitGroup
	traceScope string
	fallback   http.Handler
}

func newHTTP2Front(parent context.Context, raw net.Listener, options HTTP2Options, seed, mode string, bandwidth uint64, observer func(context.Context, netip.AddrPort), traceScope ...string) (*http2Front, error) {
	if raw == nil || !options.HTTP2CDNMode {
		return nil, errors.New("N(W): missing HTTP/2 origin")
	}
	if err := NormalizeHTTP2(&options, ""); err != nil {
		return nil, err
	}
	cert, err := HTTP2OriginCertificate(seed, options.H2ServerName)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(parent)
	front := &http2Front{
		ctx: ctx, cancel: cancel, data: newFrontQueue(ctx, raw.Addr()),
		listener: newFrontListener(ctx, raw, protocolResources.physical+8),
		seed:     seed, path: options.H2Path, requests: make(chan struct{}, 2*protocolResources.physical+8),
		live: make(map[h2ID]*h2Session), seen: make(map[h2ID]int64), done: make(chan struct{}),
		fallback: options.fallback,
	}
	if len(traceScope) != 0 {
		front.traceScope = traceScope[0]
	}
	front.listener.configure = func(conn net.Conn) error { return ApplyTCP(conn, mode, bandwidth) }
	base := coverhttp.WithObserver(ctx, func(peer netip.AddrPort) {
		if observer != nil {
			observer(ctx, peer)
		}
	})
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	protocols.SetHTTP2(true)
	front.http = &http.Server{
		Handler: http.HandlerFunc(front.serveHTTP), Protocols: protocols, HTTP2: h2OriginSettings(),
		TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12},
		// net/http also uses this clock for TLS. Keep H2 origin setup inside
		// the protocol's existing 8-second budget, including weak first flights.
		ReadHeaderTimeout: handshakeTimeout, IdleTimeout: 45 * time.Second, MaxHeaderBytes: 8 << 10,
		BaseContext: func(net.Listener) context.Context { return base },
		ConnContext: coverhttp.ConnContext, ErrorLog: log.New(io.Discard, "", 0),
	}
	context.AfterFunc(ctx, front.Close)
	go func() {
		defer close(front.done)
		_ = front.http.ServeTLS(front.listener, "", "")
		cancel()
	}()
	return front, nil
}

func (front *http2Front) Close() {
	front.once.Do(func() {
		front.mu.Lock()
		front.closed = true
		front.mu.Unlock()
		front.cancel()
		_ = front.listener.Close()
		_ = front.data.Close()
		_ = front.http.Close()
		<-front.done
		front.handlers.Wait()
	})
}

func (front *http2Front) serveHTTP(writer http.ResponseWriter, req *http.Request) {
	front.mu.Lock()
	if front.closed || front.ctx.Err() != nil {
		front.mu.Unlock()
		return
	}
	front.handlers.Add(1)
	front.mu.Unlock()
	defer front.handlers.Done()
	select {
	case front.requests <- struct{}{}:
		defer func() { <-front.requests }()
	default:
		writer.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	if req.ProtoMajor == 2 && req.URL.Path == front.path && req.URL.RawQuery == "" && !req.URL.ForceQuery && len(req.Header.Values("Early-Data")) == 0 {
		id, sequence, valid := verifyH2Authorization(front.seed, req, time.Now().Unix())
		if valid && coverhttp.Authenticate(req.Context()) {
			writer.Header().Set("Cache-Control", "no-store, no-transform")
			switch req.Method {
			case http.MethodGet:
				if sequence != 0 || req.ContentLength > 0 || req.ContentLength < -1 {
					writer.WriteHeader(http.StatusBadRequest)
					return
				}
				if req.ContentLength == -1 {
					// A proxy can forward a bodyless GET as an unknown-length
					// stream. Verify its actual empty EOF before publishing a
					// carrier; even one byte or a stalled body is rejected.
					controller := http.NewResponseController(writer)
					if req.Body == nil || controller.SetReadDeadline(time.Now().Add(3*time.Second)) != nil {
						writer.WriteHeader(http.StatusBadRequest)
						return
					}
					var extra [1]byte
					count, err := io.ReadFull(req.Body, extra[:])
					if count != 0 || err != io.EOF || controller.SetReadDeadline(time.Time{}) != nil {
						writer.WriteHeader(http.StatusBadRequest)
						return
					}
				}
				front.download(writer, req, id)
				return
			case http.MethodPost:
				front.upload(writer, req, id, sequence)
				return
			}
		}
	}
	controller := http.NewResponseController(writer)
	_ = controller.SetReadDeadline(time.Now().Add(3 * time.Second))
	_ = controller.SetWriteDeadline(time.Now().Add(2 * time.Second))
	if servePageFallback(front.fallback, writer, req, front.path) {
		return
	}
	if req.URL.Path == "/" {
		req = req.Clone(req.Context())
		req.URL.Path, req.URL.RawPath = "/api/v1/status", ""
	}
	coverhttp.ServeFinance(writer, req)
	coverhttp.Reject(req.Context())
}

func (front *http2Front) register(id h2ID, session *h2Session) int {
	front.mu.Lock()
	defer front.mu.Unlock()
	now := time.Now().Unix()
	if front.live[id] != nil || front.seen[id] >= now {
		return http.StatusConflict
	}
	limit := (protocolResources.physical + cap(front.data.queue)) * 64
	if len(front.seen) >= limit {
		for key, expiry := range front.seen {
			if expiry < now {
				delete(front.seen, key)
			}
		}
	}
	if front.closed || len(front.live) >= protocolResources.physical || len(front.seen) >= limit {
		return http.StatusServiceUnavailable
	}
	front.live[id] = session
	front.seen[id] = now + 2*h2TokenSeconds
	return http.StatusOK
}

func (front *http2Front) download(writer http.ResponseWriter, req *http.Request, id h2ID) {
	peer, err := netip.ParseAddrPort(req.RemoteAddr)
	if err != nil {
		writer.WriteHeader(http.StatusBadRequest)
		return
	}
	conn := newH2Conn(req.Context(), front.data.Addr(), net.TCPAddrFromAddrPort(peer))
	conn.trace, conn.traceScope, conn.traceStarted = phaseDetails{Carrier: hex.EncodeToString(id[:]), Peer: phaseAddress(conn.RemoteAddr())}, front.traceScope, time.Now()
	defer conn.Close()
	controller := http.NewResponseController(writer)
	conn.send = func(data []byte) error {
		if count, err := writer.Write(data); err != nil {
			return err
		} else if count != len(data) {
			return io.ErrShortWrite
		}
		return controller.Flush()
	}
	session := &h2Session{conn: conn, next: 1}
	if status := front.register(id, session); status != http.StatusOK {
		writer.WriteHeader(status)
		return
	}
	defer func() {
		front.mu.Lock()
		delete(front.live, id)
		front.mu.Unlock()
	}()
	conn.writeMu.Lock()
	if !front.data.offer(conn) {
		conn.writeMu.Unlock()
		writer.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	writer.Header().Set("Content-Type", h2ContentType)
	writer.WriteHeader(http.StatusOK)
	// Intermediaries may hold empty response headers until the first body
	// byte. Echo the authenticated session ID before waiting for the client
	// hello, breaking that GET/POST startup dependency without another RTT.
	// The client strips this carrier-only preface before the unchanged keys.
	_ = controller.SetWriteDeadline(time.Now().Add(handshakeTimeout))
	var readyErr error
	if count, err := writer.Write(id[:]); err != nil {
		readyErr = err
		conn.cancel(err)
	} else if count != len(id) {
		readyErr = io.ErrShortWrite
		conn.cancel(io.ErrShortWrite)
	} else if err := controller.Flush(); err != nil {
		readyErr = err
		conn.cancel(err)
	}
	conn.logHTTP2("h2_origin_preface", readyErr, http.StatusOK, 0, len(id))
	_ = controller.SetWriteDeadline(time.Time{})
	conn.writeMu.Unlock()
	<-conn.ctx.Done()
	if !conn.writeMu.TryLock() {
		_ = controller.SetWriteDeadline(time.Now())
		conn.writeMu.Lock()
	}
	conn.writeMu.Unlock()
}

func (front *http2Front) upload(writer http.ResponseWriter, req *http.Request, id h2ID, sequence uint64) {
	front.mu.Lock()
	session := front.live[id]
	front.mu.Unlock()
	if session == nil || session.conn.ctx.Err() != nil {
		writer.WriteHeader(http.StatusGone)
		return
	}
	if !session.upload.TryLock() {
		writer.WriteHeader(http.StatusConflict)
		return
	}
	defer session.upload.Unlock()
	if sequence == 0 || sequence != session.next {
		writer.WriteHeader(http.StatusConflict)
		return
	}
	conn := session.conn
	if req.ContentLength <= 0 || req.ContentLength > h2ChunkSize || !h2Binary(req.Header) {
		_ = conn.Close()
		writer.WriteHeader(http.StatusBadRequest)
		return
	}
	controller := http.NewResponseController(writer)
	deadline := time.Now().Add(handshakeTimeout)
	_ = controller.SetReadDeadline(deadline)
	stop := context.AfterFunc(conn.ctx, func() { _ = req.Body.Close() })
	defer stop()
	data := make([]byte, req.ContentLength)
	var extra [1]byte
	_, err := io.ReadFull(req.Body, data)
	if err == nil {
		if count, tail := req.Body.Read(extra[:]); count != 0 || tail != io.EOF {
			err = io.ErrUnexpectedEOF
		}
	}
	if err != nil {
		conn.logHTTP2("h2_origin_upload_error", err, http.StatusBadRequest, sequence, len(data))
		conn.cancel(err)
		writer.WriteHeader(http.StatusBadRequest)
		return
	}
	select {
	case conn.incoming <- data:
		session.next++
	case <-req.Context().Done():
		conn.cancel(req.Context().Err())
		return
	case <-conn.ctx.Done():
		writer.WriteHeader(http.StatusGone)
		return
	case <-time.After(time.Until(deadline)):
		conn.cancel(context.DeadlineExceeded)
		writer.WriteHeader(http.StatusRequestTimeout)
		return
	}
	writer.WriteHeader(http.StatusNoContent)
}
