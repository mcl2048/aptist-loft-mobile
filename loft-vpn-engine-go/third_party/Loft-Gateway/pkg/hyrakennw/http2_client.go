package hyrakennw

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"sync"
	"time"

	"loft.local/trafficprofile"
)

func (client *Client) dialHTTP2Attempt(setupCtx context.Context, endpointAddress string, edge bool) (net.Conn, error) {
	if client.ech == nil {
		return client.dialHTTP2Once(setupCtx, endpointAddress, edge)
	}
	setup, cancel := context.WithTimeout(setupCtx, handshakeTimeout)
	defer cancel()
	for attempt := 0; ; attempt++ {
		conn, err := client.dialHTTP2Once(setup, endpointAddress, edge)
		if attempt != 0 || !client.retryECH(setup, err) {
			return conn, err
		}
	}
}

func (client *Client) dialHTTP2Once(setupCtx context.Context, endpointAddress string, edge bool) (net.Conn, error) {
	started := time.Now()
	var id h2ID
	if _, err := rand.Read(id[:]); err != nil {
		return nil, err
	}
	details := phaseDetails{Carrier: hex.EncodeToString(id[:])}
	phase := func(stage string, err error, status int) {
		logPhase(client.cfg.HydraScope, stage, started, err, status, details)
	}
	setup, cancel := context.WithTimeout(setupCtx, handshakeTimeout)
	defer cancel()
	stopParent := context.AfterFunc(client.ctx, cancel)
	defer stopParent()
	options := client.cfg.HTTP2
	config := &tls.Config{ServerName: options.H2ServerName, RootCAs: options.RootCAs,
		InsecureSkipVerify: options.AllowInsecure, ClientSessionCache: client.h2Sessions,
		NextProtos: []string{"h2"}, MinVersion: tls.VersionTLS12}
	if edge {
		config.ClientSessionCache = client.h3Sessions
		config.NextProtos, config.MinVersion = []string{"h3"}, tls.VersionTLS13
	}
	// Resolve public keys before opening TCP/UDP. In particular, DNS latency
	// must not consume the parent's QUIC first-packet silence budget.
	if err := client.configureECH(setup, config); err != nil {
		return nil, err
	}
	dial := client.cfg.DialContext
	if options.EdgeHTTP3 && !edge {
		dial = client.cfg.DialEdgeHTTP2
	}
	network := "tcp"
	if edge && client.cfg.MobileReserve != nil {
		network = "udp"
	}
	raw, err := dial(setup, network, endpointAddress)
	if err == nil && raw == nil {
		err = errors.New("N(W): missing HTTP/2 socket")
	}
	if err == nil && !edge {
		err = ApplyTCP(raw, client.cfg.Mode, client.cfg.BandwidthMbps)
	}
	if raw != nil {
		details.IPC = phaseAddress(raw.LocalAddr())
	}
	phase("tcp_dial", err, 0)
	if err != nil {
		if raw != nil {
			_ = raw.Close()
		}
		return nil, err
	}
	if !edge {
		raw = trafficprofile.WrapTCPWithBudget(raw, client.cfg.Profile, 64, 512)
	}
	conn := newH2Conn(client.ctx, raw.LocalAddr(), raw.RemoteAddr())
	conn.trace, conn.traceScope, conn.traceStarted = details, client.cfg.HydraScope, started
	if !edge {
		conn.closeRaw = sync.OnceFunc(func() { _ = raw.Close() })
		context.AfterFunc(conn.ctx, conn.closeRaw)
	}
	stopSetup := context.AfterFunc(setup, func() { conn.cancel(setup.Err()) })
	delivered := false
	defer func() {
		if !delivered {
			stopSetup()
			_ = conn.Close()
		}
	}()
	owner, err := client.openSplitHTTP(setup, conn, raw, edge, config)
	if err != nil {
		_ = raw.Close()
		return nil, err
	}
	details = conn.trace
	// The QUIC owner sends CONNECTION_CLOSE over the packet bridge before
	// closing IPC. Closing raw independently races that final datagram.
	conn.closeOwner = sync.OnceFunc(func() { _ = owner.Close() })
	context.AfterFunc(conn.ctx, conn.closeOwner)
	endpointURL := url.URL{Scheme: "https", Host: websocketHost(options.H2Host), Path: options.H2Path}
	endpoint := endpointURL.String()
	request := func(ctx context.Context, method string, sequence uint64, data []byte) (*http.Response, error) {
		req, err := http.NewRequestWithContext(ctx, method, endpoint, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Authorization", h2Authorization(client.cfg.Seed, method, options.H2Path, id, sequence, time.Now().Unix()))
		req.Header.Set("Accept-Encoding", "identity")
		req.Header.Set("Cache-Control", "no-store, no-transform")
		if data != nil {
			req.Body = io.NopCloser(bytes.NewReader(data))
			req.ContentLength = int64(len(data))
			req.Header.Set("Content-Type", h2ContentType)
		}
		return owner.RoundTrip(req)
	}
	downloadStarted := time.Now()
	response, err := request(conn.ctx, http.MethodGet, 0, nil)
	status := 0
	if response != nil {
		status = response.StatusCode
	}
	phase("h2_get", err, status)
	if err != nil {
		if setup.Err() != nil {
			return nil, setup.Err()
		}
		return nil, err
	}
	if !conn.expectedHTTPVersion(response) || response.StatusCode != http.StatusOK || response.ContentLength != -1 || !h2Binary(response.Header) {
		_ = response.Body.Close()
		err := errors.New("N(W): invalid HTTP/2 download response")
		phase("h2_download_rejected", err, status)
		return nil, err
	}
	// Consume the origin's carrier-only first body bytes in the existing
	// setup budget. They release intermediaries that hold empty GET headers;
	// no preface bytes reach the original hybrid handshake or record reader.
	var ready h2ID
	if _, err := io.ReadFull(response.Body, ready[:]); err != nil {
		phase("h2_preface", err, status)
		_ = response.Body.Close()
		return nil, err
	}
	if ready != id {
		_ = response.Body.Close()
		err := errors.New("N(W): invalid HTTP/2 carrier preface")
		phase("h2_preface", err, status)
		return nil, err
	}
	phase("h2_preface", nil, status)
	if !conn.canReuseHTTP2() || conn.owner != nil && conn.owner.Available() == 0 {
		_ = response.Body.Close()
		return nil, errors.New("N(W): HTTP/2 peer cannot accept split upload requests")
	}
	if !stopSetup() || setup.Err() != nil || conn.ctx.Err() != nil {
		_ = response.Body.Close()
		return nil, errors.Join(setup.Err(), context.Cause(conn.ctx))
	}
	conn.send = conn.http2Sender(request)
	if client.edgeQuality != nil {
		route, peer := splitH2, endpointAddress
		if edge {
			route = splitH3
			if endpoint, ok := conn.edge.(interface{ EdgePeer() string }); ok {
				if actual := endpoint.EdgePeer(); actual != "" {
					peer = actual
				}
			}
		}
		conn.observation = &edgeCarrierObservation{quality: client.edgeQuality, route: route, endpoint: peer, windows: make(map[uint64]*edgeReadWindow)}
	}
	conn.upload = &h2Upload{
		ready:      make(chan struct{}, 1),
		senderDone: make(chan struct{}), receiverDone: make(chan struct{}),
		chunkLimit: 16 << 10, adaptive: true,
		rtt: time.Since(downloadStarted),
	}
	go conn.sendHTTP2()
	go conn.receiveHTTP2(owner, response.Body)
	delivered = true
	return conn, nil
}

// One physical carrier owns the streaming GET and every finite POST. Neither
// transport may open a replacement connection behind that carrier's back.
type splitHTTPConn interface {
	http.RoundTripper
	io.Closer
}

func (client *Client) openSplitHTTP(ctx context.Context, conn *h2Conn, raw net.Conn, useEdge bool, config *tls.Config) (splitHTTPConn, error) {
	if useEdge {
		edge, err := client.cfg.DialEdgeHTTP3(ctx, raw, config)
		if err == nil && edge == nil {
			err = errors.New("N(W): missing edge HTTP/3 connection")
		}
		if state, ok := edge.(interface{ TLSResumed() bool }); ok && err == nil {
			conn.trace.TLSResumed = state.TLSResumed()
		}
		conn.logHTTP2("edge_quic_handshake", err, 0, 0, 0)
		if err != nil {
			if edge != nil {
				_ = edge.Close()
			}
			if ctx.Err() == nil && edgeBlockageOnly(err) {
				return nil, errEdgeHandshakeBlocked
			}
			return nil, err
		}
		conn.edge = edge
		if client.ech != nil {
			conn.logHTTP2("ech_accepted", nil, 0, 0, 0)
		}
		return edge, nil
	}
	secure := tls.Client(raw, config)
	stage := "tls_verified"
	if client.cfg.HTTP2.AllowInsecure {
		stage = "tls_unverified"
	}
	err := secure.HandshakeContext(ctx)
	if err == nil && secure.ConnectionState().NegotiatedProtocol != "h2" {
		err = errors.New("N(W): HTTP/2 ALPN required")
	}
	conn.trace.TLSResumed = secure.ConnectionState().DidResume
	conn.logHTTP2(stage, err, 0, 0, 0)
	if err != nil {
		return nil, err
	}
	if secure.ConnectionState().ECHAccepted {
		conn.logHTTP2("ech_accepted", nil, 0, 0, 0)
	}
	protocols := new(http.Protocols)
	protocols.SetHTTP2(true)
	settings := h2Settings()
	if client.cfg.MobileReserve != nil {
		settings.MaxReceiveBufferPerStream = MobileSplitStream
		settings.MaxReceiveBufferPerConnection = MobileSplitWindow
		settings.SendPingTimeout = 0
	}
	settings.MaxReceiveBufferPerConnection -= 65535
	transport := &http.Transport{
		Protocols: protocols, HTTP2: settings, DisableCompression: true,
		MaxResponseHeaderBytes: 8 << 10,
		DialTLSContext: func(context.Context, string, string) (net.Conn, error) {
			return &h2TLSFrameConn{Conn: secure, carrier: conn}, nil
		},
	}
	conn.owner, err = transport.NewClientConn(ctx, "https", client.cfg.Server)
	return conn.owner, err
}

func (conn *h2Conn) expectedHTTPVersion(response *http.Response) bool {
	if conn.edge != nil {
		return response.ProtoMajor == 3
	}
	return response.ProtoMajor == 2
}

func (conn *h2Conn) http2Sender(request func(context.Context, string, uint64, []byte) (*http.Response, error)) func([]byte) error {
	var sequence uint64
	return func(data []byte) (result error) {
		sequence++
		status := 0
		started := time.Now()
		timing := &edgePOSTStats{Protocol: "h2", QueueEpochMS: conn.postQueueAge.Milliseconds(), BacklogBytes: conn.postBacklog}
		if conn.edge != nil {
			timing.Protocol = "h3"
		}
		defer func() {
			if result != nil {
				conn.logHTTP2("h2_upload_error", result, status, sequence, len(data), timing)
			} else if sequence <= 8 || sequence%64 == 0 || timing.ConfirmationMS >= 250 && sequence%8 == 0 {
				// Preserve room in the private 64-KiB log for failures and route
				// transitions instead of logging every small control POST.
				conn.logHTTP2("h2_upload_confirmed", nil, status, sequence, len(data), timing)
			}
		}()
		if sequence == 0 {
			return errors.New("N(W): exhausted HTTP/2 upload sequence")
		}
		ctx, cancelPost := context.WithTimeout(conn.ctx, 10*time.Second)
		defer cancelPost()
		type receipt struct {
			err     error
			elapsed time.Duration
		}
		written := make(chan receipt, 1)
		ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
			WroteRequest: func(info httptrace.WroteRequestInfo) {
				select {
				case written <- receipt{info.Err, time.Since(started)}:
				default:
				}
			},
		})
		ack, err := request(ctx, http.MethodPost, sequence, data)
		timing.HeadersMS = time.Since(started).Milliseconds()
		if ack != nil {
			status = ack.StatusCode
		}
		if err != nil {
			return err
		}
		defer ack.Body.Close()
		if !conn.expectedHTTPVersion(ack) || ack.StatusCode != http.StatusNoContent || (ack.ContentLength != 0 && ack.ContentLength != -1) {
			return errors.New("N(W): invalid HTTP/2 upload response")
		}
		var extra [1]byte
		if count, err := ack.Body.Read(extra[:]); count != 0 || err != io.EOF {
			return errors.New("N(W): incomplete HTTP/2 upload response")
		}
		select {
		case complete := <-written:
			conn.postWriteTime = complete.elapsed
			timing.RequestWriteMS = complete.elapsed.Milliseconds()
			if complete.err == nil {
				elapsed := time.Since(started)
				timing.ConfirmationMS, timing.Confirmed = elapsed.Milliseconds(), true
				conn.observation.recordPost(elapsed)
			}
			return complete.err
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

func h2Binary(header http.Header) bool {
	return len(header.Values("Content-Type")) == 1 && header.Get("Content-Type") == h2ContentType && len(header.Values("Content-Encoding")) == 0
}

func (conn *h2Conn) receiveHTTP2(owner io.Closer, body io.ReadCloser) {
	defer close(conn.upload.receiverDone)
	defer owner.Close()
	defer body.Close()
	defer close(conn.incoming)
	// Read copies pending bytes to the caller before dequeuing again. One
	// buffer can be pending, one per channel slot queued, and one filling.
	// The blocking send hands the oldest buffer back before its next use.
	var buffers [splitDownloadQueue + 2][32 << 10]byte
	next := 0
	received := 0
	for {
		buffer := buffers[next][:]
		count, err := body.Read(buffer)
		received += count
		if count > 0 {
			select {
			case conn.incoming <- buffer[:count:count]:
				next = (next + 1) % len(buffers)
			case <-conn.ctx.Done():
				return
			}
		}
		if err != nil {
			conn.readEnd = err
			conn.logHTTP2("h2_receive_end", err, 0, 0, received)
			return
		}
	}
}
