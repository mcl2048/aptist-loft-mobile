package hyrakennw

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	smux "loft.local/hyrakennw/mux"
	"loft.local/hyrakennw/upstream"
	"loft.local/hyrakennw/upstream/socks5"
)

// Stream owns a logical connection. Mux adds a two-byte packet boundary inside
// the authenticated OpenSnell records; TCP's zero packet is its independent FIN.
// UDP packets keep the complete upstream address/command/response grammar.
type Stream struct {
	conn                    net.Conn
	peer                    *physical
	network, target, source string
	client                  bool
	bondCarrier             bool // Negotiated attachment: keep its logical header/body in one mux write.
	native                  *nativeConn
	readMu, writeMu         sync.Mutex
	once                    sync.Once
	releaseOnce             sync.Once
	closed                  atomic.Bool
	finWritten              atomic.Bool
	h2WriteDeadline         atomic.Pointer[time.Time]
	h2DeadlineMu            sync.Mutex
	h2FINCancel             context.CancelCauseFunc
	h2FINTimer              *time.Timer
	readEOF, writeEOF       bool
	edgeReadReady           bool // readMu owns per-flow first-response exclusion.
	edgeReadEnd             time.Time
	frame                   logicalPacketReader
	pending                 []byte
	pendingAddr             net.Addr
	onClose                 func()
}

func newStream(c net.Conn, p *physical, network, target string, client bool, onClose func()) *Stream {
	source := c.RemoteAddr().String()
	if p != nil {
		source = p.raw.RemoteAddr().String()
	}
	return &Stream{conn: c, peer: p, network: network, target: target, source: source, client: client, onClose: onClose}
}
func (s *Stream) Network() string      { return s.network }
func (s *Stream) Target() string       { return s.target }
func (s *Stream) Source() string       { return s.source }
func (s *Stream) LocalAddr() net.Addr  { return s.conn.LocalAddr() }
func (s *Stream) RemoteAddr() net.Addr { return s.conn.RemoteAddr() }
func (s *Stream) SetDeadline(t time.Time) error {
	if s.peer != nil && s.peer.http2 {
		s.h2DeadlineMu.Lock()
		defer s.h2DeadlineMu.Unlock()
	}
	err := s.conn.SetDeadline(t)
	if err == nil {
		s.rememberHTTP2WriteDeadline(t)
	}
	return err
}
func (s *Stream) SetReadDeadline(t time.Time) error { return s.conn.SetReadDeadline(t) }
func (s *Stream) SetWriteDeadline(t time.Time) error {
	if s.peer != nil && s.peer.http2 {
		s.h2DeadlineMu.Lock()
		defer s.h2DeadlineMu.Unlock()
	}
	err := s.conn.SetWriteDeadline(t)
	if err == nil {
		s.rememberHTTP2WriteDeadline(t)
	}
	return err
}

func (s *Stream) rememberHTTP2WriteDeadline(t time.Time) {
	if s.peer == nil || !s.peer.http2 {
		return
	}
	if t.IsZero() {
		s.h2WriteDeadline.Store(nil)
	} else {
		s.h2WriteDeadline.Store(&t)
	}
	s.armHTTP2FINLocked()
}

// The caller holds h2DeadlineMu. Keep deadline publication and the underlying
// mux setter in one order, without locking the blocking business write owner.
func (s *Stream) armHTTP2FINLocked() {
	if s.h2FINTimer != nil {
		s.h2FINTimer.Stop()
		s.h2FINTimer = nil
	}
	deadline := s.h2WriteDeadline.Load()
	if s.h2FINCancel == nil || deadline == nil {
		return
	}
	s.h2FINTimer = time.AfterFunc(time.Until(*deadline), func() {
		s.h2DeadlineMu.Lock()
		defer s.h2DeadlineMu.Unlock()
		current := s.h2WriteDeadline.Load()
		if s.h2FINCancel != nil && current != nil && !time.Now().Before(*current) {
			s.h2FINCancel(os.ErrDeadlineExceeded)
		}
	})
}
func (s *Stream) Close() error {
	s.once.Do(func() {
		s.closed.Store(true)
		if s.peer != nil && s.peer.http2 {
			s.h2DeadlineMu.Lock()
			if s.h2FINCancel != nil {
				s.h2FINCancel(net.ErrClosed)
				s.h2FINCancel = nil
			}
			if s.h2FINTimer != nil {
				s.h2FINTimer.Stop()
				s.h2FINTimer = nil
			}
			s.h2DeadlineMu.Unlock()
		}
		if s.peer != nil {
			s.peer.untrack(s)
		}
		// Native Close cancels first and interrupts only its active socket owner.
		// An artificial deadline before cancellation can race a blocked write
		// into a timeout and must not touch a shared hub during handoff.
		if s.native == nil {
			_ = s.conn.SetDeadline(time.Now())
		}
		if raw, ok := s.conn.(*smux.Stream); ok && s.peer != nil {
			s.peer.retire(raw)
		} else {
			_ = s.conn.Close()
		}
		s.release()
	})
	return nil
}
func (s *Stream) release() {
	s.releaseOnce.Do(func() {
		if s.onClose != nil {
			s.onClose()
		}
	})
}
func (s *Stream) ForceClose() error { return s.Close() }

func (s *Stream) Read(p []byte) (count int, readErr error) {
	if s.network == "tcp" && len(p) == 0 {
		return 0, nil
	}
	s.readMu.Lock()
	defer s.readMu.Unlock()
	if s.client && s.network == "tcp" && s.peer != nil && s.peer.http2 {
		if carrier, ok := s.peer.raw.(*h2Conn); ok && carrier.observation != nil {
			target, started := edgeTargetID(s.target), time.Now()
			defer func() { s.edgeReadReady, s.edgeReadEnd = count > 0, time.Now() }()
			// The target window can outlive many OPENs on a carrier. Exclude
			// each flow's own first response and the first read after a caller
			// pause, even if a sibling has already warmed that target window.
			if s.edgeReadReady && started.Sub(s.edgeReadEnd) <= 150*time.Millisecond && carrier.observation.beginRead(target, started) {
				var previous uint64
				update, tracked := s.conn.(interface{ WindowUpdateBlockedNanos() uint64 })
				if tracked {
					previous = update.WindowUpdateBlockedNanos()
				}
				pressure, observesPressure := s.conn.(interface{ ReceiveBufferPressure() (uint64, bool) })
				var pressureEvents uint64
				var pressured bool
				if observesPressure {
					pressureEvents, pressured = pressure.ReceiveBufferPressure()
				}
				defer func() {
					var blocked time.Duration
					if tracked {
						blocked = time.Duration(update.WindowUpdateBlockedNanos() - previous)
					}
					sampleCount := count
					if observesPressure {
						events, currentPressure := pressure.ReceiveBufferPressure()
						if pressured || currentPressure || events != pressureEvents {
							sampleCount = -1 // Invalidate local buffer contention, not business bytes.
						}
					}
					carrier.observation.endRead(target, sampleCount, time.Now(), blocked)
				}()
			}
		}
	}
	if s.closed.Load() {
		return 0, net.ErrClosed
	}
	if s.network == "udp" {
		n, _, err := s.readPacketLocked(p)
		return n, err
	}
	if len(s.pending) == 0 {
		if s.readEOF {
			return 0, io.EOF
		}
		payload, err := s.frame.read(s.conn)
		if err != nil {
			return 0, err
		}
		if len(payload) == 0 {
			s.readEOF = true
			return 0, io.EOF
		}
		s.pending = payload
	}
	n := copy(p, s.pending)
	s.pending = s.pending[n:]
	if len(s.pending) == 0 {
		s.pending = nil
	}
	return n, nil
}
func (s *Stream) Write(p []byte) (int, error) {
	if s.network == "udp" {
		return s.WritePacketTo(p, address(s.target))
	}
	if len(p) == 0 {
		return 0, nil
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	if s.closed.Load() || s.writeEOF {
		return 0, io.ErrClosedPipe
	}
	if s.peer != nil && s.peer.http2 {
		return s.writeHTTP2StreamLocked(p)
	}
	total := 0
	for total < len(p) {
		n := min(maxFrame, len(p)-total)
		packet := p[total : total+n]
		if _, ok := s.conn.(*smux.Stream); ok {
			// smux may still have a queued write after returning a timeout.
			packet = bytes.Clone(packet)
		}
		if err := s.writeLogicalPacketLocked(packet); err != nil {
			return total, err
		}
		total += n
	}
	return total, nil
}
func (s *Stream) CloseWrite() error {
	if s.native != nil {
		return s.Close()
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	if s.closed.Load() {
		return net.ErrClosed
	}
	if s.writeEOF {
		return nil
	}
	s.writeEOF = true
	err := s.writeLogicalPacketLocked(nil)
	if bond, ok := s.conn.(*bondConn); ok && err == nil {
		err = bond.flush()
		if err != nil {
			_ = s.Close()
		}
	}
	if err == nil && s.peer != nil && s.peer.http2 {
		if carrier, ok := s.peer.raw.(*h2Conn); ok {
			// A local FIFO acceptance is not a completed POST. Before returning
			// a graceful FIN, wait through its barrier. Close and deadline
			// updates cancel only this waiter; sibling streams retain their
			// physical carrier and the sender never replays an uncertain POST.
			ctx, cancel := context.WithCancelCause(s.peer.ctx)
			s.h2DeadlineMu.Lock()
			s.h2FINCancel = cancel
			if s.closed.Load() {
				cancel(net.ErrClosed)
			}
			s.armHTTP2FINLocked()
			s.h2DeadlineMu.Unlock()
			err = carrier.FlushContext(ctx)
			s.h2DeadlineMu.Lock()
			s.h2FINCancel = nil
			if s.h2FINTimer != nil {
				s.h2FINTimer.Stop()
				s.h2FINTimer = nil
			}
			if err == nil && s.closed.Load() {
				err = net.ErrClosed
			}
			if err == nil {
				s.finWritten.Store(true)
			}
			s.h2DeadlineMu.Unlock()
			cancel(nil)
			if err != nil {
				_ = s.Close()
			}
		}
	}
	if err == nil && (s.peer == nil || !s.peer.http2) {
		s.finWritten.Store(true)
	}
	return err
}

type address string

func (a address) Network() string { return "udp" }
func (a address) String() string  { return string(a) }

type packetCapture struct{ bytes.Buffer }

func (p *packetCapture) WritePacketFrame(b []byte) (int, error) { return p.Write(b) }
func encodeUDPRequest(target string, payload []byte) ([]byte, error) {
	if _, _, err := splitTarget(target); err != nil {
		return nil, err
	}
	addr := socks5.ParseAddr(target)
	if len(addr) == 0 {
		return nil, errors.New("N(W): invalid UDP address")
	}
	var out packetCapture
	if _, err := upstream.WritePacket(&out, addr, payload); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}
func encodeUDPResponse(addr net.Addr, payload []byte) ([]byte, error) {
	name, err := packetAddress(addr)
	if err != nil {
		return nil, err
	}
	endpoint, err := netip.ParseAddrPort(name)
	if err != nil || endpoint.Port() == 0 || endpoint.Addr().Zone() != "" {
		return nil, errors.New("N(W): UDP response requires a valid IP and port")
	}
	var out packetCapture
	if _, err := upstream.WritePacketResponse(&out, net.UDPAddrFromAddrPort(endpoint), payload); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}
func decodeUDPRequest(packet []byte) (net.Addr, []byte, error) {
	r, err := upstream.ParseUDPRequest(packet)
	// The imported parser rejects an empty domain datagram. Preserve its source
	// and address grammar, while accepting the valid zero-length UDP payload.
	if err != nil && len(packet) >= 4 && packet[0] == 1 && int(packet[1]) > 0 && len(packet) == 4+int(packet[1]) {
		off := 2 + int(packet[1])
		r = upstream.UDPRequest{Host: string(packet[2:off]), Port: binary.BigEndian.Uint16(packet[off:]), Payload: packet[len(packet):]}
		err = nil
	}
	if err != nil {
		return nil, nil, err
	}
	host := r.Host
	if r.IP.IsValid() {
		host = r.IP.String()
	}
	target := net.JoinHostPort(host, strconv.Itoa(int(r.Port)))
	if _, _, err := splitTarget(target); err != nil {
		return nil, nil, err
	}
	return address(target), r.Payload, nil
}

type packetReader struct{ p []byte }

func (r *packetReader) Read(p []byte) (int, error) {
	if r.p == nil {
		return 0, io.EOF
	}
	n := copy(p, r.p)
	if n != len(r.p) {
		return 0, io.ErrShortBuffer
	}
	r.p = nil
	return n, nil
}

// ReadPacketFrom retains a complete datagram on short buffers. The imported
// codec always reads into a full-size private buffer before the caller copy.
func (s *Stream) ReadPacketFrom(p []byte) (int, net.Addr, error) {
	if s.native != nil {
		return s.native.ReadPacketFrom(p)
	}
	s.readMu.Lock()
	defer s.readMu.Unlock()
	return s.readPacketLocked(p)
}
func (s *Stream) readPacketLocked(p []byte) (int, net.Addr, error) {
	if s.native != nil {
		return s.native.ReadPacketFrom(p)
	}
	if s.closed.Load() {
		return 0, nil, net.ErrClosed
	}
	if s.pending == nil {
		if s.readEOF {
			return 0, nil, io.EOF
		}
		packet, err := s.frame.read(s.conn)
		if err != nil {
			return 0, nil, err
		}
		if len(packet) == 0 {
			s.readEOF = true
			return 0, nil, io.EOF
		}
		if s.client {
			addr, n, err := upstream.ReadPacketResponse(&packetReader{p: packet}, packet)
			if err != nil {
				return 0, nil, err
			}
			s.pending = packet[:n]
			s.pendingAddr = addr
		} else {
			addr, payload, err := decodeUDPRequest(packet)
			if err != nil {
				return 0, nil, err
			}
			s.pending = payload
			s.pendingAddr = addr
		}
		if len(s.pending) > maxFrame {
			return 0, nil, errors.New("N(W): UDP payload exceeds limit")
		}
	}
	if len(p) < len(s.pending) {
		return 0, s.pendingAddr, io.ErrShortBuffer
	}
	n := copy(p, s.pending)
	addr := s.pendingAddr
	s.pending = nil
	s.pendingAddr = nil
	return n, addr, nil
}
func (s *Stream) WritePacketTo(p []byte, addr net.Addr) (int, error) {
	if s.native != nil {
		return s.native.WritePacketTo(p, addr)
	}
	if len(p) > maxFrame || addr == nil {
		return 0, errors.New("N(W): invalid UDP payload or address")
	}
	name, err := packetAddress(addr)
	if err != nil {
		return 0, err
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	if s.closed.Load() || s.writeEOF {
		return 0, io.ErrClosedPipe
	}
	var packet []byte
	if s.client {
		packet, err = encodeUDPRequest(name, p)
	} else {
		packet, err = encodeUDPResponse(addr, p)
	}
	if err != nil {
		return 0, err
	}
	if err := s.writeLogicalPacketLocked(packet); err != nil {
		return 0, err
	}
	return len(p), nil
}

func packetAddress(addr net.Addr) (string, error) {
	if addr == nil {
		return "", errors.New("N(W): missing packet address")
	}
	switch a := addr.(type) {
	case *net.UDPAddr:
		if a == nil || a.Port < 1 || a.Port > 65535 || a.IP.To16() == nil {
			return "", errors.New("N(W): invalid UDP address")
		}
	case *net.TCPAddr:
		if a == nil {
			return "", errors.New("N(W): missing packet address")
		}
	}
	name := addr.String()
	if _, _, err := splitTarget(name); err != nil {
		return "", err
	}
	return name, nil
}

var errLogicalPacketTooLarge = errors.New("N(W): logical packet exceeds limit")

func (s *Stream) writeLogicalPacketLocked(p []byte) error {
	var err error
	if bond, ok := s.conn.(*bondConn); ok {
		_, err = bond.write(p, true)
	} else if s.bondCarrier || s.peer != nil && s.peer.http2 {
		if len(p) > maxFrame {
			return errLogicalPacketTooLarge
		}
		packet := make([]byte, 2+len(p))
		binary.BigEndian.PutUint16(packet, uint16(len(p)))
		copy(packet[2:], p)
		err = writeFull(s.conn, packet)
	} else {
		err = writeLogicalPacket(s.conn, p)
	}
	if err != nil && err != errLogicalPacketTooLarge {
		// Even a zero-byte smux timeout can follow a queued header. A new
		// frame or FIN would then be consumed as part of the previous frame.
		_ = s.Close()
	}
	return err
}

func writeLogicalPacket(w io.Writer, p []byte) error {
	if len(p) > maxFrame {
		return errLogicalPacketTooLarge
	}
	var header [2]byte
	binary.BigEndian.PutUint16(header[:], uint16(len(p)))
	if err := writeFull(w, header[:]); err != nil {
		return err
	}
	return writeFull(w, p)
}

// A Stream holds one incomplete frame under readMu. A timeout can consume
// bytes in either ReadFull, so commit each count before returning its error.
type logicalPacketReader struct {
	header   [2]byte
	headerN  int
	payload  []byte
	payloadN int
}

func (f *logicalPacketReader) read(r io.Reader) ([]byte, error) {
	if f.payload == nil {
		n, err := io.ReadFull(r, f.header[f.headerN:])
		f.headerN += n
		if err != nil {
			if errors.Is(err, io.EOF) {
				err = io.ErrUnexpectedEOF
			}
			return nil, err
		}
		size := int(binary.BigEndian.Uint16(f.header[:]))
		if size > maxFrame {
			return nil, errLogicalPacketTooLarge
		}
		f.payload = make([]byte, size)
	}
	n, err := io.ReadFull(r, f.payload[f.payloadN:])
	f.payloadN += n
	if err != nil {
		if errors.Is(err, io.EOF) {
			err = io.ErrUnexpectedEOF
		}
		return nil, err
	}
	packet := f.payload
	*f = logicalPacketReader{}
	return packet, nil
}

func readLogicalPacket(r io.Reader) ([]byte, error) {
	var frame logicalPacketReader
	return frame.read(r)
}
