package hyrakennw

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

const MaxEdgePacket = 65507

const edgeMagic = "NWE1"

var errEdgeSize = errors.New("N(W): edge packet exceeds limit")
var errEdgePacketDiscarded = errors.New("N(W): discarded edge packet larger than receive buffer")

// Only the parent's connected UDP socket can emit this terminal IPC frame.
// It is outside the UDP payload range and carries no business data.
const edgeBlockedFrame = 0xfffe
const edgeFirstReplyTimeout = 3 * time.Second

var errEdgeUDPBlocked = errors.New("N(W): edge UDP path blocked before first reply")

type edgeAddr struct{ addr netip.AddrPort }

func (addr *edgeAddr) Network() string { return "udp" }
func (addr *edgeAddr) String() string  { return addr.addr.String() }

func validEdgeEndpoint(ip netip.Addr, port int) bool {
	return port > 0 && port <= 65535 && ip.IsValid() && ip.Zone() == "" && !ip.IsUnspecified() && !ip.IsMulticast() &&
		ip != netip.AddrFrom4([4]byte{255, 255, 255, 255})
}

func WriteEdgeSetup(writer io.Writer, remote net.Addr) error {
	udp, ok := remote.(*net.UDPAddr)
	if !ok || udp == nil || udp.Zone != "" || !validEdgeEndpoint(udp.AddrPort().Addr().Unmap(), udp.Port) {
		return errors.New("N(W): invalid admitted edge endpoint")
	}
	var setup [25]byte
	copy(setup[:], edgeMagic)
	ip := udp.IP.To4()
	setup[4] = 4
	if ip == nil {
		ip = udp.IP.To16()
		setup[4] = 6
	}
	binary.BigEndian.PutUint16(setup[5:], uint16(len(ip)))
	copy(setup[7:], ip)
	binary.BigEndian.PutUint16(setup[7+len(ip):], uint16(udp.Port))
	return writeFull(writer, setup[:9+len(ip)])
}

func readEdgeFrame(reader *bufio.Reader, packet []byte) (int, error) {
	header, err := reader.Peek(2)
	if err != nil {
		return 0, err
	}
	size := int(binary.BigEndian.Uint16(header))
	if size == edgeBlockedFrame {
		return 0, errEdgeUDPBlocked
	}
	if size > MaxEdgePacket {
		return 0, errEdgeSize
	}
	_, _ = reader.Discard(2)
	if size > len(packet) {
		if _, err := reader.Discard(size); err != nil {
			return 0, err
		}
		return 0, errEdgePacketDiscarded
	}
	return io.ReadFull(reader, packet[:size])
}

func RelayEdgePacketConn(stream, udp net.Conn) error {
	return relayEdgePacketConn(stream, udp, 0)
}

// RelayProbedEdgePacketConn is used only with a child that has a separate
// managed H2 detour. The first UDP response, including malformed QUIC, ends
// the silence probe for the lifetime of the socket.
func RelayProbedEdgePacketConn(stream, udp net.Conn) error {
	return relayEdgePacketConn(stream, udp, edgeFirstReplyTimeout)
}

func udpUnreachable(err error) bool {
	return errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.ENETUNREACH) || errors.Is(err, syscall.EHOSTUNREACH)
}

func relayEdgePacketConn(stream, udp net.Conn, firstReplyTimeout time.Duration) error {
	type result struct {
		err     error
		blocked bool
	}
	done := make(chan result, 2)
	var arm sync.Once
	var probeDeadline atomic.Pointer[time.Time]
	var received bool // read only after both pumps have exited
	if firstReplyTimeout > 0 {
		// Only the deadline armed by a successful UDP Initial is evidence.
		// Clear any setup-only deadline left by the parent dialer first.
		if err := udp.SetReadDeadline(time.Time{}); err != nil {
			_ = stream.Close()
			_ = udp.Close()
			return err
		}
	}
	go func() {
		reader := bufio.NewReader(stream)
		packet := make([]byte, MaxEdgePacket)
		probe := firstReplyTimeout > 0
		for {
			size, err := readEdgeFrame(reader, packet)
			var blocked bool
			if err == nil {
				var written int
				written, err = udp.Write(packet[:size])
				blocked = err != nil && firstReplyTimeout > 0 && udpUnreachable(err)
				if err == nil && written != size {
					err = io.ErrShortWrite
				}
				if probe && err == nil && written >= 1200 {
					arm.Do(func() {
						deadline := time.Now().Add(firstReplyTimeout)
						probeDeadline.Store(&deadline)
						err = udp.SetReadDeadline(deadline)
					})
					probe = false
				}
			}
			if err != nil {
				done <- result{err, blocked}
				return
			}
		}
	}()
	go func() {
		frame := make([]byte, 2+MaxEdgePacket+1)
		for {
			size, err := udp.Read(frame[2:])
			blocked := false
			if err != nil && firstReplyTimeout > 0 && !received {
				deadline := probeDeadline.Load()
				blocked = udpUnreachable(err) || (errors.Is(err, os.ErrDeadlineExceeded) && deadline != nil && !time.Now().Before(*deadline))
			}
			if firstReplyTimeout > 0 && err == nil && !received {
				received = true
				arm.Do(func() {}) // join or prevent the first-write deadline
				err = udp.SetReadDeadline(time.Time{})
			}
			if err == nil && size > MaxEdgePacket {
				err = errEdgeSize
			}
			if err == nil {
				binary.BigEndian.PutUint16(frame, uint16(size))
				err = writeFull(stream, frame[:2+size])
			}
			if err != nil {
				done <- result{err, blocked}
				return
			}
		}
	}()
	first := <-done
	if !first.blocked {
		_ = stream.Close()
	} else {
		// Interrupt the other pump before appending a terminal frame. Joining
		// it also tells us if even one response arrived before the error.
		_ = stream.SetDeadline(time.Now())
	}
	_ = udp.Close()
	<-done
	if first.blocked {
		if !received {
			// A QUIC retransmit can coincide with the probe deadline. Closing
			// TCP with unread bytes can reset it before the child reads the
			// terminal frame. Drain only the local IPC, within the same budget.
			if stream.SetDeadline(time.Now().Add(250*time.Millisecond)) == nil {
				if err := writeFull(stream, []byte{edgeBlockedFrame >> 8, edgeBlockedFrame & 0xff}); err == nil {
					_, _ = io.CopyN(io.Discard, stream, 64<<10)
				}
			}
		}
		_ = stream.Close()
	}
	return first.err
}

// NewEdgePacketConn consumes the parent-approved endpoint setup after SOCKS CONNECT.
func NewEdgePacketConn(ctx context.Context, conn net.Conn) (net.PacketConn, net.Addr, error) {
	if ctx == nil || conn == nil {
		return nil, nil, errors.New("N(W): missing edge connection")
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	remote, err := readEdgeSetup(conn)
	if !stop() || ctx.Err() != nil {
		err = ctx.Err()
	}
	if err != nil {
		_ = conn.Close()
		return nil, nil, err
	}
	return &edgePacketConn{Conn: conn, remote: remote, reader: bufio.NewReader(conn)}, remote, nil
}

func readEdgeSetup(reader io.Reader) (*edgeAddr, error) {
	var setup [25]byte
	if _, err := io.ReadFull(reader, setup[:7]); err != nil {
		return nil, err
	}
	family, size := setup[4], int(binary.BigEndian.Uint16(setup[5:]))
	if string(setup[:4]) != edgeMagic || !(family == 4 && size == 4 || family == 6 && size == 16) {
		return nil, errors.New("N(W): invalid edge setup")
	}
	if _, err := io.ReadFull(reader, setup[7:9+size]); err != nil {
		return nil, err
	}
	ip, _ := netip.AddrFromSlice(setup[7 : 7+size])
	port := binary.BigEndian.Uint16(setup[7+size:])
	if ip.Is4In6() || !validEdgeEndpoint(ip, int(port)) {
		return nil, errors.New("N(W): invalid edge endpoint")
	}
	return &edgeAddr{netip.AddrPortFrom(ip, port)}, nil
}

type edgePacketConn struct {
	net.Conn
	remote          *edgeAddr
	reader          *bufio.Reader
	frame           []byte
	readMu, writeMu sync.Mutex
	blocked         atomic.Bool
}

func (conn *edgePacketConn) RemoteAddr() net.Addr { return conn.remote }

func (conn *edgePacketConn) Read(packet []byte) (int, error) {
	size, _, err := conn.ReadFrom(packet)
	return size, err
}

func (conn *edgePacketConn) Write(packet []byte) (int, error) {
	return conn.WriteTo(packet, conn.remote)
}

func (conn *edgePacketConn) ReadFrom(packet []byte) (int, net.Addr, error) {
	conn.readMu.Lock()
	defer conn.readMu.Unlock()
	for {
		size, err := readEdgeFrame(conn.reader, packet)
		if err == nil {
			return size, conn.remote, nil
		}
		// QUIC treats a short-buffer error as fatal. Only a fully discarded
		// datagram is safe to skip; an interrupted IPC frame loses alignment.
		if err == errEdgePacketDiscarded {
			continue
		}
		// The QUIC send queue may report a concurrent write failure before
		// the transport reports this read failure. Publish the parent's
		// explicit signal before closing the socket and waking that writer.
		if err == errEdgeUDPBlocked {
			conn.blocked.Store(true)
		}
		_ = conn.Close()
		conn.reader.Reset(conn.Conn)
		return 0, nil, err
	}
}

func (conn *edgePacketConn) WriteTo(packet []byte, destination net.Addr) (int, error) {
	if destination != conn.remote {
		udp, ok := destination.(*net.UDPAddr)
		if !ok || udp == nil || udp.Zone != "" || udp.Port != int(conn.remote.addr.Port()) || udp.AddrPort().Addr().Unmap() != conn.remote.addr.Addr() {
			return 0, errors.New("N(W): edge destination is fixed")
		}
	}
	if len(packet) > MaxEdgePacket {
		return 0, errEdgeSize
	}
	conn.writeMu.Lock()
	defer conn.writeMu.Unlock()
	size := 2 + len(packet)
	if cap(conn.frame) < size {
		conn.frame = make([]byte, max(size, 2048))
	}
	binary.BigEndian.PutUint16(conn.frame, uint16(len(packet)))
	copy(conn.frame[2:], packet)
	if err := writeFull(conn.Conn, conn.frame[:size]); err != nil {
		_ = conn.Close()
		if conn.blocked.Load() {
			// Follow only single wrappers such as net.OpError. A joined
			// policy or cancellation error must still veto fallback.
			for cause := err; cause != nil; cause = errors.Unwrap(cause) {
				if cause == net.ErrClosed || cause == io.ErrClosedPipe {
					return 0, errEdgeUDPBlocked
				}
			}
		}
		return 0, err
	}
	return len(packet), nil
}
