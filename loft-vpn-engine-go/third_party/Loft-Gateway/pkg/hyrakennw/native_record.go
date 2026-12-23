package hyrakennw

import (
	"context"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"
	"golang.org/x/time/rate"
	"loft.local/hydra"
	"loft.local/trafficprofile"
)

// Original native QUIC has a fixed destination and raw subsequent inner
// datagrams. We retain that grammar after decryption. The public UDP shell
// retains salt16/header23/padding/payload+tag; reserved header bytes identify
// authenticated fragments so a QUIC Initial is never shrunk below 1200 bytes.
const MaxNativePacket = 65507
const nativeChunk = 1024
const nativeMaxFragments = (MaxNativePacket + 260 + nativeChunk - 1) / nativeChunk
const nativeIdle = 5 * time.Minute
const nativeAssemblyBudget = 256 << 10

type nativePacket struct {
	data []byte
	addr net.Addr
}
type nativeAssembly struct {
	parts   [][]byte
	bytes   int
	created time.Time
	initial bool
}
type nativeReplay struct {
	high        uint64
	initialized bool
	slots       [4096]uint64
}

func (w *nativeReplay) allow(seq uint64) bool {
	return seq < recordLimit && (!w.initialized || seq+4096 > w.high) && w.slots[seq%4096] != seq+1
}
func (w *nativeReplay) commit(seq uint64) {
	if !w.initialized || seq > w.high {
		w.high = seq
		w.initialized = true
	}
	w.slots[seq%4096] = seq + 1
}

type nativeConn struct {
	ctx                   context.Context
	cancel                context.CancelFunc
	id                    [8]byte
	client                bool
	local, remote         net.Addr
	sendKey, recvKey      [32]byte
	send                  func([]byte, time.Time) error
	closeSocket           func()
	onClose               func()
	once                  sync.Once
	wg                    sync.WaitGroup
	readMu, receiveMu, mu sync.Mutex
	writeGate             chan struct{}
	writes                nativeWrites
	target                string
	targetAcknowledged    bool
	sequence              uint64
	keysReady             bool
	replay                nativeReplay
	assemblies            map[uint64]*nativeAssembly
	assemblyBytes         int
	packets               chan nativePacket
	first                 chan struct{}
	firstOnce             sync.Once
	pending               *nativePacket
	readDeadline          time.Time
	wake                  chan struct{}
	lastActivity          atomic.Int64
	shaper                *wireShaper
	limiter               *rate.Limiter
	ack                   chan struct{}
	sampler               *trafficprofile.Sampler
}

func newNativeConn(parent context.Context, id [8]byte, keys handshakeKeys, client bool, local, remote net.Addr, target string, send func([]byte, time.Time) error, limiter *rate.Limiter, policy *hydra.Config, shape [32]byte, profiles ...*trafficprofile.Profile) (*nativeConn, error) {
	if policy == nil {
		policy = &hydra.Config{Enabled: true, AutoJitter: true, RotationSeconds: 300}
	}
	shaper, err := newWireShaper(policy, "hyraken-nw/native/v1", shape, hydra.Limits{MaxPayload: nativeChunk, MaxPadding: 128, PaddingBurst: 4096, PaddingPerSecond: 4096}, hydra.TrafficOptions{Framing: hydra.Framing{Envelope: 55}})
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(parent)
	n := &nativeConn{ctx: ctx, cancel: cancel, id: id, client: client, local: local, remote: remote, target: target, sendKey: keys.send, recvKey: keys.recv, send: send, assemblies: make(map[uint64]*nativeAssembly), packets: make(chan nativePacket, 8), first: make(chan struct{}), wake: make(chan struct{}, 1), shaper: shaper, limiter: limiter}
	n.writeGate = make(chan struct{}, 1)
	n.keysReady = !client
	if len(profiles) > 0 && profiles[0] != nil && profiles[0].Timing != nil && profiles[0].Timing.Enabled {
		sampler := trafficprofile.NewSampler(*profiles[0].Timing, binary.BigEndian.Uint64(shape[:8]))
		n.sampler = &sampler
	}
	n.touch()
	if !client {
		n.ack = make(chan struct{}, 1)
		n.wg.Add(1)
		go n.ackLoop()
	}
	return n, nil
}
func nativeAEAD(key, salt []byte) (cipher.AEAD, error) {
	var material [32]byte
	defer clear(material[:])
	if _, err := io.ReadFull(hkdf.New(sha256.New, key, salt, []byte("hyraken-nw/native/v1/chacha20-poly1305")), material[:]); err != nil {
		return nil, err
	}
	return chacha20poly1305.New(material[:])
}
func (n *nativeConn) touch() {
	// Serialize concurrent send and receive timestamps. Activity only moves
	// the idle limit later, so a blocked reader can recheck on its old timer.
	n.mu.Lock()
	n.lastActivity.Store(time.Now().UnixNano())
	n.mu.Unlock()
}
func (n *nativeConn) targetName() string   { n.mu.Lock(); defer n.mu.Unlock(); return n.target }
func (n *nativeConn) LocalAddr() net.Addr  { return n.local }
func (n *nativeConn) RemoteAddr() net.Addr { return n.remote }
func (n *nativeConn) Close() error {
	n.once.Do(func() {
		n.cancel()
		if n.closeSocket != nil {
			n.closeSocket()
		} else {
			n.writes.interrupt()
		}
		n.mu.Lock()
		onClose := n.onClose
		n.mu.Unlock()
		if onClose != nil {
			onClose()
		}
	})
	return nil
}
func (n *nativeConn) signal() {
	select {
	case n.wake <- struct{}{}:
	default:
	}
}
func (n *nativeConn) SetDeadline(t time.Time) error {
	n.SetReadDeadline(t)
	return n.SetWriteDeadline(t)
}
func (n *nativeConn) SetReadDeadline(t time.Time) error {
	n.mu.Lock()
	n.readDeadline = t
	n.mu.Unlock()
	n.signal()
	return nil
}
func (n *nativeConn) SetWriteDeadline(t time.Time) error {
	return n.writes.update(n.ctx, t)
}
func (n *nativeConn) Read(p []byte) (int, error) {
	count, _, err := n.ReadPacketFrom(p)
	return count, err
}
func (n *nativeConn) Write(p []byte) (int, error) { return n.WritePacketTo(p, address(n.targetName())) }

func (n *nativeConn) ReadPacketFrom(p []byte) (int, net.Addr, error) {
	n.readMu.Lock()
	defer n.readMu.Unlock()
	for {
		if n.ctx.Err() != nil {
			n.pending = nil
			return 0, nil, net.ErrClosed
		}
		if n.pending != nil {
			break
		}
		now := time.Now()
		n.mu.Lock()
		deadline := n.readDeadline
		idle := time.Unix(0, n.lastActivity.Load()).Add(nativeIdle)
		n.mu.Unlock()
		explicit := !deadline.IsZero() && !idle.Before(deadline)
		if !explicit {
			deadline = idle
		}
		if !now.Before(deadline) {
			if explicit {
				return 0, nil, os.ErrDeadlineExceeded
			}
			_ = n.Close()
			return 0, nil, net.ErrClosed
		}
		timer := time.NewTimer(time.Until(deadline))
		select {
		case packet := <-n.packets:
			timer.Stop()
			n.pending = &packet
		case <-n.ctx.Done():
			timer.Stop()
			return 0, nil, net.ErrClosed
		case <-n.wake:
			timer.Stop()
		case <-timer.C:
			// A successful upload or a deadline reset may have moved the limit.
			continue
		}
	}
	if len(p) < len(n.pending.data) {
		return 0, n.pending.addr, io.ErrShortBuffer
	}
	count := copy(p, n.pending.data)
	addr := n.pending.addr
	n.pending = nil
	return count, addr, nil
}

func (n *nativeConn) WritePacketTo(p []byte, addr net.Addr) (int, error) {
	if len(p) > MaxNativePacket || addr == nil {
		return 0, errors.New("N(W): invalid native datagram")
	}
	if err := n.writes.wait(n.ctx, n.writeGate, time.Now().Add(nativeWriteLimit), time.Time{}); err != nil {
		return 0, err
	}
	defer func() { <-n.writeGate }()
	payload := p
	initial := false
	if n.client {
		target, err := packetAddress(addr)
		if err != nil {
			return 0, err
		}
		if !strings.EqualFold(target, n.targetName()) {
			return 0, errors.New("N(W): native association destination changed")
		}
		n.mu.Lock()
		initial = !n.targetAcknowledged
		n.mu.Unlock()
		if initial {
			host, port, err := splitTarget(target)
			if err != nil {
				return 0, err
			}
			payload = make([]byte, 4+len(host)+2+len(p))
			payload[0], payload[1], payload[3] = 1, 1, byte(len(host))
			copy(payload[4:], host)
			binary.BigEndian.PutUint16(payload[4+len(host):], port)
			copy(payload[6+len(host):], p)
		}
	}
	count := max(1, (len(payload)+nativeChunk-1)/nativeChunk)
	timingPadding := 0
	if n.sampler != nil {
		timing := n.sampler.Next(time.Now(), len(p), count > 1)
		timingPadding = timing.Padding
		if timing.Delay > 0 {
			if err := n.writes.wait(n.ctx, nil, time.Time{}, time.Now().Add(timing.Delay)); err != nil {
				return 0, err
			}
		}
	}
	if n.sequence+uint64(count) > recordLimit {
		return 0, errors.New("N(W): native send key exhausted")
	}
	var lengths [nativeMaxFragments]int
	if err := n.shaper.SplitNative(time.Now(), len(payload), n.sequence, lengths[:count]); err != nil {
		return 0, err
	}
	offset := 0
	for i := 0; i < count; i++ {
		end := offset + lengths[i]
		part := payload[offset:end]
		offset = end
		decision := n.shaper.Next(time.Now(), len(part))
		padding := max(0, min(128, decision.Padding))
		if i == 0 {
			padding = min(128, padding+timingPadding)
		}
		encodedCount := byte(count)
		if initial {
			encodedCount |= 0x80
		}
		frame, err := n.seal(part, byte(i), encodedCount, padding)
		if err != nil {
			return 0, err
		}
		if err := n.writeFragment(frame); err != nil {
			return 0, err
		}
	}
	n.touch()
	return len(p), nil
}

func (n *nativeConn) seal(p []byte, index, count byte, padding int) ([]byte, error) {
	if n.sequence >= recordLimit {
		return nil, errors.New("N(W): native send key exhausted")
	}
	var salt [16]byte
	copy(salt[:8], n.id[:])
	binary.BigEndian.PutUint64(salt[8:], n.sequence)
	n.sequence++
	aead, err := nativeAEAD(n.sendKey[:], salt[:])
	if err != nil {
		return nil, err
	}
	var header [7]byte
	header[0], header[1], header[2] = 4, index, count
	binary.BigEndian.PutUint16(header[3:5], uint16(padding))
	binary.BigEndian.PutUint16(header[5:], uint16(len(p)))
	frame := append(make([]byte, 0, 55+padding+len(p)), salt[:]...)
	nonce := recordNonce(0)
	frame = aead.Seal(frame, nonce[:], header[:], salt[:])
	start := len(frame)
	frame = append(frame, make([]byte, padding)...)
	if _, err = rand.Read(frame[start:]); err != nil {
		return nil, err
	}
	ad := frame
	nonce = recordNonce(1)
	frame = aead.Seal(frame, nonce[:], p, ad)
	return frame, nil
}

// One socket reader calls consume; authentication precedes replay commit and
// every assembly allocation. Loss discards incomplete datagrams after 3s.
func (n *nativeConn) consume(frame []byte) {
	if len(frame) < 55 || len(frame) > nativeMTU || string(frame[:8]) != string(n.id[:]) || n.ctx.Err() != nil {
		return
	}
	n.receiveMu.Lock()
	defer n.receiveMu.Unlock()
	// The client reader starts before key confirmation. No packet may use the
	// public zero-initialized key or mutate replay/reassembly state at that time.
	if !n.keysReady {
		return
	}
	seq := binary.BigEndian.Uint64(frame[8:16])
	if !n.replay.allow(seq) {
		return
	}
	aead, err := nativeAEAD(n.recvKey[:], frame[:16])
	if err != nil {
		return
	}
	nonce := recordNonce(0)
	header, err := aead.Open(nil, nonce[:], frame[16:39], frame[:16])
	if err != nil {
		return
	}
	index, count := int(header[1]), int(header[2]&0x7f)
	initial := header[2]&0x80 != 0
	padding, size := int(binary.BigEndian.Uint16(header[3:5])), int(binary.BigEndian.Uint16(header[5:]))
	isAck := n.client && count == 0 && index == 0 && padding == 0 && size == 0 && !initial
	if header[0] != 4 || (!isAck && (count < 1 || count > nativeMaxFragments || index >= count)) || (n.client && initial) || seq < uint64(index) || padding > 128 || size > nativeChunk || len(frame) != 55+padding+size {
		return
	}
	nonce = recordNonce(1)
	payload, err := aead.Open(nil, nonce[:], frame[39+padding:], frame[:39+padding])
	if err != nil {
		return
	}
	if payload == nil {
		payload = make([]byte, 0)
	}
	n.replay.commit(seq)
	if isAck {
		n.mu.Lock()
		n.targetAcknowledged = true
		n.mu.Unlock()
		return
	}
	now := time.Now()
	for key, a := range n.assemblies {
		if now.Sub(a.created) > 3*time.Second {
			n.assemblyBytes -= a.bytes
			delete(n.assemblies, key)
		}
	}
	// A healthy single packet must not compete with lost fragments. Its
	// authenticated plaintext already has independent ownership, avoiding the
	// assembly allocation/copy on the common QUIC/UDP receive path.
	if count == 1 {
		if n.assemblies[seq] != nil {
			return
		}
		n.deliverPacket(payload, initial)
		return
	}
	base := seq - uint64(index)
	a := n.assemblies[base]
	if a == nil {
		// An already consumed first fragment with no live assembly belongs to
		// a completed/retired packet. Late tails cannot resurrect its storage.
		if index > 0 && !n.replay.allow(base) {
			return
		}
		if len(n.assemblies) >= 8 {
			n.retireOldestAssembly(base)
		}
		a = &nativeAssembly{parts: make([][]byte, count), created: now, initial: initial}
		n.assemblies[base] = a
	}
	if len(a.parts) != count || a.initial != initial || a.parts[index] != nil {
		return
	}
	if a.bytes+len(payload) > MaxNativePacket+260 {
		n.assemblyBytes -= a.bytes
		delete(n.assemblies, base)
		return
	}
	for n.assemblyBytes+len(payload) > nativeAssemblyBudget {
		if !n.retireOldestAssembly(base) {
			n.assemblyBytes -= a.bytes
			delete(n.assemblies, base)
			return
		}
	}
	a.parts[index] = payload
	a.bytes += len(payload)
	n.assemblyBytes += len(payload)
	for _, part := range a.parts {
		if part == nil {
			return
		}
	}
	packet := make([]byte, 0, a.bytes)
	for _, part := range a.parts {
		packet = append(packet, part...)
	}
	n.assemblyBytes -= a.bytes
	delete(n.assemblies, base)
	n.deliverPacket(packet, initial)
}

// receiveMu owns this bounded table. Retirement never clears replay history;
// the outer transport still never retransmits a business datagram.
func (n *nativeConn) retireOldestAssembly(exclude uint64) bool {
	var oldest *nativeAssembly
	var selected uint64
	for base, assembly := range n.assemblies {
		if base == exclude {
			continue
		}
		if oldest == nil || assembly.created.Before(oldest.created) || assembly.created.Equal(oldest.created) && base < selected {
			oldest, selected = assembly, base
		}
	}
	if oldest == nil {
		return false
	}
	n.assemblyBytes -= oldest.bytes
	delete(n.assemblies, selected)
	return true
}

// Called only after authentication/replay commit, while receiveMu is held.
func (n *nativeConn) deliverPacket(packet []byte, initial bool) {
	n.mu.Lock()
	target := n.target
	if !n.client && initial {
		var err error
		var decoded string
		decoded, packet, err = decodeNativeRequest(packet)
		if err != nil {
			n.mu.Unlock()
			return
		}
		if target != "" && !strings.EqualFold(target, decoded) {
			n.mu.Unlock()
			return
		}
		target = decoded
		n.target = decoded
	}
	n.mu.Unlock()
	if target == "" || len(packet) > MaxNativePacket {
		return
	}
	if !n.client && initial {
		select {
		case n.ack <- struct{}{}:
		default:
		}
	}
	select {
	case n.packets <- nativePacket{packet, address(target)}:
		n.touch()
		n.firstOnce.Do(func() { close(n.first) })
	default:
	}
}

// A lost target confirmation only causes a later, new datagram to carry the
// original request prefix again. No business payload is retransmitted.
func (n *nativeConn) ackLoop() {
	defer n.wg.Done()
	for {
		select {
		case <-n.ctx.Done():
			return
		case <-n.ack:
			select {
			case n.writeGate <- struct{}{}:
			case <-n.ctx.Done():
				return
			}
			if n.ctx.Err() != nil {
				<-n.writeGate
				return
			}
			frame, err := n.seal(nil, 0, 0, 0)
			if err == nil {
				err = n.transmit(frame, time.Now().Add(2*time.Second), false)
			}
			<-n.writeGate
			if err != nil && n.ctx.Err() != nil {
				return
			}
		}
	}
}

// Adapted from OpenSnell parseQUICRequest at pinned commit 49a61f2f6cd94834.
// The sole grammar extension permits an empty UDP payload; all command, client
// ID, host and port fields keep their original positions.
func decodeNativeRequest(p []byte) (string, []byte, error) {
	if len(p) < 6 || p[0] != 1 || p[1] == 0 {
		return "", nil, errors.New("N(W): invalid native request")
	}
	off := 3 + int(p[2])
	if off >= len(p) {
		return "", nil, errors.New("N(W): native client ID exceeds packet")
	}
	size := int(p[off])
	off++
	if size == 0 || off+size+2 > len(p) {
		return "", nil, errors.New("N(W): invalid native hostname")
	}
	port := binary.BigEndian.Uint16(p[off+size:])
	target := net.JoinHostPort(string(p[off:off+size]), strconv.Itoa(int(port)))
	if _, _, err := splitTarget(target); err != nil {
		return "", nil, err
	}
	return target, p[off+size+2:], nil
}
