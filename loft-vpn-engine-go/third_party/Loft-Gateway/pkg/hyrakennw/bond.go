package hyrakennw

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

// Bond v1 runs inside the existing authenticated, encrypted N(W) streams.
// Two systematic half-symbols and one XOR repair recover any one carrier
// erasure. TCP/QUIC retain congestion control; recovery never retries OPEN.
// Receipt suppresses repair; only application consumption returns credit.
const (
	bondOpenCommand  = 0x7f         // Emitted only after both physical peers authenticate the capability.
	bondSessionLimit = 24           // Logical streams reuse carriers; physical admission is independent.
	bondBlockSize    = maxFrame + 2 // One complete legacy logical frame, including its length prefix.
	bondWindow       = 512          // Wire ceiling; actual credit scales with process memory.
	bondBulkShares   = 8
	bondMinWindow    = 8
	bondHeaderSize   = 12
	bondPaths        = 3
	bondAck          = 4
	bondFull         = 3
	bondAckSize      = 8 + bondWindow/8
	bondAckDelay     = 20 * time.Millisecond
)

var errBondProtocol = errors.New("N(W): invalid multipath record")

func bondLocalWindow() int {
	return bondMinWindow
}

func bondWindowForResources(limits resourceLimits) int {
	return max(bondMinWindow, min(bondWindow, limits.bondReceive/(bondBulkShares*bondBlockSize)))
}

type bondFrame struct {
	seq  uint64
	kind byte
	size int
	body []byte
	due  time.Time // Local repair scheduling only; never serialized.
}
type bondBlock struct {
	data       []byte
	sent       time.Time
	delivered  bool
	attempted  uint8
	retryRound uint8
}

type bondAssembly struct {
	size  int
	parts [3][]byte
	data  []byte
}
type bondPath struct {
	conn      net.Conn
	mask      uint8
	queue     chan bondFrame
	repair    chan bondFrame
	ackNow    chan struct{}
	done      chan struct{}
	alive     atomic.Bool
	sent      atomic.Uint64 // Attempted source frames; never ACK frames.
	receipts  atomic.Uint64 // Peer's monotonic receipt count on THIS path.
	received  atomic.Uint64
	progress  atomic.Int64
	firstSent atomic.Int64
	rtt       atomic.Int64
	sendTimes [bondWindow]bondSendTime
}

type bondSendTime struct {
	count atomic.Uint64
	nanos atomic.Int64
}

// mu owns bounded sequence, reassembly and deadline state. Each carrier has
// one writer; no socket I/O holds mu. The recovery worker keeps wg nonzero
// until cancellation, so addPath cannot race the final join.
type bondConn struct {
	ctx                                context.Context
	cancel                             context.CancelFunc
	mu                                 sync.Mutex
	readMu, writeMu                    sync.Mutex
	paths                              [bondPaths]*bondPath
	tx                                 map[uint64]*bondBlock
	rx                                 map[uint64]*bondAssembly
	txNext, txAck, txDelivered, rxNext uint64
	window                             int
	offset                             int
	rd, wd                             time.Time
	changed                            chan struct{}
	wg                                 sync.WaitGroup
	done                               chan struct{}
	closeOnce                          sync.Once
	releaseOnce                        sync.Once
	err                                error
	closing                            bool
	rxVersion, ackWritten              uint64
	onClose                            func()
	recovered                          atomic.Uint64
	retransmitted                      atomic.Uint64
	trace                              bondTrace
}

type bondTrace struct {
	scope, id string
	started   time.Time
}

func newBondTrace(scope string, id [32]byte) bondTrace {
	if phaseLogPath == "" {
		return bondTrace{}
	}
	return bondTrace{scope: scope, id: phaseIdentity(string(id[:])), started: time.Now()}
}

func (t bondTrace) log(stage string, err error, details bondPhaseDetails) {
	if t.id != "" {
		details.ID = t.id
		logPhase(t.scope, stage, t.started, err, 0, phaseDetails{Bond: &details})
	}
}

func newBondConn(parent context.Context, onClose func()) *bondConn {
	ctx, cancel := context.WithCancel(parent)
	b := &bondConn{ctx: ctx, cancel: cancel, window: bondLocalWindow(), tx: make(map[uint64]*bondBlock), rx: make(map[uint64]*bondAssembly), done: make(chan struct{}), onClose: onClose}
	b.wg.Add(1)
	go b.recoverLoop()
	go func() {
		<-ctx.Done()
		b.mu.Lock()
		paths := b.paths
		b.signalLocked()
		b.mu.Unlock()
		for _, p := range paths {
			if p != nil {
				_ = p.conn.Close()
			}
		}
		b.wg.Wait()
		b.mu.Lock()
		clear(b.tx)
		// Keep authenticated DATA/FIN readable after a remote carrier close.
		// Admission remains owned until the public connection is closed.
		for _, p := range b.paths {
			if p == nil {
				continue
			}
			for draining := true; draining; {
				select {
				case <-p.queue:
				default:
					draining = false
				}
			}
			for draining := true; draining; {
				select {
				case <-p.repair:
				default:
					draining = false
				}
			}
		}
		b.mu.Unlock()
		close(b.done)
	}()
	return b
}
func (b *bondConn) waitLocked() <-chan struct{} {
	if b.changed == nil {
		b.changed = make(chan struct{})
	}
	return b.changed
}

func (b *bondConn) signalLocked() {
	if b.changed != nil {
		close(b.changed)
		b.changed = nil
	}
}
func (b *bondConn) stop(err error) {
	b.mu.Lock()
	if b.err == nil {
		b.err = err
	}
	b.signalLocked()
	b.mu.Unlock()
	b.cancel()
}
func (b *bondConn) addPath(index int, c net.Conn) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.ctx.Err() != nil || b.closing {
		return net.ErrClosed
	}
	if index < 0 || index >= bondPaths || b.paths[index] != nil || c == nil {
		return errBondProtocol
	}
	b.installPathLocked(index, c, 0)
	b.signalLocked()
	return nil
}

// Publish every initial carrier under the same lock. A very early failure of
// path zero must observe the already-owned siblings, rather than abort setup.
func (b *bondConn) addPaths(paths [bondPaths]*Stream, estimates [bondPaths]time.Duration) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.ctx.Err() != nil || b.closing {
		return net.ErrClosed
	}
	for i, p := range paths {
		if p == nil || b.paths[i] != nil {
			return errBondProtocol
		}
	}
	for i, p := range paths {
		b.installPathLocked(i, p, estimates[i])
	}
	b.signalLocked()
	return nil
}

func (b *bondConn) installPathLocked(index int, c net.Conn, estimate time.Duration) {
	p := &bondPath{conn: c, queue: make(chan bondFrame, b.window), repair: make(chan bondFrame, b.window), ackNow: make(chan struct{}, 1), done: make(chan struct{})}
	p.mask = 1 << index
	p.rtt.Store(int64(min(estimate, time.Second)))
	p.alive.Store(true)
	b.paths[index] = p
	b.wg.Add(2)
	go b.pathRead(p)
	go b.pathWrite(p)
}
func (b *bondConn) pathFailed(p *bondPath) {
	if !p.alive.Swap(false) {
		return
	}
	close(p.done)
	_ = p.conn.Close()
	b.mu.Lock()
	alive := 0
	for _, q := range b.paths {
		if q != nil && q.alive.Load() {
			alive++
		}
	}
	// A confirmed second detach needs complete originals on the sole carrier.
	// Replace its obsolete queued half-symbols once, within the retained window.
	// Unlike a delayed ACK, a real detach can safely trigger this bounded replay.
	if alive == 1 && b.ctx.Err() == nil && !b.closing {
		for _, q := range b.paths {
			if q == nil || !q.alive.Load() {
				continue
			}
			for draining := true; draining; {
				select {
				case <-q.queue:
				default:
					draining = false
				}
			}
		}
		for seq := b.txAck; seq < b.txNext; seq++ {
			if block := b.tx[seq]; block != nil && !block.delivered && b.dispatchLocked(seq, block, true) {
				b.retransmitted.Add(1)
			}
		}
	}
	b.signalLocked()
	b.mu.Unlock()
	if alive == 0 {
		b.stop(io.ErrUnexpectedEOF)
	}
}
func (b *bondConn) pathRead(p *bondPath) {
	defer b.wg.Done()
	defer b.pathFailed(p)
	var hdr [bondHeaderSize]byte
	// Borrow this buffer only during receive; accepted fragments are cloned.
	buf := make([]byte, bondBlockSize)
	for {
		if _, err := io.ReadFull(p.conn, hdr[:]); err != nil {
			return
		}
		f := bondFrame{seq: binary.BigEndian.Uint64(hdr[:8]), kind: hdr[8], size: int(binary.BigEndian.Uint16(hdr[10:]))}
		if hdr[9] != 0 || f.seq >= recordLimit || f.kind > bondAck || f.size > bondBlockSize || f.kind == bondAck && f.size != 0 || f.kind != bondAck && f.size == 0 {
			b.stop(errBondProtocol)
			return
		}
		n := (f.size + 1) / 2
		if f.kind == bondFull {
			n = f.size
		} else if f.kind == bondAck {
			n = bondAckSize
		}
		f.body = buf[:n]
		if _, err := io.ReadFull(p.conn, f.body); err != nil {
			return
		}
		if f.kind == bondAck {
			count := binary.BigEndian.Uint64(f.body[:8])
			if count > p.sent.Load() || count < p.receipts.Load() {
				b.stop(errBondProtocol)
				return
			}
			if count > p.receipts.Swap(count) {
				now := time.Now()
				p.progress.Store(now.UnixNano())
				slot := &p.sendTimes[count%bondWindow]
				if slot.count.Load() == count {
					sent := slot.nanos.Load()
					sample := int64(max(time.Millisecond, now.Sub(time.Unix(0, sent))))
					if old := p.rtt.Load(); old != 0 {
						sample = (old*7 + sample) / 8
					}
					if slot.count.Load() == count {
						p.rtt.Store(sample)
					}
				}
			}
		} else {
			p.received.Add(1)
		}
		if err := b.receive(f); err != nil {
			b.stop(err)
			return
		}
	}
}

func (b *bondConn) pathWrite(p *bondPath) {
	defer b.wg.Done()
	defer b.pathFailed(p)
	tick := time.NewTicker(bondAckDelay)
	defer tick.Stop()
	parked := false
	// One writer owns this buffer. Stream copies queued mux writes before
	// returning, so the frame can be reused without per-symbol allocation.
	var packet [bondHeaderSize + bondBlockSize]byte
	write := func(f bondFrame) error {
		binary.BigEndian.PutUint64(packet[:8], f.seq)
		packet[8] = f.kind
		binary.BigEndian.PutUint16(packet[10:12], uint16(f.size))
		copy(packet[bondHeaderSize:], f.body)
		if err := p.conn.SetWriteDeadline(time.Now().Add(handshakeTimeout)); err != nil {
			return err
		}
		if f.kind != bondAck {
			count := p.sent.Add(1) // Publish before I/O: ACK can arrive before Write returns.
			now := time.Now().UnixNano()
			if count == 1 {
				p.firstSent.Store(now)
			}
			slot := &p.sendTimes[count%bondWindow]
			slot.nanos.Store(now)
			slot.count.Store(count)
		}
		return writeFull(p.conn, packet[:bondHeaderSize+len(f.body)])
	}
	var version, receipts uint64
	ack := func() error {
		b.mu.Lock()
		current, count := b.rxVersion, p.received.Load()
		if version == current && receipts == count {
			b.mu.Unlock()
			return nil
		}
		var body [bondAckSize]byte
		binary.BigEndian.PutUint64(body[:8], count)
		for seq, a := range b.rx {
			if a.data != nil {
				bit := seq - b.rxNext
				body[8+bit/8] |= 1 << (bit % 8)
			}
		}
		f := bondFrame{seq: b.rxNext, kind: bondAck, body: body[:]}
		b.mu.Unlock()
		if err := write(f); err != nil {
			return err
		}
		version, receipts = current, count
		b.mu.Lock()
		b.ackWritten = max(b.ackWritten, current)
		b.signalLocked()
		b.mu.Unlock()
		return nil
	}
	var pending *bondFrame
	dataBurst := 0
	data := func(f bondFrame) error {
		b.mu.Lock()
		block := b.tx[f.seq]
		var original []byte
		if block != nil && !block.delivered && b.ctx.Err() == nil && !b.closing {
			original = block.data
		}
		b.signalLocked()
		b.mu.Unlock()
		if original != nil {
			half := (len(original) + 1) / 2
			switch f.kind {
			case 0:
				f.body = original[:half]
			case 1:
				f.body = original[half : 2*half]
			case 2:
				f.body = packet[bondHeaderSize : bondHeaderSize+half]
				subtle.XORBytes(f.body, original[:half], original[half:2*half])
			case bondFull:
				f.body = original
			}
			return write(f)
		}
		return nil
	}
	for {
		// Consider control before bulk, including when both become ready.
		select {
		case <-b.ctx.Done():
			return
		case <-p.done:
			return
		default:
		}
		select {
		case <-tick.C:
			if err := ack(); err != nil {
				return
			}
		case <-p.ackNow:
			if err := ack(); err != nil {
				return
			}
		default:
		}
		if pending == nil {
			select {
			case f := <-p.repair:
				pending = &f
			default:
			}
		}
		if pending != nil {
			b.mu.Lock()
			block := b.tx[pending.seq]
			needed := block != nil && !block.delivered
			b.mu.Unlock()
			if !needed {
				pending = nil
			} else if !time.Now().Before(pending.due) && (dataBurst >= 8 || len(p.queue) == 0) {
				if err := data(*pending); err != nil {
					return
				}
				pending = nil
				dataBurst = 0
				continue
			}
		}
		if dataBurst < 8 {
			select {
			case f := <-p.queue:
				if err := data(f); err != nil {
					return
				}
				dataBurst++
				continue
			default:
			}
		}
		dataBurst = 0
		var repairs <-chan bondFrame
		var changed <-chan struct{}
		if pending == nil {
			repairs = p.repair
			b.mu.Lock()
			if version == b.rxVersion && receipts == p.received.Load() {
				changed = b.waitLocked()
			}
			b.mu.Unlock()
		}
		if changed != nil && !parked {
			tick.Stop()
			parked = true
		} else if changed == nil && parked {
			tick.Reset(bondAckDelay)
			parked = false
		}
		select {
		case <-changed:
		case <-b.ctx.Done():
			return
		case <-p.done:
			return
		case <-tick.C:
			if err := ack(); err != nil {
				return
			}
		case <-p.ackNow:
			if err := ack(); err != nil {
				return
			}
		case f := <-p.queue:
			if err := data(f); err != nil {
				return
			}
			dataBurst++
		case f := <-repairs:
			pending = &f
		}
	}
}

func bondSymbolMatches(data []byte, kind byte, body []byte) bool {
	if kind == bondFull {
		return bytes.Equal(data, body)
	}
	n := (len(data) + 1) / 2
	if len(body) != n {
		return false
	}
	for i, v := range body {
		left, right := data[i], byte(0)
		if i+n < len(data) {
			right = data[i+n]
		}
		want := left
		if kind == 1 {
			want = right
		} else if kind == 2 {
			want = left ^ right
		}
		if v != want {
			return false
		}
	}
	return true
}

func (b *bondConn) receive(f bondFrame) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if f.seq >= recordLimit || f.kind > bondAck {
		return errBondProtocol
	}
	if f.kind == bondAck {
		if f.size != 0 || len(f.body) != bondAckSize || f.seq > b.txNext {
			return errBondProtocol
		}
		for i := uint64(0); i < bondWindow; i++ {
			if f.body[8+i/8]&(1<<(i%8)) == 0 {
				continue
			}
			seq := f.seq + i
			if seq >= b.txNext {
				return errBondProtocol
			}
			if block := b.tx[seq]; block != nil {
				block.delivered = true
				// Receipt suppresses recovery and releases the original. The
				// sequence still occupies credit until the consumer advances.
				block.data = nil
			}
		}
		if f.seq > b.txAck {
			for seq := b.txAck; seq < f.seq; seq++ {
				delete(b.tx, seq)
			}
			b.txAck = f.seq
		}
		b.txDelivered = max(b.txDelivered, b.txAck)
		for b.txDelivered < b.txNext {
			block := b.tx[b.txDelivered]
			if block == nil || !block.delivered {
				break
			}
			b.txDelivered++
		}
		b.signalLocked()
		return nil
	}
	b.signalLocked()
	want := (f.size + 1) / 2
	if f.kind == bondFull {
		want = f.size
	}
	if f.size <= 0 || f.size > bondBlockSize || len(f.body) != want {
		return errBondProtocol
	}
	if f.seq < b.rxNext {
		return nil
	}
	if f.seq-b.rxNext >= uint64(b.window) {
		return errBondProtocol
	}
	a := b.rx[f.seq]
	if a == nil {
		a = &bondAssembly{size: f.size}
		b.rx[f.seq] = a
	} else if a.size != f.size {
		return errBondProtocol
	}
	if a.data != nil {
		if !bondSymbolMatches(a.data, f.kind, f.body) {
			return errBondProtocol
		}
		return nil
	}
	if f.kind == bondFull {
		for i, part := range a.parts {
			if part != nil && !bondSymbolMatches(f.body, byte(i), part) {
				return errBondProtocol
			}
		}
		a.data = bytes.Clone(f.body)
		a.parts = [3][]byte{}
	} else {
		if a.parts[f.kind] != nil {
			if !bytes.Equal(a.parts[f.kind], f.body) {
				return errBondProtocol
			}
			return nil
		}
		if a.parts[0] == nil && a.parts[1] == nil && a.parts[2] == nil {
			a.parts[f.kind] = bytes.Clone(f.body)
			return nil
		}
		parts := a.parts
		parts[f.kind] = f.body
		n := (a.size + 1) / 2
		decoded := make([]byte, 2*n)
		if parts[0] == nil {
			subtle.XORBytes(decoded[:n], parts[1], parts[2])
			b.recovered.Add(1)
		} else {
			copy(decoded[:n], parts[0])
		}
		if parts[1] == nil {
			subtle.XORBytes(decoded[n:], parts[0], parts[2])
			b.recovered.Add(1)
		} else {
			copy(decoded[n:], parts[1])
		}
		if a.size%2 != 0 && decoded[2*n-1] != 0 {
			return errBondProtocol
		}
		a.data = decoded[:a.size]
		a.parts = [3][]byte{}
	}
	b.rxVersion++
	b.signalLocked()
	return nil
}

func bondSchedulingRTT(p *bondPath) time.Duration {
	estimate := time.Duration(p.rtt.Load())
	if estimate == 0 {
		return 2 * bondAckDelay
	}
	return max(bondAckDelay, min(time.Second, estimate))
}

func (p *bondPath) stalled(now int64, sent, receipt uint64) bool {
	if sent <= receipt {
		return false
	}
	// Measure actual unacknowledged work. A stale last receipt after an idle
	// period says nothing about the next write. If the bounded ring has wrapped,
	// any forward progress is still enough to keep a busy path eligible.
	oldest := p.sendTimes[(receipt+1)%bondWindow].nanos.Load()
	if sent-receipt > bondWindow || p.sendTimes[(receipt+1)%bondWindow].count.Load() != receipt+1 {
		oldest = max(p.firstSent.Load(), p.progress.Load())
	}
	return oldest != 0 && now-oldest > int64(max(time.Second, 2*bondSchedulingRTT(p)+bondAckDelay))
}

// Rank by outstanding work and actual forward receipt, never reverse-only
// heartbeats. Equal paths rotate deterministically to avoid map-order bias.
func (b *bondConn) rankedLocked(seq uint64, paths *[bondPaths]*bondPath) []*bondPath {
	var scores [bondPaths]uint64
	count := 0
	now := time.Now().UnixNano()
	for i := 0; i < bondPaths; i++ {
		p := b.paths[(i+int(seq%bondPaths))%bondPaths]
		if p == nil || !p.alive.Load() || len(p.queue) >= cap(p.queue) {
			continue
		}
		sent, receipt := p.sent.Load(), p.receipts.Load()
		pending := uint64(len(p.queue))
		if sent > receipt {
			pending += sent - receipt
		}
		if p.stalled(now, sent, receipt) {
			pending += 8 * uint64(b.window)
		}
		rtt := bondSchedulingRTT(p)
		pending += uint64((rtt - bondAckDelay) * time.Duration(b.window) / (250 * time.Millisecond))
		// Snapshot each score once. There are at most three entries and
		// equal scores keep their rotation order in the caller's array.
		pos := count
		for pos > 0 && pending < scores[pos-1] {
			paths[pos], scores[pos] = paths[pos-1], scores[pos-1]
			pos--
		}
		paths[pos], scores[pos] = p, pending
		count++
	}
	return paths[:count]
}
func (b *bondConn) dispatchLocked(seq uint64, block *bondBlock, full bool) bool {
	var candidates [bondPaths]*bondPath
	paths := b.rankedLocked(seq, &candidates)
	if len(paths) == 0 {
		return false
	}
	// Only split a block if both data carriers can contribute. A much slower
	// second path can otherwise hold the ordered receive window at its first
	// missing half, even when the quickest path has ample room.
	split := len(paths) > 1 && bondComparablePath(paths[0], paths[1])
	if full || !split {
		path := paths[0]
		if full && block.attempted&path.mask != 0 {
			// A whole original sent on a clearly faster carrier can retry there
			// once. If that also fails, let the remaining paths take a turn.
			firstWholeRetry := block.attempted == path.mask && block.retryRound == 0
			for _, alternate := range paths[1:] {
				if block.attempted&alternate.mask == 0 && (!firstWholeRetry || bondComparablePath(path, alternate)) {
					path = alternate
					break
				}
			}
			if block.attempted&path.mask != 0 {
				block.attempted = 0
				block.retryRound = min(3, block.retryRound+1)
			}
		}
		select {
		case path.queue <- bondFrame{seq: seq, kind: bondFull, size: len(block.data)}:
			block.attempted |= path.mask
			block.sent = time.Now()
			return true
		default:
			return false
		}
	}
	for i, p := range paths {
		frame := bondFrame{seq: seq, kind: byte(i), size: len(block.data)}
		if i == 2 {
			// Delay optional repair until the normal receipt opportunity. On a
			// healthy carrier no parity is computed or written. Its own queue
			// cannot block source data; dropping a full repair queue is safe.
			delay := 2 * bondAckDelay
			delay = max(delay, min(time.Second, 2*b.recoveryRTTLocked()+bondAckDelay))
			frame.due = time.Now().Add(delay)
			select {
			case p.repair <- frame:
			default:
			}
		} else {
			p.queue <- frame
			block.attempted |= p.mask
		}
	}
	block.sent = time.Now()
	return true
}

func bondComparablePath(first, second *bondPath) bool {
	firstRTT, secondRTT := bondSchedulingRTT(first), bondSchedulingRTT(second)
	return secondRTT <= max(2*firstRTT, firstRTT+2*bondAckDelay) &&
		!second.stalled(time.Now().UnixNano(), second.sent.Load(), second.receipts.Load())
}

func (b *bondConn) recoveryRTTLocked() time.Duration {
	fastest, second := time.Second, time.Second
	active := 0
	for _, path := range b.paths {
		if path == nil || !path.alive.Load() {
			continue
		}
		active++
		estimate := time.Duration(path.rtt.Load())
		if estimate < fastest {
			fastest, second = estimate, fastest
		} else {
			second = min(second, estimate)
		}
	}
	if active == bondPaths {
		return second
	}
	return fastest
}

func (b *bondConn) recoverLoop() {
	defer b.wg.Done()
	tick := time.NewTicker(50 * time.Millisecond)
	defer tick.Stop()
	progress := time.Now()
	var delivered uint64
	var inspected uint64
	park := true
	for {
		if park {
			tick.Stop()
			b.mu.Lock()
			for inspected == b.txNext && b.ctx.Err() == nil {
				changed := b.waitLocked()
				b.mu.Unlock()
				if bondWait(b.ctx, changed, time.Time{}) != nil {
					return
				}
				b.mu.Lock()
			}
			b.mu.Unlock()
			progress = time.Now()
			tick.Reset(50 * time.Millisecond)
		}
		select {
		case <-b.ctx.Done():
			return
		case now := <-tick.C:
			b.mu.Lock()
			count, missing := b.txAck, 0
			for _, block := range b.tx {
				if block.delivered {
					count++
				} else {
					missing++
				}
			}
			if count != delivered || missing == 0 {
				progress, delivered = now, count
			}
			park, inspected = missing == 0, b.txNext
			if missing > 0 && now.Sub(progress) > physicalIdleTimeout {
				b.mu.Unlock()
				b.stop(os.ErrDeadlineExceeded)
				return
			}
			delay := max(250*time.Millisecond, min(3*time.Second, 4*b.recoveryRTTLocked()))
			// Bounded batches of originals. Completed blocks and queued
			// duplicates are suppressed; paused readers cannot drive repair.
			budget := 4
			for seq := b.txAck; seq < b.txNext && budget > 0; seq++ {
				block := b.tx[seq]
				if block != nil && !block.delivered && now.Sub(block.sent) >= min(3*time.Second, delay<<block.retryRound) &&
					b.dispatchLocked(seq, block, true) {
					b.retransmitted.Add(1)
					budget--
				}
			}
			b.mu.Unlock()
		}
	}
}

func bondWait(ctx context.Context, changed <-chan struct{}, deadline time.Time) error {
	if deadline.IsZero() {
		select {
		case <-ctx.Done():
			return net.ErrClosed
		case <-changed:
			return nil
		}
	}
	timer := time.NewTimer(time.Until(deadline))
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return net.ErrClosed
	case <-changed:
		return nil
	case <-timer.C:
		return os.ErrDeadlineExceeded
	}
}
func (b *bondConn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	b.readMu.Lock()
	defer b.readMu.Unlock()
	for {
		b.mu.Lock()
		if !b.rd.IsZero() && !time.Now().Before(b.rd) {
			b.mu.Unlock()
			return 0, os.ErrDeadlineExceeded
		}
		if a := b.rx[b.rxNext]; a != nil && a.data != nil {
			n := copy(p, a.data[b.offset:])
			b.offset += n
			if b.offset == len(a.data) {
				delete(b.rx, b.rxNext)
				b.rxNext++
				b.offset = 0
				b.rxVersion++
				b.signalLocked()
				// Return batched consumption credit before a small window drains.
				// The ordinary 20ms receipt timer remains; a paused/idle reader
				// cannot trigger these bounded, half-window control notifications.
				if b.rxNext%uint64(max(1, b.window/2)) == 0 {
					for _, path := range b.paths {
						if path != nil && path.alive.Load() {
							select {
							case path.ackNow <- struct{}{}:
							default:
							}
							break // One live carrier can return logical credit.
						}
					}
				}
			}
			b.mu.Unlock()
			return n, nil
		}
		if b.ctx.Err() != nil {
			err := b.err
			if err == nil {
				err = net.ErrClosed
			}
			b.mu.Unlock()
			return 0, err
		}
		changed, deadline := b.waitLocked(), b.rd
		b.mu.Unlock()
		if err := bondWait(b.ctx, changed, deadline); err != nil && !errors.Is(err, net.ErrClosed) {
			return 0, err
		}
	}
}
func (b *bondConn) Write(p []byte) (int, error) {
	return b.write(p, false)
}

func (b *bondConn) write(p []byte, logicalPacket bool) (int, error) {
	b.writeMu.Lock()
	defer b.writeMu.Unlock()
	prefix := 0
	if logicalPacket {
		if len(p) > maxFrame {
			return 0, errLogicalPacketTooLarge
		}
		prefix = 2
	}
	total := 0
	var block *bondBlock
	for len(p) > 0 || logicalPacket {
		b.mu.Lock()
		if !b.wd.IsZero() && !time.Now().Before(b.wd) {
			b.mu.Unlock()
			return total, os.ErrDeadlineExceeded
		}
		if b.ctx.Err() != nil || b.closing {
			err := b.err
			if err == nil {
				err = net.ErrClosed
			}
			b.mu.Unlock()
			return total, err
		}
		if b.txNext >= recordLimit-1 {
			b.mu.Unlock()
			b.stop(errBondProtocol)
			return total, errBondProtocol
		}
		if b.txNext-b.txAck < uint64(b.window) {
			n := min(len(p), bondBlockSize)
			if block == nil {
				size := n + prefix
				padded := make([]byte, size+size%2)
				if logicalPacket {
					binary.BigEndian.PutUint16(padded, uint16(n))
				}
				copy(padded[prefix:], p[:n])
				block = &bondBlock{data: padded[:size]}
			}
			seq := b.txNext
			if b.dispatchLocked(seq, block, false) {
				b.txNext++
				b.tx[seq] = block
				b.signalLocked()
				b.mu.Unlock()
				if logicalPacket {
					return n, nil
				}
				block = nil
				total += n
				p = p[n:]
				continue
			}
		}
		changed, deadline := b.waitLocked(), b.wd
		b.mu.Unlock()
		if err := bondWait(b.ctx, changed, deadline); err != nil && !errors.Is(err, net.ErrClosed) {
			return total, err
		}
	}
	return total, nil
}
func (b *bondConn) Close() error {
	b.closeOnce.Do(func() {
		b.mu.Lock()
		b.closing = true
		version := b.rxVersion
		b.signalLocked()
		alive := false
		for _, p := range b.paths {
			if p != nil && p.alive.Load() {
				alive = true
				select {
				case p.ackNow <- struct{}{}:
				default:
				}
			}
		}
		if !alive {
			version = b.ackWritten
		}
		b.mu.Unlock()
		// A normal EOF reader may Close immediately. Give its final receipt a
		// bounded chance to reach one sibling; cancellation never waits grace.
		deadline := time.Now().Add(100 * time.Millisecond)
		for {
			b.mu.Lock()
			if b.ackWritten >= version || b.ctx.Err() != nil {
				b.mu.Unlock()
				break
			}
			changed := b.waitLocked()
			b.mu.Unlock()
			if bondWait(b.ctx, changed, deadline) != nil {
				break
			}
		}
		b.cancel()
	})
	<-b.done
	b.releaseOnce.Do(func() {
		b.mu.Lock()
		clear(b.rx)
		trace, failure := b.trace, b.err
		details := bondPhaseDetails{Window: b.window, Recovered: b.recovered.Load(), Reinjected: b.retransmitted.Load()}
		if trace.id != "" {
			details.Paths = new([bondPaths]bondPhasePath)
			for i, path := range b.paths {
				if path != nil {
					details.Paths[i] = bondPhasePath{RTTMS: time.Duration(path.rtt.Load()).Milliseconds(), Sent: path.sent.Load(), Received: path.received.Load(), Receipts: path.receipts.Load()}
				}
			}
		}
		b.mu.Unlock()
		trace.log("bond_close", failure, details)
		if b.onClose != nil {
			b.onClose()
		}
	})
	return nil
}
func (b *bondConn) LocalAddr() net.Addr {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, p := range b.paths {
		if p != nil {
			return p.conn.LocalAddr()
		}
	}
	return address("bond")
}
func (b *bondConn) RemoteAddr() net.Addr {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, p := range b.paths {
		if p != nil {
			return p.conn.RemoteAddr()
		}
	}
	return address("bond")
}
func (b *bondConn) SetDeadline(t time.Time) error {
	b.mu.Lock()
	b.rd = t
	b.wd = t
	b.signalLocked()
	b.mu.Unlock()
	return nil
}
func (b *bondConn) SetReadDeadline(t time.Time) error {
	b.mu.Lock()
	b.rd = t
	b.signalLocked()
	b.mu.Unlock()
	return nil
}
func (b *bondConn) SetWriteDeadline(t time.Time) error {
	b.mu.Lock()
	b.wd = t
	b.signalLocked()
	b.mu.Unlock()
	return nil
}
