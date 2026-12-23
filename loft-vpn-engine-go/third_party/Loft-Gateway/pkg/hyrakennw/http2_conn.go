package hyrakennw

import (
	"context"
	"net"
	"net/http"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

const splitDownloadQueue = 1

type h2Conn struct {
	closeRaw, closeOwner func()
	ctx                  context.Context
	cancel               context.CancelCauseFunc
	local, remote        net.Addr
	incoming             chan []byte
	readEnd              error
	readMu               sync.Mutex
	pending              []byte
	writeMu              sync.Mutex
	send                 func([]byte) error
	upload               *h2Upload
	owner                *http.ClientConn
	edge                 EdgeHTTP3Conn
	postWriteTime        time.Duration // Unique POST sender owns this completed trace receipt.
	postQueueAge         time.Duration
	postBacklog          int
	goAway               atomic.Bool
	pingACKs             atomic.Uint64
	trace                phaseDetails
	traceScope           string
	traceStarted         time.Time
	traceClose           sync.Once
	deadlineMu           sync.Mutex
	readBy, writeBy      time.Time
	readWake             chan struct{}
	writeTimer           *time.Timer
	writing              bool
	observation          *edgeCarrierObservation
}

type h2Upload struct {
	buffer                   [2 * h2ChunkSize]byte
	accepted, acknowledged   uint64
	ready, changed           chan struct{}
	senderDone, receiverDone chan struct{}
	chunkLimit               int
	adaptive                 bool
	rtt                      time.Duration
	backlogSince             time.Time
}

func (upload *h2Upload) notifyLocked() {
	if upload.changed != nil {
		close(upload.changed)
		upload.changed = nil
	}
}

func (upload *h2Upload) waitLocked() <-chan struct{} {
	if upload.changed == nil {
		upload.changed = make(chan struct{})
	}
	return upload.changed
}

func (conn *h2Conn) uploadError() error {
	if err := context.Cause(conn.ctx); err != nil {
		return err
	}
	select {
	case <-conn.upload.receiverDone:
		return net.ErrClosed
	default:
		return nil
	}
}

func newH2Conn(parent context.Context, local, remote net.Addr) *h2Conn {
	ctx, cancel := context.WithCancelCause(parent)
	return &h2Conn{
		ctx: ctx, cancel: cancel, local: local, remote: remote,
		incoming: make(chan []byte, splitDownloadQueue), readWake: make(chan struct{}, 1),
	}
}

func (conn *h2Conn) LocalAddr() net.Addr  { return conn.local }
func (conn *h2Conn) RemoteAddr() net.Addr { return conn.remote }
func (conn *h2Conn) Close() error {
	conn.cancel(net.ErrClosed)
	if conn.closeRaw != nil {
		conn.closeRaw()
	}
	if conn.closeOwner != nil {
		conn.closeOwner()
	}
	if upload := conn.upload; upload != nil {
		<-upload.senderDone
		<-upload.receiverDone
	}
	conn.traceClose.Do(func() { conn.logHTTP2("h2_close", context.Cause(conn.ctx), 0, 0, 0) })
	return nil
}

func (conn *h2Conn) logHTTP2(stage string, err error, status int, sequence uint64, bytes int, post ...*edgePOSTStats) {
	if phaseLogPath == "" || conn.trace.Carrier == "" {
		return
	}
	details := conn.trace
	details.PingACKs = conn.pingACKs.Load()
	details.Sequence = sequence
	details.Bytes = bytes
	if len(post) != 0 {
		details.POST = post[0]
	}
	if owner, ok := conn.edge.(interface{ EdgeStats() EdgeQUICStats }); ok {
		stats := owner.EdgeStats()
		details.QUIC = &stats
	}
	logPhase(conn.traceScope, stage, conn.traceStarted, err, status, details)
}

func h2Trace(raw net.Conn) phaseDetails {
	if conn, ok := raw.(*h2Conn); ok {
		return conn.trace
	}
	return phaseDetails{}
}

func (conn *h2Conn) SetDeadline(deadline time.Time) error {
	if err := conn.SetReadDeadline(deadline); err != nil {
		return err
	}
	return conn.SetWriteDeadline(deadline)
}

func (conn *h2Conn) SetReadDeadline(deadline time.Time) error {
	conn.deadlineMu.Lock()
	conn.readBy = deadline
	conn.deadlineMu.Unlock()
	select {
	case conn.readWake <- struct{}{}:
	default:
	}
	return nil
}

func (conn *h2Conn) SetWriteDeadline(deadline time.Time) error {
	conn.deadlineMu.Lock()
	defer conn.deadlineMu.Unlock()
	conn.writeBy = deadline
	if conn.upload != nil {
		conn.upload.notifyLocked()
	}
	conn.armWriterLocked()
	return nil
}

func (conn *h2Conn) armWriterLocked() {
	if conn.writeTimer != nil {
		conn.writeTimer.Stop()
	}
	if !conn.writing || conn.writeBy.IsZero() {
		return
	}
	if conn.writeTimer == nil {
		conn.writeTimer = time.AfterFunc(time.Until(conn.writeBy), func() {
			conn.deadlineMu.Lock()
			defer conn.deadlineMu.Unlock()
			if conn.writing && !conn.writeBy.IsZero() && !time.Now().Before(conn.writeBy) {
				conn.cancel(os.ErrDeadlineExceeded)
			}
		})
	} else {
		conn.writeTimer.Reset(time.Until(conn.writeBy))
	}
}

func (conn *h2Conn) Read(dst []byte) (int, error) {
	if len(dst) == 0 {
		return 0, nil
	}
	conn.readMu.Lock()
	defer conn.readMu.Unlock()
	for {
		if err := context.Cause(conn.ctx); err != nil {
			return 0, err
		}
		conn.deadlineMu.Lock()
		deadline := conn.readBy
		conn.deadlineMu.Unlock()
		if !deadline.IsZero() && !time.Now().Before(deadline) {
			return 0, os.ErrDeadlineExceeded
		}
		if len(conn.pending) > 0 {
			count := copy(dst, conn.pending)
			conn.pending = conn.pending[count:]
			if len(conn.pending) == 0 {
				conn.pending = nil
			}
			return count, nil
		}
		var timeout <-chan time.Time
		if !deadline.IsZero() {
			timeout = time.After(time.Until(deadline))
		}
		select {
		case data, ok := <-conn.incoming:
			if !ok {
				conn.cancel(conn.readEnd)
				return 0, context.Cause(conn.ctx)
			}
			conn.pending = data
		case <-conn.readWake:
		case <-timeout:
		case <-conn.ctx.Done():
		}
	}
}

func (conn *h2Conn) Write(src []byte) (int, error) {
	conn.writeMu.Lock()
	defer conn.writeMu.Unlock()
	if err := context.Cause(conn.ctx); err != nil {
		return 0, err
	}
	conn.deadlineMu.Lock()
	if !conn.writeBy.IsZero() && !time.Now().Before(conn.writeBy) {
		conn.deadlineMu.Unlock()
		return 0, os.ErrDeadlineExceeded
	}
	conn.writing = true
	conn.armWriterLocked()
	conn.deadlineMu.Unlock()
	defer func() {
		conn.deadlineMu.Lock()
		conn.writing = false
		conn.armWriterLocked()
		conn.deadlineMu.Unlock()
	}()
	if conn.upload != nil {
		return conn.enqueue(src)
	}
	written := 0
	for written < len(src) {
		end := written + min(h2ChunkSize, len(src)-written)
		if err := conn.send(src[written:end]); err != nil {
			conn.cancel(err)
			return written, context.Cause(conn.ctx)
		}
		written = end
		if err := context.Cause(conn.ctx); err != nil {
			return written, err
		}
	}
	return written, nil
}

func (conn *h2Conn) enqueue(src []byte) (int, error) {
	upload := conn.upload
	written := 0
	for written < len(src) {
		conn.deadlineMu.Lock()
		if err := conn.uploadError(); err != nil {
			conn.deadlineMu.Unlock()
			return written, err
		}
		available := len(upload.buffer) - int(upload.accepted-upload.acknowledged)
		if available == 0 {
			changed := upload.waitLocked()
			conn.deadlineMu.Unlock()
			select {
			case <-changed:
			case <-conn.ctx.Done():
			case <-upload.receiverDone:
			}
			continue
		}
		start := int(upload.accepted % uint64(len(upload.buffer)))
		count := min(available, len(src)-written)
		first := copy(upload.buffer[start:], src[written:written+count])
		copy(upload.buffer[:], src[written+first:written+count])
		if err := conn.uploadError(); err != nil {
			conn.deadlineMu.Unlock()
			return written, err
		}
		if upload.accepted == upload.acknowledged {
			upload.backlogSince = time.Now()
		}
		upload.accepted += uint64(count)
		written += count
		conn.deadlineMu.Unlock()
		select {
		case upload.ready <- struct{}{}:
		default:
		}
	}
	return written, nil
}

func (conn *h2Conn) sendHTTP2() {
	upload := conn.upload
	defer close(upload.senderDone)
	// send borrows this snapshot until empty 204 EOF and WroteRequest both
	// succeed. On any error the sender exits without reusing or replaying it.
	var snapshot [h2ChunkSize]byte
	for {
		conn.deadlineMu.Lock()
		chunkLimit := upload.chunkLimit
		if chunkLimit == 0 {
			chunkLimit = h2ChunkSize
		}
		count := min(chunkLimit, int(upload.accepted-upload.acknowledged))
		if count == 0 {
			conn.deadlineMu.Unlock()
			select {
			case <-conn.ctx.Done():
				return
			case <-upload.receiverDone:
				return
			case <-upload.ready:
				continue
			}
		}
		start := int(upload.acknowledged % uint64(len(upload.buffer)))
		data := snapshot[:count:count]
		first := copy(data, upload.buffer[start:])
		copy(data[first:], upload.buffer[:])
		conn.postQueueAge = max(time.Duration(0), time.Since(upload.backlogSince))
		conn.postBacklog = int(upload.accepted - upload.acknowledged)
		conn.deadlineMu.Unlock()
		if conn.uploadError() != nil {
			return
		}
		started := time.Now()
		if err := conn.send(data); err != nil {
			conn.cancel(err)
			return
		}
		conn.deadlineMu.Lock()
		upload.acknowledged += uint64(count)
		if upload.acknowledged == upload.accepted {
			upload.backlogSince = time.Time{}
		}
		if upload.adaptive {
			elapsed := time.Since(started)
			if count < 4<<10 && (upload.rtt == 0 || elapsed < upload.rtt) {
				upload.rtt = elapsed
			}
			// Tiny confirmed handshake/control POSTs provide a latency floor.
			// A fixed RTT must not shrink fast transfers to 4-KiB requests.
			// Real request-write backpressure remains a lower bound, including
			// when an intermediary delays acknowledgement independently.
			transfer := max(elapsed-upload.rtt, conn.postWriteTime)
			upload.chunkLimit = h2ConfirmedChunkLimit(chunkLimit, count, transfer)
		}
		upload.notifyLocked()
		conn.deadlineMu.Unlock()
	}
}

func (conn *h2Conn) Flush() error {
	return conn.FlushContext(conn.ctx)
}

// FlushContext can abandon one logical FIN waiter without canceling siblings.
// The physical POST budget still cancels the carrier on an uncertain failure.
func (conn *h2Conn) FlushContext(ctx context.Context) error {
	if ctx == nil {
		return context.Canceled
	}
	if err := context.Cause(ctx); err != nil {
		return err
	}
	upload := conn.upload
	if upload == nil {
		return nil
	}
	started := time.Now()
	limit := started.Add(30 * time.Second)
	idle := started.Add(10 * time.Second)
	conn.deadlineMu.Lock()
	defer conn.deadlineMu.Unlock()
	barrier := upload.accepted
	confirmed := upload.acknowledged
	for {
		if err := context.Cause(ctx); err != nil {
			return err
		}
		if upload.acknowledged >= barrier {
			// A later download EOF cannot revoke a completed POST. Keep caller
			// cancellation above this check, and fail any still-unconfirmed
			// barrier below; this never permits a new upload or a retry.
			return nil
		}
		if err := conn.uploadError(); err != nil {
			return err
		}
		// A finite FIFO can take multiple POSTs on a weak but progressing
		// link. Only complete, ordered acknowledgements renew this idle clock;
		// new writes cannot move this barrier or its absolute 30-second cap.
		if upload.acknowledged > confirmed {
			confirmed = upload.acknowledged
			idle = time.Now().Add(10 * time.Second)
		}
		deadline := limit
		if idle.Before(deadline) {
			deadline = idle
		}
		if !conn.writeBy.IsZero() && conn.writeBy.Before(deadline) {
			deadline = conn.writeBy
		}
		if !time.Now().Before(deadline) {
			conn.cancel(os.ErrDeadlineExceeded)
			return context.Cause(conn.ctx)
		}
		changed := upload.waitLocked()
		conn.deadlineMu.Unlock()
		timer := time.NewTimer(time.Until(deadline))
		select {
		case <-changed:
		case <-ctx.Done():
		case <-conn.ctx.Done():
		case <-upload.receiverDone:
		case <-timer.C:
		}
		timer.Stop()
		conn.deadlineMu.Lock()
	}
}
