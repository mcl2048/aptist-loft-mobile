package hyrakennw

import (
	"context"
	"errors"
	"net"
	"os"
	"sync"
	"time"
)

const nativeWriteLimit = 10 * time.Second

// The session serializes DATA/ACK at writeGate; a server additionally owns the
// hub gate while bound. active is the immutable hard ceiling of that operation.
// Deadline updates may touch the socket only before unbind releases the hub gate.
type nativeWrites struct {
	gate chan struct{}
	set  func(time.Time) error

	mu       sync.Mutex
	deadline time.Time
	changed  chan struct{}
	active   time.Time
	data     bool
}

func earlierNativeTime(first, second time.Time) time.Time {
	if first.IsZero() || !second.IsZero() && second.Before(first) {
		return second
	}
	return first
}

func (writes *nativeWrites) update(ctx context.Context, deadline time.Time) error {
	writes.mu.Lock()
	defer writes.mu.Unlock()
	if ctx.Err() != nil {
		return net.ErrClosed
	}
	writes.deadline = deadline
	if writes.changed != nil {
		close(writes.changed)
		writes.changed = nil
	}
	if writes.data && writes.set != nil {
		return writes.set(earlierNativeTime(deadline, writes.active))
	}
	return nil
}

func (writes *nativeWrites) interrupt() {
	writes.mu.Lock()
	defer writes.mu.Unlock()
	if !writes.active.IsZero() && writes.set != nil {
		_ = writes.set(time.Now())
	}
}

func (writes *nativeWrites) wait(ctx context.Context, gate chan struct{}, hard, ready time.Time) error {
	for {
		writes.mu.Lock()
		deadline := earlierNativeTime(writes.deadline, hard)
		if ctx.Err() != nil {
			writes.mu.Unlock()
			return net.ErrClosed
		}
		now := time.Now()
		if !deadline.IsZero() && !now.Before(deadline) {
			writes.mu.Unlock()
			return os.ErrDeadlineExceeded
		}
		if !ready.IsZero() && !now.Before(ready) {
			writes.mu.Unlock()
			return nil
		}
		select {
		case gate <- struct{}{}:
			writes.mu.Unlock()
			return nil
		default:
		}
		if writes.changed == nil {
			writes.changed = make(chan struct{})
		}
		changed := writes.changed
		writes.mu.Unlock()
		timer := time.NewTimer(time.Until(earlierNativeTime(ready, deadline)))
		select {
		case gate <- struct{}{}:
			timer.Stop()
			if ctx.Err() != nil {
				<-gate
				return net.ErrClosed
			}
			return nil
		case <-ctx.Done():
			timer.Stop()
			return net.ErrClosed
		case <-changed:
			timer.Stop()
		case <-timer.C:
		}
	}
}

func (n *nativeConn) writeFragment(frame []byte) error {
	now := time.Now()
	hard := now.Add(nativeWriteLimit)
	if n.limiter != nil {
		reservation := n.limiter.ReserveN(now, len(frame))
		if !reservation.OK() {
			return errors.New("N(W): native frame exceeds limiter burst")
		}
		if delay := reservation.DelayFrom(now); delay > 0 {
			if delay > nativeWriteLimit {
				reservation.CancelAt(now)
				return os.ErrDeadlineExceeded
			}
			if err := n.writes.wait(n.ctx, nil, hard, now.Add(delay)); err != nil {
				reservation.Cancel()
				return err
			}
		}
	}
	return n.transmit(frame, hard, true)
}

func (n *nativeConn) transmit(frame []byte, hard time.Time, data bool) error {
	writes := &n.writes
	if writes.gate != nil {
		queue := writes
		if !data {
			queue = &nativeWrites{}
		}
		if err := queue.wait(n.ctx, writes.gate, hard, time.Time{}); err != nil {
			return err
		}
		defer func() { <-writes.gate }()
	}
	deadline, err := writes.bind(n.ctx, hard, data)
	if err != nil {
		return err
	}
	// Unbind before releasing the shared gate, including on a failed write.
	defer writes.unbind()
	err = n.send(frame, deadline)
	if err != nil && n.ctx.Err() != nil {
		return net.ErrClosed
	}
	return err
}

func (writes *nativeWrites) bind(ctx context.Context, hard time.Time, data bool) (time.Time, error) {
	writes.mu.Lock()
	defer writes.mu.Unlock()
	if ctx.Err() != nil {
		return time.Time{}, net.ErrClosed
	}
	deadline := hard
	if data {
		deadline = earlierNativeTime(deadline, writes.deadline)
	}
	if !time.Now().Before(deadline) {
		return time.Time{}, os.ErrDeadlineExceeded
	}
	if writes.set != nil {
		if err := writes.set(deadline); err != nil {
			return time.Time{}, err
		}
	}
	writes.active, writes.data = hard, data
	return deadline, nil
}

func (writes *nativeWrites) unbind() {
	writes.mu.Lock()
	writes.active, writes.data = time.Time{}, false
	writes.mu.Unlock()
}
