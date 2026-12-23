package hyrakennw

import (
	"context"
	"encoding/binary"
	"net"
	"sync/atomic"
	"time"
)

const (
	wsTargetStreams = 4
	wsSlowWrite     = 40 * time.Millisecond
	wsRecovery      = 500 * time.Millisecond
	wsGrowthBackoff = time.Second
)

var wsClock = time.Now()

type webSocketBatch struct {
	buf        []byte
	seed       [32]byte
	generation uint64
	target     int
}

func (c *recordConn) enableWebSocketBatch(shape [32]byte) {
	c.wsBatch = &webSocketBatch{seed: shape}
}

func (batch *webSocketBatch) ready(shaper *wireShaper) bool {
	// Reserve space for the largest next record, including salt and padding.
	const ceiling = websocketMessageLimit - (16 + 39 + 512 + maxFrame)
	if len(batch.buf) >= ceiling {
		return true
	}
	if len(batch.buf) < 24<<10 || !shaper.enabled {
		return false
	}
	generation := shaper.engine.Snapshot().Generation
	if batch.target == 0 || batch.generation != generation {
		// Keep the same throughput window, but domain-separate each node/epoch
		// rather than mapping all nodes onto 25 targets with one shared shift.
		// Only the serialized writer derives this target, once per Hydra epoch.
		var epoch [8]byte
		binary.BigEndian.PutUint64(epoch[:], generation)
		material := authMAC(batch.seed[:], "websocket-batch/v1", "hyraken-nw", "", epoch[:])
		batch.target = (24 << 10) + int(binary.BigEndian.Uint32(material[:4])%((24<<10)+1))
		batch.generation = generation
	}
	return len(batch.buf) >= batch.target
}

func (batch *webSocketBatch) flush(records *recordConn) error {
	err := records.writeWire(batch.buf)
	batch.buf = batch.buf[:0]
	return err
}

// Only the serialized carrier write is timed, not profile delays or rate waits.
type webSocketWriter struct {
	net.Conn
	started, slowUntil atomic.Int64
}

func (writer *webSocketWriter) Write(data []byte) (int, error) {
	start := time.Since(wsClock)
	writer.started.Store(int64(start))
	written, err := writer.Conn.Write(data)
	finish := time.Since(wsClock)
	if finish-start >= wsSlowWrite {
		writer.slowUntil.Store(int64(finish + wsRecovery))
	}
	writer.started.Store(0)
	return written, err
}

func (writer *webSocketWriter) pressure(now time.Duration) int32 {
	if writer == nil {
		return 0
	}
	if start := time.Duration(writer.started.Load()); start != 0 && now-start >= wsSlowWrite {
		return 2 * wsTargetStreams
	}
	if now < time.Duration(writer.slowUntil.Load()) {
		return wsTargetStreams
	}
	return 0
}

func (c *Client) webSocketTarget() int32 {
	if c.wsTarget == 2 {
		return 2
	}
	return wsTargetStreams
}

func (c *Client) acquireWebSocket(ctx context.Context) (*physical, error) {
	for {
		c.mu.Lock()
		if c.closed {
			c.mu.Unlock()
			return nil, net.ErrClosed
		}
		if err := ctx.Err(); err != nil {
			c.mu.Unlock()
			return nil, err
		}
		now := time.Now()
		var best *physical
		var load, bestPressure int32
		for peer := range c.peers {
			active := peer.active.Load()
			if !peer.reusable || active >= maxStreams || peer.mux.IsClosed() || peer.ctx.Err() != nil {
				continue
			}
			pressure := peer.wsWriter.pressure(now.Sub(wsClock))
			score := active + pressure
			if best == nil || score < load {
				best, load, bestPressure = peer, score, pressure
			}
		}
		growthTarget := c.webSocketTarget()
		if c.cfg.Mode == "flash" && bestPressure == 0 && growthTarget == wsTargetStreams {
			// Flash's asynchronous growth serves the current request on this peer.
			// Count it toward the original four-flow target; otherwise a nine-flow
			// cohort settles at 5+4 on two peers instead of the old 4+4+1 on three.
			// Retain measured CUBIC and existing Beast expansion thresholds.
			growthTarget--
		}
		if len(c.peers) < c.cfg.Connections && (best == nil || load >= growthTarget && !now.Before(c.wsRetry)) {
			// Optional growth must never queue a usable peer behind a scarce permit.
			select {
			case c.dialGate <- struct{}{}:
				if best == nil {
					// Before obtaining a physical permit, released stream capacity
					// or Close must wake this original waiter too. Capture changed
					// under the peer lock so a release cannot be lost in between.
					changed := c.changed
					c.mu.Unlock()
					select {
					case physicalSlots <- struct{}{}:
						return c.growWebSocket(ctx, now)
					case <-changed:
					case <-ctx.Done():
					}
					c.mu.Lock()
					<-c.dialGate
					c.signalLocked()
					c.mu.Unlock()
					continue
				}
				select {
				case physicalSlots <- struct{}{}:
					if bestPressure == 0 {
						// A usable authenticated carrier serves this request now.
						// Grow at most one sibling under the already held permits;
						// Client.Close owns and joins that bounded setup operation.
						// Flash also avoids making a healthy flow wait for a lossy
						// optional TLS/HTTP/key setup; its 85% budget is unchanged.
						best.active.Add(1)
						c.wg.Add(1)
						c.mu.Unlock()
						go c.growWebSocketBackground(now)
						return best, nil
					}
					c.mu.Unlock()
					return c.growWebSocket(ctx, now)
				default:
					<-c.dialGate
				}
			default:
			}
		}
		if best != nil {
			best.active.Add(1)
			c.mu.Unlock()
			return best, nil
		}
		changed := c.changed
		c.mu.Unlock()
		select {
		case <-changed:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

func (c *Client) growWebSocketBackground(started time.Time) {
	defer c.wg.Done()
	// Only carrier and hybrid keys are established; no logical OPEN or business
	// data is sent. Both original eight-second phase ceilings remain in force.
	ctx, cancel := context.WithTimeout(c.ctx, 2*handshakeTimeout)
	defer cancel()
	peer, err := c.growWebSocket(ctx, started)
	if err == nil {
		// connectWithSlot reserves one active stream for its ordinary caller.
		// This idle sibling has no logical stream, so relinquish that reservation.
		peer.release()
	}
}

// The caller owns both the growth gate and one actual physical permit.
func (c *Client) growWebSocket(ctx context.Context, started time.Time) (*physical, error) {
	peer, err := c.connectWithSlot(ctx, started)
	c.mu.Lock()
	if err != nil {
		c.wsRetry = time.Now().Add(wsGrowthBackoff)
	} else {
		c.wsRetry = time.Time{}
	}
	<-c.dialGate
	c.signalLocked()
	c.mu.Unlock()
	return peer, err
}
