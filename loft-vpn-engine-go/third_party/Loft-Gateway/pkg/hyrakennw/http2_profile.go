package hyrakennw

import (
	"context"
	"encoding/binary"
	"net"
	"time"

	"loft.local/hydra"
)

// HTTP2CDNProfile is independent of the direct and WebSocket presets. TCP's
// verified Brutal/BBR/CUBIC owner still controls loss recovery and pacing; this
// profile owns HTTP credit, complete-record batching and physical fanout only.
const HTTP2CDNProfile = "http2-cdn-download-v1"

const h2TargetStreams = 4

func peerHTTP2SoftStreams(peer *physical) int32 {
	if carrier, ok := peer.raw.(*h2Conn); ok {
		return carrier.observation.softStreams()
	}
	return h2TargetStreams
}

const h2LogicalBatchLimit = 32 << 10

// Combine complete, unchanged logical packets only within this caller's Write.
// The original 16-KiB packet ceiling and authenticated FIN remain intact. One
// immutable owned batch fits a single existing mux DATA frame, removing the
// header-only POSTs without a timer, background buffer or larger receive credit.
func (stream *Stream) writeHTTP2StreamLocked(data []byte) (int, error) {
	total := 0
	remaining := min(h2LogicalBatchLimit, len(data))
	capacity := min(h2LogicalBatchLimit, remaining+2*(1+(remaining-1)/maxFrame))
	batch := make([]byte, 0, capacity)
	for total < len(data) {
		// A successful mux Write ends its borrow. Reuse only within this call:
		// on timeout/error the mux may still own the bytes, so return without
		// touching them and leave any subsequent caller its own allocation.
		batch = batch[:0]
		payload := 0
		for len(batch)+2 < h2LogicalBatchLimit && total+payload < len(data) {
			count := min(maxFrame, len(data)-total-payload, h2LogicalBatchLimit-len(batch)-2)
			batch = binary.BigEndian.AppendUint16(batch, uint16(count))
			batch = append(batch, data[total+payload:total+payload+count]...)
			payload += count
		}
		if err := writeFull(stream.conn, batch); err != nil {
			_ = stream.Close()
			return total, err // An uncertain suffix is never sent a second time.
		}
		total += payload
	}
	return total, nil
}

// SplitReceiveWindows bounds the client-side download credit on H2 and edge H3
// according to the same process memory budget.
func SplitReceiveWindows() (stream, connection int) {
	// A long GET is the sole large response on each client-owned H2 socket.
	// Leave separate connection credit for short upload acknowledgements. The
	// windows are demand allocated and shrink with the existing memory profile;
	// they are additional to the encrypted mux budget, not a process RSS bound.
	stream = min(4<<20, protocolResources.receive/2)
	connection = min(protocolResources.receive, stream+(128<<10))
	return stream, connection
}

func http2ProfileOriginWindows() (stream, connection int) {
	// Origins receive only finite <=64-KiB POSTs. A large download window
	// belongs to the client, and must not grant unauthenticated origin peers
	// several MiB of unread body credit on each admitted TLS connection.
	return min(128<<10, protocolResources.receive/8), min(512<<10, protocolResources.receive/2)
}

func (records *recordConn) configureHTTP2(policy *hydra.Config, shape [32]byte, shell string) error {
	shaper, err := newWireShaper(policy, "hyraken-nw/http2-cdn/v1", shape,
		hydra.Limits{MaxPayload: maxFrame, MaxPadding: 256, PaddingBurst: 2048, PaddingPerSecond: 2048},
		hydra.TrafficOptions{Framing: hydra.Framing{Envelope: 39}})
	if err != nil {
		return err
	}
	records.shaper = shaper
	if shell != "tls" {
		// The historical type is a shared complete-encrypted-record aggregator,
		// not an RFC6455 frame. HTTP/2 has its own seed and Hydra generation, and
		// the same 64-KiB hard ceiling. Every record retains AEAD and accounting;
		// the function tail flushes immediately with no timer or extra queue.
		seed := authMAC(shape[:], "http2-record-batch/v1", HTTP2CDNProfile, "")
		records.wsBatch = &webSocketBatch{seed: seed}
	}
	return nil
}

func (client *Client) acquireHTTP2(ctx context.Context) (*physical, error) {
	target := edgeTargetFromContext(ctx)
	preferH2 := client.edgeQuality.preferH2(target, time.Now())
	due := preferH2 && client.edgeQuality.recoveryDue(target, time.Now())
	recovery, exploreH2, sequentialRecovery := false, false, false
	for {
		client.mu.Lock()
		if client.closed {
			client.mu.Unlock()
			return nil, net.ErrClosed
		}
		if err := ctx.Err(); err != nil {
			client.mu.Unlock()
			return nil, err
		}
		var best *physical
		var fallback *physical
		var retired *physical
		var idleH3, idleH2, idlePoorH3 *physical
		now := time.Now()
		peerRank := func(peer *physical) int {
			return client.edgePeerRank(peer, target, now)
		}
		for peer := range client.peers {
			active := peer.active.Load()
			if peer.retiring.Load() {
				continue
			}
			carrier, split := peer.raw.(*h2Conn)
			if split && !carrier.canReuseHTTP2() {
				if active == 0 {
					retired = peer
					break
				}
				continue // Existing authenticated tails remain owned by their readers.
			}
			if !peer.reusable || active >= maxStreams || peer.mux.IsClosed() || peer.ctx.Err() != nil {
				continue
			}
			if carrier, ok := peer.raw.(*h2Conn); ok && client.cfg.HTTP2.EdgeHTTP3 && carrier.edge == nil {
				if active == 0 && client.edgeQuality == nil {
					retired = peer // free the slot to retry H3 on this demand
					break
				}
				if fallback == nil || active < fallback.active.Load() {
					fallback = peer
				}
				if active == 0 {
					idleH2 = peer
				}
				continue
			}
			if active == 0 && client.cfg.HTTP2.EdgeHTTP3 {
				idleH3 = peer
				if peerRank(peer) >= 2 {
					idlePoorH3 = peer
				}
			}
			if best == nil || peerRank(peer) < peerRank(best) || peerRank(peer) == peerRank(best) && active < best.active.Load() {
				best = peer
			}
		}
		hasH3 := best != nil
		if due && hasH3 && client.edgeQuality.claimH3Recovery(target, now) {
			recovery, preferH2, due = true, false, false
		}
		warmH3 := due && !hasH3 && fallback != nil && !now.Before(client.edgeBlockedUntil) && client.edgeQuality.warmDue(target, now)
		if fallback != nil && !recovery && !preferH2 && !exploreH2 {
			exploreH2 = client.edgeQuality.claimH2Trial(target, now)
		}
		if fallback != nil && !recovery && (preferH2 || exploreH2 || best != nil && peerRank(best) != 0) {
			best = fallback
		}
		if retired == nil && preferH2 && !due && idleH3 != nil {
			retired = idleH3
		}
		if retired == nil && !recovery && fallback != nil && idlePoorH3 != nil {
			retired = idlePoorH3
		}
		if retired == nil && warmH3 && len(client.peers) >= client.cfg.Connections && idleH2 != nil {
			sequentialRecovery = len(client.peers) == 1
			retired = idleH2
		}
		if retired == nil && !hasH3 && !preferH2 && !exploreH2 && idleH2 != nil && len(client.peers) >= client.cfg.Connections && !now.Before(client.edgeBlockedUntil) {
			retired = idleH2 // Sequential H2 exploration cannot pin a one-carrier node.
		}
		if retired != nil {
			client.retireIdleLocked(retired)
			client.mu.Unlock()
			continue
		}
		warmH2 := false
		if best != nil && client.cfg.HTTP2.EdgeHTTP3 {
			if carrier, ok := best.raw.(*h2Conn); ok {
				warmH2 = carrier.edge != nil && fallback == nil && client.edgeQuality.needsH2(target, now)
			}
		}
		if warmH2 && len(client.peers) == client.cfg.Connections && idleH3 != nil && client.edgeQuality.claimH2Trial(target, now) {
			// A one-carrier node can compare sequential business flows without
			// exceeding its configured cap. Only an idle H3 owner is replaced.
			exploreH2 = true
			client.retireIdleLocked(idleH3)
			client.mu.Unlock()
			continue
		}
		// An active H2 stream must not pin a full pool to H2 indefinitely.
		// Allow one H3-only replacement to overlap the old streams until
		// they drain, charged to the existing global physical permit pool.
		recoverH3 := !hasH3 && fallback != nil && fallback.active.Load() > 0 && len(client.peers) == client.cfg.Connections
		if client.edgeQuality != nil && preferH2 {
			recoverH3 = recoverH3 && due && warmH3
		}
		if recoverH3 && now.Before(client.edgeBlockedUntil) {
			best = fallback
			recoverH3 = false
		}
		softStreams := int32(h2TargetStreams)
		if best != nil {
			softStreams = peerHTTP2SoftStreams(best)
		}
		grow := recoverH3 || len(client.peers) < client.cfg.Connections &&
			(best == nil || warmH2 || warmH3 || best.active.Load()+1 >= softStreams && !now.Before(client.h2Retry))
		growRoute := splitAuto
		if preferH2 || exploreH2 || warmH2 {
			growRoute = splitH2
		}
		if recoverH3 || warmH3 || recovery || sequentialRecovery {
			growRoute = splitH3
		}
		if grow {
			select {
			case client.dialGate <- struct{}{}:
				if recoverH3 && best == nil && !due {
					// Recovery is optional while an authenticated H2 owner has
					// capacity. Never queue behind global permits at its expense.
					select {
					case physicalSlots <- struct{}{}:
						client.mu.Unlock()
						peer, err := client.growHTTP2(ctx, now, true)
						if allEdgeAttemptsBlocked(err) {
							continue
						}
						return peer, err
					default:
						<-client.dialGate
					}
					break
				}
				if best == nil {
					changed := client.changed
					client.mu.Unlock()
					select {
					case physicalSlots <- struct{}{}:
						// Permit delivery can race caller cancellation. Recheck
						// before spending a quality probe or opening any socket.
						if ctx.Err() != nil || client.ctx.Err() != nil {
							releasePhysicalSlot()
							client.mu.Lock()
							<-client.dialGate
							client.signalLocked()
							client.mu.Unlock()
							if err := ctx.Err(); err != nil {
								return nil, err
							}
							return nil, net.ErrClosed
						}
						if sequentialRecovery && !client.edgeQuality.claimH3SetupTrial(target, time.Now()) {
							releasePhysicalSlot()
							client.mu.Lock()
							<-client.dialGate
							client.signalLocked()
							client.mu.Unlock()
							sequentialRecovery, due = false, false
							continue
						}
						peer, err := client.growHTTP2Route(ctx, now, growRoute)
						if (recoverH3 || sequentialRecovery) && allEdgeAttemptsBlocked(err) {
							sequentialRecovery, due = false, false
							continue // revalidate the existing H2 peer under the lock
						}
						return peer, err
					case <-changed:
					case <-ctx.Done():
					}
					client.mu.Lock()
					<-client.dialGate
					client.signalLocked()
					client.mu.Unlock()
					continue
				}
				select {
				case physicalSlots <- struct{}{}:
					if warmH3 && !client.edgeQuality.claimH3Warm(target, now) {
						releasePhysicalSlot()
						<-client.dialGate
						break
					}
					// A healthy authenticated owner serves the current OPEN while
					// one bounded sibling is established. No existing business is
					// moved or replayed, and unavailable optional permits do not
					// delay delivery. Client.Close cancels and joins this worker.
					best.active.Add(1)
					client.wg.Add(1)
					client.mu.Unlock()
					go client.growHTTP2BackgroundRoute(now, growRoute, target)
					return best, nil
				default:
					<-client.dialGate
				}
			default:
			}
		}
		if best == nil && fallback != nil {
			// A sibling recovery may already hold dialGate. Its lifetime
			// must not become this OPEN's wait on the verified fallback.
			best = fallback
		}
		if best != nil {
			best.active.Add(1)
			client.mu.Unlock()
			return best, nil
		}
		changed := client.changed
		client.mu.Unlock()
		select {
		case <-changed:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

func (client *Client) growHTTP2(ctx context.Context, started time.Time, h3Only bool) (*physical, error) {
	route := splitAuto
	if h3Only {
		route = splitH3
	}
	return client.growHTTP2Route(ctx, started, route)
}

func (client *Client) growHTTP2Route(ctx context.Context, started time.Time, route splitRoute) (*physical, error) {
	peer, err := client.connectCarrierWithSlot(ctx, started, route)
	client.mu.Lock()
	if err != nil {
		client.h2Retry = time.Now().Add(time.Second)
	} else {
		client.h2Retry = time.Time{}
	}
	if route == splitH3 && allEdgeAttemptsBlocked(err) {
		client.edgeBlockedUntil = time.Now().Add(edgeFirstReplyTimeout)
	} else if route != splitH2 {
		client.edgeBlockedUntil = time.Time{}
	}
	<-client.dialGate
	client.signalLocked()
	client.mu.Unlock()
	return peer, err
}

func (client *Client) growHTTP2BackgroundRoute(started time.Time, route splitRoute, target uint64) {
	defer client.wg.Done()
	ctx, cancel := context.WithTimeout(client.ctx, 2*handshakeTimeout)
	defer cancel()
	if target != 0 {
		ctx = context.WithValue(ctx, edgeTargetContextKey{}, target)
	}
	peer, err := client.growHTTP2Route(ctx, started, route)
	if err == nil {
		peer.release() // A warm sibling owns no logical OPEN or stream permit.
	}
}
