package hyrakennw

import (
	"context"
	"crypto/hmac"
	"encoding/binary"
	"errors"
	"io"
	"sync"
	"time"
)

// Hybrid offers exceed a safe UDP payload. Only handshake messages are retried;
// business datagrams are never replayed by this transport. Every fragment is
// HMAC-gated before creating a session or allocating reassembly storage.
const nativeMTU = 1232
const nativeHSHeader = 52
const nativeHSChunk = nativeMTU - nativeHSHeader
const nativeHandshakeRetryInterval = 300 * time.Millisecond

var nativeHSMagic = [4]byte{'H', 'N', 'W', 1}

type nativeHSFragment struct {
	id                 [8]byte
	step, index, count byte
	body               []byte
}

func nativeHSSize(step byte) int {
	switch step {
	case 0:
		return helloSize
	case 1:
		return replySize
	case 2, 3:
		return 32
	}
	return 0
}

func parseNativeHS(p []byte, key [32]byte) (nativeHSFragment, bool) {
	if len(p) < nativeHSHeader || len(p) > nativeMTU || string(p[:4]) != string(nativeHSMagic[:]) || p[15] != 0 || p[18] != 0 || p[19] != 0 {
		return nativeHSFragment{}, false
	}
	size := nativeHSSize(p[12])
	count := (size + nativeHSChunk - 1) / nativeHSChunk
	index := int(p[13])
	if size == 0 || int(p[14]) != count || index >= count || int(binary.BigEndian.Uint16(p[16:18])) != size || len(p)-nativeHSHeader != min(nativeHSChunk, size-index*nativeHSChunk) {
		return nativeHSFragment{}, false
	}
	expected := authMAC(key[:], "native-fragment", "udp", "", p[:20], p[nativeHSHeader:])
	if !hmac.Equal(expected[:], p[20:nativeHSHeader]) {
		return nativeHSFragment{}, false
	}
	f := nativeHSFragment{step: p[12], index: p[13], count: p[14], body: p[nativeHSHeader:]}
	copy(f.id[:], p[4:12])
	return f, true
}

type nativeHandshake struct {
	ctx                 context.Context
	id                  [8]byte
	key                 [32]byte
	client              bool
	send                func([]byte, time.Time) error
	mu                  sync.Mutex
	readStep, writeStep byte
	parts               [][]byte
	delivered           [4]bool
	sent                [4][][]byte
	last                [][]byte
	incoming            chan []byte
	pending             []byte
	retries             chan [][]byte
	requested           [4]time.Time
}

func newNativeHandshake(ctx context.Context, id [8]byte, key [32]byte, client bool, send func([]byte, time.Time) error) *nativeHandshake {
	h := &nativeHandshake{ctx: ctx, id: id, key: key, client: client, send: send, incoming: make(chan []byte, 1)}
	if client {
		h.readStep = 1
	} else {
		h.writeStep = 1
		h.retries = make(chan [][]byte, 1)
	}
	return h
}

func (h *nativeHandshake) transmit(packets [][]byte) error {
	deadline := time.Now().Add(2 * time.Second)
	if d, ok := h.ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	for _, p := range packets {
		if err := h.send(p, deadline); err != nil {
			return err
		}
	}
	return nil
}

// Duplicate offers/finishes request the same cached server response, without
// socket I/O on the shared receive loop. Client Read already retries its last
// handshake write; a late server reply must not compete with client DATA.
func (h *nativeHandshake) offer(f nativeHSFragment) {
	h.mu.Lock()
	if h.ctx.Err() != nil || int(f.step) >= len(h.delivered) || f.id != h.id || f.step%2 == h.writeStep%2 {
		h.mu.Unlock()
		return
	}
	if h.delivered[f.step] {
		var response [][]byte
		if !h.client && f.step < 3 {
			response = h.sent[f.step+1]
		}
		if len(response) == 0 || time.Since(h.requested[f.step]) < nativeHandshakeRetryInterval {
			h.mu.Unlock()
			return
		}
		h.requested[f.step] = time.Now()
		h.mu.Unlock()
		// The cached packet slices are immutable. Coalescing retains no new
		// packet body, starts no per-duplicate goroutine, and never waits here.
		select {
		case h.retries <- response:
		case <-h.ctx.Done():
		default:
		}
		return
	}
	if f.step != h.readStep {
		h.mu.Unlock()
		return
	}
	if h.parts == nil {
		h.parts = make([][]byte, int(f.count))
	}
	if h.parts[f.index] == nil {
		h.parts[f.index] = append([]byte{}, f.body...)
	}
	for _, p := range h.parts {
		if p == nil {
			h.mu.Unlock()
			return
		}
	}
	message := make([]byte, 0, nativeHSSize(f.step))
	for _, p := range h.parts {
		message = append(message, p...)
	}
	// Only commit the step after transferring ownership to the bounded reader
	// queue. An early finish can arrive before serverKeys consumes the hello;
	// retain its parts for a later normal retry instead of blocking the hub.
	select {
	case h.incoming <- message:
		h.parts = nil
		h.delivered[f.step] = true
		h.readStep += 2
	default:
	}
	h.mu.Unlock()
}

// Exactly one server-entry worker owns requested cached responses. Its parent
// joins it before retiring the native permit, including failed handshakes.
func (h *nativeHandshake) retryResponses() {
	for {
		select {
		case <-h.ctx.Done():
			return
		case packets := <-h.retries:
			if h.ctx.Err() != nil {
				return
			}
			// A cached handshake response is idempotent; DATA is never queued here.
			_ = h.transmit(packets)
		}
	}
}

func (h *nativeHandshake) Write(p []byte) (int, error) {
	h.mu.Lock()
	step := h.writeStep
	if step > 3 || len(p) != nativeHSSize(step) {
		h.mu.Unlock()
		return 0, errors.New("N(W): invalid native handshake message")
	}
	count := (len(p) + nativeHSChunk - 1) / nativeHSChunk
	packets := make([][]byte, 0, count)
	for i := 0; i < count; i++ {
		part := p[i*nativeHSChunk : min(len(p), (i+1)*nativeHSChunk)]
		frame := make([]byte, nativeHSHeader+len(part))
		copy(frame[:4], nativeHSMagic[:])
		copy(frame[4:12], h.id[:])
		frame[12], frame[13], frame[14] = step, byte(i), byte(count)
		binary.BigEndian.PutUint16(frame[16:18], uint16(len(p)))
		copy(frame[nativeHSHeader:], part)
		mac := authMAC(h.key[:], "native-fragment", "udp", "", frame[:20], part)
		copy(frame[20:nativeHSHeader], mac[:])
		packets = append(packets, frame)
	}
	h.sent[step] = packets
	h.last = packets
	h.writeStep += 2
	h.mu.Unlock()
	if err := h.transmit(packets); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (h *nativeHandshake) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if len(h.pending) == 0 {
		timer := time.NewTicker(nativeHandshakeRetryInterval)
		defer timer.Stop()
		for len(h.pending) == 0 {
			select {
			case message := <-h.incoming:
				h.pending = message
			case <-h.ctx.Done():
				return 0, h.ctx.Err()
			case <-timer.C:
				h.mu.Lock()
				last := h.last
				h.mu.Unlock()
				if err := h.transmit(last); err != nil {
					return 0, err
				}
			}
		}
	}
	n := copy(p, h.pending)
	h.pending = h.pending[n:]
	return n, nil
}

var _ io.ReadWriter = (*nativeHandshake)(nil)
