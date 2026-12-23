/*
 * Adapted from OpenSnell components/snell/v4.go, commit
 * 49a61f2f6cd94834a0e6256f30ceafa78127219c.
 * SPDX-License-Identifier: GPL-3.0-or-later
 * The original frame geometry and padding interleave remain. The original
 * AES/Argon2 construction is replaced completely by hybrid-derived ChaCha20.
 */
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
	"sync"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"
	"golang.org/x/time/rate"
	"loft.local/hydra"
	"loft.local/trafficprofile"
)

const maxFrame = 0x3fff
const recordLimit = 1 << 24

const paddingAADDomain = "hyraken-nw/record-padding/v2\x00"
const paddingAADSize = len(paddingAADDomain) + 7 + 512

type recordConn struct {
	net.Conn
	ctx                      context.Context
	readMu, writeMu          sync.Mutex
	sendKey, recvKey         [32]byte
	send, recv               cipher.AEAD
	sendSalt, recvSalt       [16]byte
	sendCounter, recvCounter uint64
	sendFrames, recvFrames   uint64
	readEOF, writeEOF        bool
	readErr, writeErr        error // Direction locks retain the first terminal record error.
	pending                  []byte
	readBuffer, writeBuffer  []byte
	readHeader               [23]byte // readMu owns AEAD scratch; pending must drain before reuse.
	readNonce                [12]byte
	wsBatch                  *webSocketBatch
	wsWriteGuard             *websocketDeadlineConn
	shaper                   *wireShaper
	limiter                  *rate.Limiter
	failed                   chan struct{}
	failOnce                 sync.Once
	sampler                  *trafficprofile.Sampler
	paddingAuth              bool
	readAAD, writeAAD        [paddingAADSize]byte
}

func newRecordConn(ctx context.Context, c net.Conn, keys handshakeKeys, policy *hydra.Config, shapeSeed [32]byte, limiter *rate.Limiter, profiles ...*trafficprofile.Profile) (*recordConn, error) {
	if policy == nil {
		policy = &hydra.Config{Enabled: true, AutoJitter: true, RotationSeconds: 300}
	}
	shaper, err := newWireShaper(policy, "hyraken-nw/opensnell/v1", shapeSeed, hydra.Limits{MaxPayload: maxFrame, MaxPadding: 512, PaddingBurst: 4096, PaddingPerSecond: 4096}, hydra.TrafficOptions{Framing: hydra.Framing{Envelope: 39}})
	if err != nil {
		return nil, err
	}
	records := &recordConn{Conn: c, ctx: ctx, sendKey: keys.send, recvKey: keys.recv, shaper: shaper, limiter: limiter, failed: make(chan struct{}), paddingAuth: keys.paddingAuth}
	if carrier, ok := c.(*websocketConn); ok {
		records.wsWriteGuard = carrier.writeGuard
	}
	if len(profiles) > 0 && profiles[0] != nil && profiles[0].Timing != nil && profiles[0].Timing.Enabled {
		sampler := trafficprofile.NewSampler(*profiles[0].Timing, binary.BigEndian.Uint64(shapeSeed[:8]))
		records.sampler = &sampler
	}
	return records, nil
}

func recordAEAD(key []byte, salt []byte) (cipher.AEAD, error) {
	var material [32]byte
	defer clear(material[:])
	if _, err := io.ReadFull(hkdf.New(sha256.New, key, salt, []byte("hyraken-nw/opensnell/v1/record")), material[:]); err != nil {
		return nil, err
	}
	return chacha20poly1305.New(material[:])
}
func recordNonce(counter uint64) [12]byte {
	var n [12]byte
	binary.LittleEndian.PutUint64(n[:8], counter)
	return n
}

func paddingAAD(dst, header, padding []byte, authenticated bool) []byte {
	if !authenticated {
		return header
	}
	dst = append(dst[:0], paddingAADDomain...)
	dst = append(dst, header...)
	return append(dst, padding...)
}

func (c *recordConn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	c.readMu.Lock()
	defer c.readMu.Unlock()
	if len(c.pending) == 0 {
		if c.readErr != nil {
			return 0, c.readErr
		}
		if c.readEOF {
			return 0, io.EOF
		}
		payload, err := c.readFrame()
		if err != nil {
			// A physical EOF is truncation unless the authenticated zero frame
			// was consumed. Applications must not mistake a severed socket for FIN.
			if errors.Is(err, io.EOF) && !c.readEOF {
				err = io.ErrUnexpectedEOF
			}
			// Closing the physical socket does not discard a shell's buffered
			// bytes. Never parse another frame after losing this record boundary.
			c.readErr = err
			c.failOnce.Do(func() { close(c.failed) })
			if !errors.Is(err, io.EOF) {
				_ = c.Conn.Close()
			}
			return 0, err
		}
		c.pending = payload
	}
	n := copy(p, c.pending)
	c.pending = c.pending[n:]
	return n, nil
}
func (c *recordConn) readFrame() ([]byte, error) {
	if c.recvFrames >= recordLimit {
		return nil, errors.New("N(W): receive key exhausted")
	}
	if c.recv == nil {
		if _, err := io.ReadFull(c.Conn, c.recvSalt[:]); err != nil {
			return nil, err
		}
		a, err := recordAEAD(c.recvKey[:], c.recvSalt[:])
		if err != nil {
			return nil, err
		}
		c.recv = a
		clear(c.recvKey[:])
	}
	encrypted := c.readHeader[:]
	if _, err := io.ReadFull(c.Conn, encrypted); err != nil {
		return nil, err
	}
	c.readNonce = recordNonce(c.recvCounter)
	header, err := c.recv.Open(encrypted[:0], c.readNonce[:], encrypted, c.recvSalt[:])
	if err != nil {
		return nil, err
	}
	c.recvCounter++
	if len(header) != 7 || header[0] != 4 || header[1] != 0 || header[2] != 0 {
		return nil, errors.New("N(W): invalid OpenSnell frame")
	}
	padding, n := int(binary.BigEndian.Uint16(header[3:5])), int(binary.BigEndian.Uint16(header[5:7]))
	if n > maxFrame || padding > 512 {
		return nil, errors.New("N(W): frame exceeds resource limit")
	}
	if n == 0 {
		if padding != 0 {
			return nil, errors.New("N(W): padded FIN")
		}
		c.readEOF = true
		c.recvFrames++
		return nil, io.EOF
	}
	size := padding + n + 16
	if cap(c.readBuffer) < size {
		c.readBuffer = make([]byte, size)
	}
	frame := c.readBuffer[:size]
	if _, err := io.ReadFull(c.Conn, frame); err != nil {
		return nil, err
	}
	swapPadding(frame[:padding], frame[padding:])
	c.readNonce = recordNonce(c.recvCounter)
	// The interleave is reversed before authenticating all chaff. Read/write
	// AAD storage has separate owners so full-duplex traffic cannot race.
	aad := paddingAAD(c.readAAD[:0], header, frame[:padding], c.paddingAuth)
	payload, err := c.recv.Open(frame[padding:padding], c.readNonce[:], frame[padding:], aad)
	if err != nil {
		return nil, err
	}
	c.recvCounter++
	c.recvFrames++
	return payload, nil
}
func (c *recordConn) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.writeErr != nil {
		return 0, c.writeErr
	}
	if c.writeEOF {
		return 0, io.ErrClosedPipe
	}
	var batch *webSocketBatch
	if len(p) > maxFrame {
		batch = c.wsBatch
	}
	total, sent := 0, 0
	for total < len(p) {
		decision := c.shaper.Next(time.Now(), min(len(p)-total, maxFrame))
		n := decision.Payload
		if n <= 0 || n > maxFrame {
			n = min(len(p)-total, maxFrame)
		}
		padding := decision.Padding
		if c.sampler != nil {
			// Bulk/backlogged writes suppress extra timing and padding. Download
			// throughput takes precedence over the selected small-traffic imprint.
			timing := c.sampler.Next(time.Now(), n, len(p)-total > maxFrame)
			padding = min(512, padding+timing.Padding)
			if timing.Delay > 0 && total > sent {
				if err := batch.flush(c); err != nil {
					return c.failWrite(sent, err)
				}
				sent = total
			}
			if err := waitProfile(c.ctx, timing.Delay); err != nil {
				if total > sent {
					return c.failWrite(sent, err)
				}
				return total, err
			}
		}
		if c.sendFrames == 0 {
			var jitter [1]byte
			if _, err := rand.Read(jitter[:]); err != nil {
				return total, err
			}
			padding = 256 + int(jitter[0])
		}
		if err := c.emitFrame(p[total:total+n], padding, batch); err != nil {
			return c.failWrite(sent, err)
		}
		total += n
		if batch != nil {
			if total < len(p) && !batch.ready(c.shaper) {
				continue
			}
			if err := batch.flush(c); err != nil {
				return c.failWrite(sent, err)
			}
		}
		sent = total
	}
	return total, nil
}
func (c *recordConn) failWrite(sent int, err error) (int, error) {
	// A failed ciphertext submission has an unknown consumed prefix. Retain
	// its cause for every carrier, including a later CloseWrite, without ever
	// appending a fresh record or FIN to the damaged wire stream.
	c.writeErr = err
	if c.wsBatch != nil {
		c.writeEOF = true
		c.wsBatch.buf = nil
	}
	c.failOnce.Do(func() { close(c.failed) })
	_ = c.Conn.Close()
	return sent, err
}
func (c *recordConn) writeFrame(p []byte, padding int) error {
	return c.emitFrame(p, padding, nil)
}
func (c *recordConn) emitFrame(p []byte, padding int, batch *webSocketBatch) error {
	if c.sendFrames >= recordLimit {
		return errors.New("N(W): send key exhausted")
	}
	if len(p) > maxFrame || padding < 0 || padding > 512 || len(p) == 0 && padding != 0 {
		return errors.New("N(W): invalid frame geometry")
	}
	first := c.send == nil
	if first {
		if _, err := rand.Read(c.sendSalt[:]); err != nil {
			return err
		}
		a, err := recordAEAD(c.sendKey[:], c.sendSalt[:])
		if err != nil {
			return err
		}
		c.send = a
		clear(c.sendKey[:])
	}
	var header [7]byte
	header[0] = 4
	binary.BigEndian.PutUint16(header[3:5], uint16(padding))
	binary.BigEndian.PutUint16(header[5:7], uint16(len(p)))
	size := 23 + padding
	if len(p) > 0 {
		size += len(p) + 16
	}
	if first {
		size += 16
	}
	if c.limiter != nil {
		ctx, cancel := context.WithTimeout(c.ctx, 10*time.Second)
		err := c.limiter.WaitN(ctx, size)
		cancel()
		if err != nil {
			return err
		}
	}
	var frame []byte
	if batch != nil {
		if batch.buf == nil {
			batch.buf = make([]byte, 0, websocketMessageLimit)
		}
		frame = batch.buf
	} else if cap(c.writeBuffer) < size {
		c.writeBuffer = make([]byte, 0, size)
		frame = c.writeBuffer
	} else {
		frame = c.writeBuffer[:0]
	}
	if first {
		frame = append(frame, c.sendSalt[:]...)
	}
	nonce := recordNonce(c.sendCounter)
	frame = c.send.Seal(frame, nonce[:], header[:], c.sendSalt[:])
	c.sendCounter++
	if len(p) > 0 {
		start := len(frame)
		frame = append(frame, make([]byte, padding)...)
		if _, err := rand.Read(frame[start:]); err != nil {
			return err
		}
		nonce = recordNonce(c.sendCounter)
		aad := paddingAAD(c.writeAAD[:0], header[:], frame[start:start+padding], c.paddingAuth)
		frame = c.send.Seal(frame, nonce[:], p, aad)
		c.sendCounter++
		swapPadding(frame[start:start+padding], frame[start+padding:])
	}
	if batch != nil {
		batch.buf = frame
		c.sendFrames++
		return nil
	}
	if err := c.writeWire(frame); err != nil {
		return err
	}
	c.sendFrames++
	return nil
}

func (c *recordConn) writeWire(frame []byte) error {
	// A stalled physical writer cannot retain a whole multiplexed peer forever.
	deadline := time.Now().Add(10 * time.Second)
	if c.wsWriteGuard != nil {
		if err := c.wsWriteGuard.recordWriteDeadline(deadline); err != nil {
			return err
		}
		err := writeFull(c.Conn, frame)
		return errors.Join(err, c.wsWriteGuard.recordWriteDeadline(time.Time{}))
	}
	if err := c.SetWriteDeadline(deadline); err != nil {
		return err
	}
	return writeFull(c.Conn, frame)
}
func (c *recordConn) CloseWrite() error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.writeErr != nil {
		return c.writeErr
	}
	if c.writeEOF {
		return nil
	}
	c.writeEOF = true
	err := c.writeFrame(nil, 0)
	if err != nil {
		_, err = c.failWrite(0, err)
	}
	return err
}

// Identical to the upstream interleave: even padding positions exchange bytes
// with the encrypted payload. The same operation reverses it at the receiver.
func swapPadding(padding, payload []byte) {
	for i := 0; i < min(len(padding), len(payload)); i += 2 {
		padding[i], payload[i] = payload[i], padding[i]
	}
}
