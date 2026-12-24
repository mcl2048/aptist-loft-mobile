package hyrakenx

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"

	"loft.local/hyrakennw"
)

// MultipathPaths is the number of distinct QUIC peers required to start a TCP bond.
const MultipathPaths = hyrakennw.MultipathPaths

const (
	multipathOpen    = 3
	bondTicketSize   = 32
	bondOfferTimeout = 5 * time.Second
	maxOpenTarget    = 253
)

var errMultipathJoin = errors.New("hyrakenx: multipath attachment rejected")

// Only pending attachments are registered. The listener issues a fresh
// single-use ticket on the primary stream, tied to that connection's mTLS
// identity. Closing the registry does not publish or retry any OPEN.
type bondRegistry struct {
	ctx     context.Context
	cancel  context.CancelFunc
	mu      sync.Mutex
	pending map[[bondTicketSize]byte]*bondJoin
}

type bondJoin struct {
	identity [sha256.Size]byte
	peers    [MultipathPaths]*Peer
	paths    [MultipathPaths]*streamConn
	joined   int
	ready    chan struct{}
}

func newBondRegistry() *bondRegistry {
	ctx, cancel := context.WithCancel(context.Background())
	return &bondRegistry{ctx: ctx, cancel: cancel, pending: make(map[[bondTicketSize]byte]*bondJoin)}
}

// OpenMultipath opens one TCP flow across three authenticated QUIC peers.
// Callers can reuse the same peer array for independent logical flows. Failure
// before COMMIT is retryable; a lost COMMIT result never triggers another OPEN.
func OpenMultipath(caller context.Context, peers [MultipathPaths]*Peer, target string) (net.Conn, error) {
	return OpenMultipathWithPeers(caller, func(context.Context) ([MultipathPaths]*Peer, error) {
		return peers, nil
	}, target)
}

// OpenMultipathWithPeers reserves local Bond credit before asking the owner
// for a cohort. The provider runs only after successful admission.
func OpenMultipathWithPeers(caller context.Context, getPeers func(context.Context) ([MultipathPaths]*Peer, error), target string) (_ net.Conn, err error) {
	beforeCommit := true
	defer func() {
		if err != nil && beforeCommit && !errors.Is(err, hyrakennw.ErrMultipathBusy) {
			err = &beforeOpenError{err}
		}
	}()
	if err := caller.Err(); err != nil {
		return nil, err
	}
	if err := validateBondTarget(target); err != nil {
		return nil, err
	}
	if getPeers == nil {
		return nil, errors.New("hyrakenx: missing multipath peer provider")
	}
	window, release, ok := hyrakennw.TryReserveMultipath(hyrakennw.MultipathWindow())
	if !ok {
		return nil, fmt.Errorf("hyrakenx: %w", hyrakennw.ErrMultipathBusy)
	}
	var paths [MultipathPaths]*streamConn
	owned := false
	defer func() {
		if !owned {
			abortBondPaths(paths)
			release()
		}
	}()
	peers, err := getPeers(caller)
	if err != nil {
		return nil, err
	}
	for i, peer := range peers {
		if peer == nil || !peer.multipath || peer.bonds != nil || peer.conn.Context().Err() != nil {
			return nil, errors.New("hyrakenx: multipath requires three live client peers")
		}
		for j := 0; j < i; j++ {
			if peer.conn == peers[j].conn {
				return nil, errors.New("hyrakenx: multipath peers must use distinct connections")
			}
		}
	}
	ctx, cancel := context.WithTimeout(caller, bondOfferTimeout)
	defer cancel()
	offer := make([]byte, 4+len(target))
	offer[0] = multipathOpen
	binary.BigEndian.PutUint16(offer[2:4], uint16(window))
	copy(offer[4:], target)
	first, reply, err := peers[0].attachMultipath(ctx, offer)
	if err != nil {
		return nil, fmt.Errorf("hyrakenx: multipath primary: %w", err)
	}
	paths[0] = first
	if len(reply) != 3+bondTicketSize || reply[0] != 0 {
		clear(reply)
		return nil, errMultipathJoin
	}
	remoteWindow := int(binary.BigEndian.Uint16(reply[1:3]))
	var ticket [bondTicketSize]byte
	copy(ticket[:], reply[3:])
	clear(reply)
	if remoteWindow < 8 || remoteWindow > window {
		return nil, errMultipathJoin
	}

	// The two secondary handshakes are independent. Join both owners before
	// taking a snapshot of the paths or returning on partial success.
	var wg sync.WaitGroup
	var attachErrors [MultipathPaths]error
	for index := 1; index < len(peers); index++ {
		wg.Go(func() {
			var join [2 + bondTicketSize]byte
			join[0], join[1] = multipathOpen, byte(index)
			copy(join[2:], ticket[:])
			path, reply, err := peers[index].attachMultipath(ctx, join[:])
			defer clear(reply)
			paths[index] = path
			if err == nil && (len(reply) != 1 || reply[0] != 0) {
				err = errMultipathJoin
			}
			if err != nil {
				attachErrors[index] = fmt.Errorf("hyrakenx: multipath attachment %d: %w", index, err)
				cancel()
			}
		})
	}
	wg.Wait()
	if err = errors.Join(attachErrors[:]...); err != nil {
		return nil, err
	}
	if err = ctx.Err(); err != nil {
		return nil, err
	}
	unbind := bindOpeningContext(first.stream, ctx)
	beforeCommit = false
	err = first.writeRecord([]byte{1})
	if err == nil {
		reply, err = first.readRecord()
		if err == nil && (len(reply) != 1 || reply[0] != 0) {
			err = errMultipathJoin
		}
		clear(reply)
	}
	unbind()
	if err != nil {
		return nil, fmt.Errorf("hyrakenx: multipath commit: %w", err)
	}
	if err = ctx.Err(); err != nil {
		return nil, err
	}
	// The successful logical flow outlives the dial context. Its own Close
	// and loss of all three QUIC streams terminate the data-plane workers.
	conn, err := startMultipath(context.Background(), peers, paths, remoteWindow, release)
	owned = err == nil
	return conn, err
}

func (p *Peer) attachMultipath(ctx context.Context, request []byte) (_ *streamConn, _ []byte, err error) {
	config, scope := p.streamHydraPolicy()
	stream, err := p.conn.OpenStreamSync(ctx)
	if err != nil {
		return nil, nil, err
	}
	path, err := p.wrapStream(stream, config, scope)
	if err != nil {
		return nil, nil, err
	}
	unbind := bindOpeningContext(stream, ctx)
	defer unbind()
	defer func() {
		if err != nil {
			_ = path.ForceClose()
		}
	}()
	if err = path.writeRecord(request); err != nil {
		return nil, nil, err
	}
	reply, err := path.readRecord()
	if err == nil {
		err = ctx.Err()
	}
	return path, reply, err
}

func (p *Peer) acceptMultipath(caller context.Context, path *streamConn, offer []byte) (net.Conn, string, string, error) {
	if len(offer) < 2 || offer[1] >= MultipathPaths {
		clear(offer)
		_ = path.ForceClose()
		return nil, "", "", errMultipathJoin
	}
	ctx, cancel := context.WithTimeout(caller, bondOfferTimeout)
	defer cancel()
	if index := int(offer[1]); index != 0 {
		err := p.joinMultipath(ctx, path, index, offer)
		return nil, "", "", err
	}
	conn, target, err := p.startMultipath(ctx, path, offer)
	return conn, "tcp", target, err
}

func (p *Peer) joinMultipath(ctx context.Context, path *streamConn, index int, offer []byte) error {
	if len(offer) != 2+bondTicketSize {
		clear(offer)
		_ = path.ForceClose()
		return errMultipathJoin
	}
	var ticket [bondTicketSize]byte
	copy(ticket[:], offer[2:])
	clear(offer)
	identity := p.bondIdentity()
	registry := p.bonds
	registry.mu.Lock()
	entry := registry.pending[ticket]
	valid := entry != nil && entry.identity == identity && entry.paths[index] == nil && registry.ctx.Err() == nil
	if valid {
		for _, sibling := range entry.peers {
			if sibling == p {
				valid = false
				break
			}
		}
	}
	if valid {
		entry.peers[index], entry.paths[index] = p, path
	}
	registry.mu.Unlock()
	if !valid {
		_ = path.ForceClose()
		return errMultipathJoin
	}
	unbind := bindOpeningContext(path.stream, ctx)
	err := path.writeRecord([]byte{0})
	unbind()
	if err != nil {
		// The primary owns cleanup of every reserved path, even a sibling
		// whose response could not be written.
		return err
	}
	registry.mu.Lock()
	entry.joined++
	if entry.joined == MultipathPaths-1 {
		close(entry.ready)
	}
	registry.mu.Unlock()
	return nil
}

func (p *Peer) startMultipath(ctx context.Context, path *streamConn, offer []byte) (net.Conn, string, error) {
	owned := false
	defer func() {
		if !owned {
			_ = path.ForceClose()
		}
	}()
	if len(offer) < 5 || len(offer) > 4+maxOpenTarget {
		clear(offer)
		return nil, "", errMultipathJoin
	}
	window, target := int(binary.BigEndian.Uint16(offer[2:4])), string(offer[4:])
	clear(offer)
	if err := validateBondTarget(target); err != nil || window < 8 {
		return nil, "", errMultipathJoin
	}
	window, release, ok := hyrakennw.TryReserveMultipath(window)
	if !ok {
		return nil, "", fmt.Errorf("hyrakenx: %w", hyrakennw.ErrMultipathBusy)
	}
	registry := p.bonds
	entry := &bondJoin{identity: p.bondIdentity(), ready: make(chan struct{})}
	entry.peers[0], entry.paths[0] = p, path
	var ticket [bondTicketSize]byte
	if _, err := rand.Read(ticket[:]); err != nil {
		release()
		return nil, "", err
	}
	registry.mu.Lock()
	if registry.ctx.Err() != nil || registry.pending[ticket] != nil {
		registry.mu.Unlock()
		release()
		return nil, "", errMultipathJoin
	}
	registry.pending[ticket] = entry
	registry.mu.Unlock()
	defer func() {
		registry.mu.Lock()
		delete(registry.pending, ticket)
		paths := entry.paths
		registry.mu.Unlock()
		if !owned {
			abortBondPaths(paths)
			release()
		}
	}()

	unbind := bindOpeningContext(path.stream, ctx)
	var reply [3 + bondTicketSize]byte
	binary.BigEndian.PutUint16(reply[1:3], uint16(window))
	copy(reply[3:], ticket[:])
	err := path.writeRecord(reply[:])
	if err == nil {
		var commit []byte
		commit, err = path.readRecord()
		if err == nil && (len(commit) != 1 || commit[0] != 1) {
			err = errMultipathJoin
		}
		clear(commit)
	}
	if err == nil {
		select {
		case <-entry.ready:
			err = ctx.Err()
		case <-ctx.Done():
			err = ctx.Err()
		case <-registry.ctx.Done():
			err = net.ErrClosed
		}
	}
	if err == nil {
		for _, joined := range entry.paths {
			if joined.stream.Context().Err() != nil {
				err = errMultipathJoin
				break
			}
		}
	}
	if err == nil {
		err = path.writeRecord([]byte{0})
	}
	unbind()
	if err != nil {
		return nil, "", err
	}
	if err = ctx.Err(); err != nil {
		return nil, "", err
	}
	conn, err := startMultipath(registry.ctx, entry.peers, entry.paths, window, release)
	owned = err == nil
	return conn, target, err
}

func validateBondTarget(target string) error {
	if len(target) == 0 || len(target) > maxOpenTarget {
		return errors.New("hyrakenx: invalid multipath target length")
	}
	if _, _, err := net.SplitHostPort(target); err != nil {
		return errors.New("hyrakenx: invalid multipath target")
	}
	return nil
}

func (p *Peer) bondIdentity() [sha256.Size]byte {
	return sha256.Sum256(p.conn.ConnectionState().TLS.PeerCertificates[0].Raw)
}

func abortBondPaths(paths [MultipathPaths]*streamConn) {
	for _, path := range paths {
		if path != nil {
			_ = path.ForceClose()
		}
	}
}

func startMultipath(ctx context.Context, peers [MultipathPaths]*Peer, streams [MultipathPaths]*streamConn, window int, release func()) (net.Conn, error) {
	var paths [MultipathPaths]net.Conn
	var rtts [MultipathPaths]time.Duration
	for i, stream := range streams {
		paths[i] = &bondCarrier{stream}
		rtts[i] = peers[i].conn.ConnectionStats().SmoothedRTT
	}
	return hyrakennw.NewMultipathStream(ctx, paths, rtts, window, release)
}

// An idle QUIC sender can deliver its final Bond receipt before closing the
// send direction. If socket I/O is in flight, reset to unblock that writer.
type bondCarrier struct{ *streamConn }

func (c *bondCarrier) Close() error {
	if !c.writeMu.TryLock() {
		return c.ForceClose()
	}
	defer c.writeMu.Unlock()
	c.stream.CancelRead(0)
	return c.stream.Close()
}
