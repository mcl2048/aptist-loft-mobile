package transport

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"time"

	x "loft.local/hyrakenx"
	"net.aptist.loft/loft-vpn-engine-go/internal/networkprivacy"
)

const bondFlowBytes = 1 << 20

func (c *Client) reserveBondBytes(charge int) (func(), error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed || c.ctx.Err() != nil {
		return nil, fail("closed", net.ErrClosed)
	}
	if int64(c.nwBytes+c.bondBytes+charge) > networkprivacy.DynamicBudgetBytes || c.options.Budget != nil && !c.options.Budget.ReservePacket(charge) {
		return nil, fail("byte_limit", nil)
	}
	c.bondBytes += charge
	return sync.OnceFunc(func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		c.bondBytes -= charge
		if c.options.Budget != nil {
			c.options.Budget.ReleasePacket(charge)
		}
	}), nil
}

func closeXPeers(peers [x.MultipathPaths]*x.Peer) {
	for _, peer := range peers {
		if peer != nil {
			_ = peer.Close()
		}
	}
}

func (c *Client) releaseXSlots() {
	for _, release := range c.xReleases {
		release()
	}
	c.xReleases = nil
}

func (c *Client) prepareX(ctx context.Context) error {
	_, port, _ := net.SplitHostPort(c.cfg.Address)
	count := 1
	if c.cfg.Multipath {
		count = x.MultipathPaths
	}
	peers, err := tryNodeAddresses(ctx, c.addresses, 15*time.Second, func(attempt context.Context, ip netip.Addr) ([x.MultipathPaths]*x.Peer, error) {
		var peers [x.MultipathPaths]*x.Peer
		for index := range count {
			peer, err := x.DialProtected(attempt, net.JoinHostPort(ip.String(), port), c.cfg.TLS, c.cfg.Seed, []x.Suite{x.SuiteRoccaS, x.SuiteChaCha20Poly1305}, c.listenX, c.cfg.Multipath)
			if err == nil {
				peers[index] = peer
				err = c.configureX(peer)
			}
			if err != nil {
				closeXPeers(peers)
				c.releaseXSlots()
				return peers, err
			}
		}
		return peers, nil
	})
	if err != nil {
		return err
	}
	c.mu.Lock()
	if c.closed || ctx.Err() != nil {
		c.mu.Unlock()
		closeXPeers(peers)
		c.releaseXSlots()
		return net.ErrClosed
	}
	c.peer, c.xPeers = peers[0], peers
	for _, peer := range peers[:count] {
		c.monitorWG.Go(func() {
			<-peer.Done()
			c.recordLoss(false)
		})
	}
	c.mu.Unlock()
	return nil
}
