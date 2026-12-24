package transport

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"time"

	nw "loft.local/hyrakennw"
	"net.aptist.loft/loft-vpn-engine-go/internal/networkprivacy"
)

const (
	nwOwnerLimit   = 8
	nwCarrierBytes = nw.MobileMuxWindow + (512 << 10)
	nwSplitBytes   = nwCarrierBytes + nw.MobileSplitWindow + (256 << 10)
	nwNativeBytes  = 1152 << 10
)

func (c *Client) reserveNW(native bool) (func(), error) {
	charge := nwCarrierBytes
	if native {
		charge = nwNativeBytes
	} else if c.cfg.NW.HTTP2.HTTP2CDNMode {
		charge = nwSplitBytes
	}
	limit := c.cfg.NW.Connections
	if !c.cfg.NW.ElasticMux {
		limit++
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed || c.ctx.Err() != nil {
		return nil, net.ErrClosed
	}
	if c.nwOwners >= nwOwnerLimit || !native && c.nwCarriers >= limit {
		return nil, fail("physical_limit", nil)
	}
	if int64(c.nwBytes+c.bondBytes+charge) > networkprivacy.DynamicBudgetBytes || c.options.Budget != nil && !c.options.Budget.ReservePacket(charge) {
		return nil, fail("byte_limit", nil)
	}
	c.nwOwners++
	if !native {
		c.nwCarriers++
	}
	c.nwBytes += charge
	return sync.OnceFunc(func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		c.nwOwners--
		if !native {
			c.nwCarriers--
		}
		c.nwBytes -= charge
		if c.options.Budget != nil {
			c.options.Budget.ReleasePacket(charge)
		}
	}), nil
}

func (c *Client) nwLiveLocked() bool {
	if c.nwClient == nil {
		return c.cfg.Protocol != "hyraken-nw"
	}
	select {
	case <-c.nwClient.PreparedDone():
		return false
	case <-c.nwClient.PreparedFailure():
		return false
	default:
		return true
	}
}

func (c *Client) transportLiveLocked() bool {
	if !c.nwLiveLocked() {
		return false
	}
	if c.cfg.Protocol != "hyrakenx" {
		return true
	}
	for _, peer := range c.xPeers {
		if peer == nil {
			continue
		}
		select {
		case <-peer.Done():
			return false
		default:
		}
	}
	return true
}

func (c *Client) prepareNW(ctx context.Context) error {
	_, port, _ := net.SplitHostPort(c.cfg.Address)
	client, err := tryNodeAddresses(ctx, c.addresses, 15*time.Second, func(attempt context.Context, ip netip.Addr) (*nw.Client, error) {
		options := c.cfg.NW
		options.Server = c.cfg.Address
		options.Seed = string(c.cfg.Seed)
		options.Hydra = &c.options.Hydra
		options.MobileReserve = c.reserveNW
		options.ServerAddresses = nil
		options.ECH.ResolveConfig = nil
		options.EdgeHTTP3CandidateRetry = false
		options.DialEdgeHTTP2 = nil
		options.DialEdgeHTTP3 = nil
		strictH3 := options.HTTP2.EdgeHTTP3 && !options.HTTP2.EdgeHTTP2HTTP3
		dial := func(ctx context.Context, network, address string) (net.Conn, error) {
			if address != c.cfg.Address || network != "tcp" && network != "udp" || network == "tcp" && strictH3 {
				return nil, fail("unexpected_physical_endpoint", nil)
			}
			return c.dialPhysical(ctx, network+"4", net.JoinHostPort(ip.String(), port))
		}
		options.DialContext = dial
		options.NativeDialContext = dial
		if options.HTTP2.EdgeHTTP3 {
			options.DialEdgeHTTP3 = newNWEdge(options)
		}
		if options.HTTP2.EdgeHTTP2HTTP3 {
			options.DialEdgeHTTP2 = dial
		}
		candidate, err := nw.NewClient(c.ctx, options)
		if err != nil {
			return nil, err
		}
		if err := candidate.Prepare(attempt); err != nil {
			_ = candidate.Close()
			if nw.EdgeBlocked(err) {
				return nil, context.DeadlineExceeded
			}
			return nil, err
		}
		return candidate, nil
	})
	if err != nil {
		return err
	}
	c.mu.Lock()
	if c.closed || c.ctx.Err() != nil || ctx.Err() != nil {
		c.mu.Unlock()
		_ = client.Close()
		return net.ErrClosed
	}
	c.nwClient = client
	c.monitorWG.Go(func() {
		select {
		case <-client.PreparedDone():
			c.recordLoss(false)
		case <-client.PreparedFailure():
			c.recordLoss(false)
		case <-c.ctx.Done():
		}
	})
	c.mu.Unlock()
	return nil
}
