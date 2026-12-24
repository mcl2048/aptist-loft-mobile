package hyrakennw

import (
	"context"
	"net"
)

const (
	MobileMuxWindow   = 256 << 10
	MobileSplitWindow = 256 << 10
	MobileSplitStream = 128 << 10
)

func MobileEdgeBlocked() error   { return errEdgeUDPBlocked }
func EdgeBlocked(err error) bool { return allEdgeAttemptsBlocked(err) }

func (c *Client) Prepare(ctx context.Context) error {
	c.mu.Lock()
	if c.closed || c.prepared != nil || c.cfg.MobileReserve == nil {
		c.mu.Unlock()
		return net.ErrClosed
	}
	c.wg.Add(1)
	c.mu.Unlock()
	defer c.wg.Done()
	setup, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(c.ctx, cancel)
	defer func() { stop(); cancel() }()
	count := 1
	if c.cfg.Multipath {
		count = bondPaths
	}
	var carriers [bondPaths]*physical
	for index := range count {
		carrier, err := c.connect(setup)
		if err != nil {
			return err
		}
		carriers[index] = carrier
		if index == 0 {
			c.mu.Lock()
			c.prepared = carrier
			c.mu.Unlock()
		}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, carrier := range carriers[:count] {
		if c.closed || setup.Err() != nil || carrier.retiring.Load() || carrier.mux.IsClosed() || c.cfg.Multipath && !carrier.multipath {
			return net.ErrClosed
		}
	}
	for _, carrier := range carriers[:count] {
		if carrier.reusable {
			carrier.active.Add(-1)
		}
		if carrier != c.prepared {
			c.armBondIdleLocked(carrier, physicalIdleTimeout)
		}
	}
	return nil
}

func (c *Client) PreparedDone() <-chan struct{} { return c.prepared.ctx.Done() }

func (c *Client) PreparedFailure() <-chan struct{} { return c.prepared.failed }
