package hyrakennw

import (
	"sync"
	"time"
)

type idleBondCarrier struct {
	peer  *physical
	owner *Client
	since time.Time
}

// Physical capacity is process-wide while a warm pool belongs to one node.
// The admission lock never takes a Client lock. Retirement rechecks the
// selected carrier under its owner's lock before claiming the idle peer.
var bondCarriers = struct {
	sync.Mutex
	idle    map[*physical]idleBondCarrier
	changed chan struct{}
}{idle: make(map[*physical]idleBondCarrier)}

func signalBondCarrierChangeLocked() {
	if bondCarriers.changed != nil {
		close(bondCarriers.changed)
		bondCarriers.changed = nil
	}
}

func releasePhysicalSlot() {
	<-physicalSlots
	bondCarriers.Lock()
	signalBondCarrierChangeLocked()
	bondCarriers.Unlock()
}

func (c *Client) markBondCarrierIdle(p *physical) {
	bondCarriers.Lock()
	bondCarriers.idle[p] = idleBondCarrier{peer: p, owner: c, since: time.Now()}
	signalBondCarrierChangeLocked()
	bondCarriers.Unlock()
}

func forgetBondCarrier(p *physical) {
	bondCarriers.Lock()
	delete(bondCarriers.idle, p)
	bondCarriers.Unlock()
}

// v1 commits only after all three paths join. Acquire both slot and mux
// memory credits for the missing paths together, or leave the budget intact.
func (c *Client) reserveBondCarriers(missing int) (bool, idleBondCarrier, <-chan struct{}) {
	if missing == 0 {
		return true, idleBondCarrier{}, nil
	}
	bondCarriers.Lock()
	defer bondCarriers.Unlock()
	reserved := 0
	for reserved < missing && carrierMemory.tryAcquire(true) {
		select {
		case physicalSlots <- struct{}{}:
			reserved++
			continue
		default:
			carrierMemory.release(true)
		}
		break
	}
	if reserved == missing {
		return true, idleBondCarrier{}, nil
	}
	for range reserved {
		carrierMemory.release(true)
		<-physicalSlots
	}
	var oldest idleBondCarrier
	for peer, idle := range bondCarriers.idle {
		if idle.owner != c && peer.active.Load() == 0 && !peer.retiring.Load() &&
			(oldest.peer == nil || idle.since.Before(oldest.since)) {
			oldest = idle
		}
	}
	if bondCarriers.changed == nil {
		bondCarriers.changed = make(chan struct{})
	}
	return false, oldest, bondCarriers.changed
}

func (idle idleBondCarrier) reclaim() bool {
	if idle.peer == nil {
		return false
	}
	c, p := idle.owner, idle.peer
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed || p.active.Load() != 0 || p.retiring.Load() {
		return false
	}
	c.retireIdleLocked(p)
	return true
}
