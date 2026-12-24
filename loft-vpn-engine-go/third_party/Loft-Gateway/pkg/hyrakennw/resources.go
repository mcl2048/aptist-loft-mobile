package hyrakennw

import (
	"context"
	"runtime/debug"

	"golang.org/x/sync/semaphore"
)

type resourceLimits struct{ receive, bondReceive, physical, native int }

const carrierOverhead = 512 << 10

// A child process can have a much smaller GOMEMLIMIT than the parent. Credit
// and admission must be derived together; a soft GC limit cannot constrain live
// smux buffers. Keep a large download window when memory permits, and reserve
// most of the limit for the runtime, routing, socket wrappers and other modules.
func calculateResources(limit int64) resourceLimits {
	r := resourceLimits{receive: 8 << 20, bondReceive: 8 << 20, physical: 32, native: 64}
	if limit <= 0 || limit >= 1<<30 {
		return r
	}
	r.receive = int(min(int64(r.receive), max(int64(512<<10), limit/32)))
	// Bond's cumulative consumption credit is separate from per-carrier
	// smux credit. Bound each direction across all admitted bonds so an
	// 8-block window in a 32 MiB child does not gate a high-RTT carrier.
	r.bondReceive = int(min(int64(r.bondReceive), max(int64(1<<20), limit/8)))
	r.physical = int(min(int64(r.physical), max(int64(1), (limit/4)/int64(r.receive+carrierOverhead))))
	const nativeMemory = nativeAssemblyBudget + 8*MaxNativePacket + 4096*8 + nativeMaxFragments*nativeMTU
	r.native = int(min(int64(r.native), max(int64(1), (limit/8)/int64(nativeMemory))))
	return r
}

var protocolResources = calculateResources(debug.SetMemoryLimit(-1))

// An idle mux retains its receive credit. Two listener identities cannot
// share a mux, even when they run inside the same managed child. Where six
// ordinary muxes would not fit, opt-in listeners/dialers use smaller mux
// windows. Both sizes are charged against the original process envelope.
type carrierBudget struct {
	ordinary, compact, slots int
	bytes                    *semaphore.Weighted
}

func newCarrierBudget(r resourceLimits) carrierBudget {
	b := carrierBudget{ordinary: r.receive, compact: r.receive, slots: r.physical}
	if r.physical >= 2*bondPaths || r.receive <= 512<<10 {
		return b
	}
	b.compact = max(512<<10, r.receive/2)
	total := int64(r.physical) * int64(r.receive+carrierOverhead)
	b.slots = int(total / b.cost(true))
	b.bytes = semaphore.NewWeighted(total)
	return b
}

func (b *carrierBudget) receive(multipath bool) int {
	if multipath {
		return b.compact
	}
	return b.ordinary
}

func (b *carrierBudget) cost(multipath bool) int64 {
	return int64(b.receive(multipath) + carrierOverhead)
}

func (b *carrierBudget) acquire(ctx context.Context, multipath bool) error {
	if b.bytes == nil {
		return nil
	}
	return b.bytes.Acquire(ctx, b.cost(multipath))
}

func (b *carrierBudget) tryAcquire(multipath bool) bool {
	return b.bytes == nil || b.bytes.TryAcquire(b.cost(multipath))
}

func (b *carrierBudget) release(multipath bool) {
	if b.bytes != nil {
		b.bytes.Release(b.cost(multipath))
	}
}
