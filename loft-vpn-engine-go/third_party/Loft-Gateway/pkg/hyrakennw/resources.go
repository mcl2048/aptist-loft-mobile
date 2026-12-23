package hyrakennw

import "runtime/debug"

type resourceLimits struct{ receive, physical, native int }

// A child process can have a much smaller GOMEMLIMIT than the parent. Credit
// and admission must be derived together; a soft GC limit cannot constrain live
// smux buffers. Keep a large download window when memory permits, and reserve
// most of the limit for the runtime, routing, socket wrappers and other modules.
func calculateResources(limit int64) resourceLimits {
	r := resourceLimits{receive: 8 << 20, physical: 32, native: 64}
	if limit <= 0 || limit >= 1<<30 {
		return r
	}
	r.receive = int(min(int64(r.receive), max(int64(512<<10), limit/32)))
	r.physical = int(min(int64(r.physical), max(int64(1), (limit/4)/int64(r.receive+(512<<10)))))
	const nativeMemory = nativeAssemblyBudget + 8*MaxNativePacket + 4096*8 + nativeMaxFragments*nativeMTU
	r.native = int(min(int64(r.native), max(int64(1), (limit/8)/int64(nativeMemory))))
	return r
}

var protocolResources = calculateResources(debug.SetMemoryLimit(-1))
