package hyrakennw

import (
	"runtime/debug"
	"sync"
	"sync/atomic"
)

// EdgeReceiveWindows bounds one H3 owner's stream and connection credit.
type EdgeReceiveWindows struct {
	InitialStream, MaxStream         uint64
	InitialConnection, MaxConnection uint64
}

var edgeExtraCredit atomic.Int64

// AcquireEdgeReceiveWindows leases additional process credit. The owner must
// release it after failed setup or Close; the returned release is idempotent.
func AcquireEdgeReceiveWindows() (EdgeReceiveWindows, func()) {
	stream, connection := SplitReceiveWindows()
	return acquireEdgeWindows(&edgeExtraCredit, debug.SetMemoryLimit(-1), stream, connection)
}

func acquireEdgeWindows(used *atomic.Int64, limit int64, stream, connection int) (EdgeReceiveWindows, func()) {
	base := EdgeReceiveWindows{
		InitialStream: uint64(min(stream, 256<<10)), MaxStream: uint64(stream),
		InitialConnection: uint64(min(connection, 1<<20)), MaxConnection: uint64(connection),
	}
	maxStream := 8 << 20
	switch {
	case limit <= 128<<20:
		maxStream = 2 << 20
	case limit < 256<<20:
		maxStream = 4 << 20
	}
	maxConnection := maxStream + (512 << 10)
	extra := int64(maxConnection - connection)
	budget := min(int64(32<<20), limit/8)
	if maxStream < stream || extra <= 0 {
		return base, func() {}
	}
	for {
		reserved := used.Load()
		if extra > budget-reserved {
			return base, func() {}
		}
		if used.CompareAndSwap(reserved, reserved+extra) {
			break
		}
	}
	initial := min(maxStream/2, 2<<20)
	return EdgeReceiveWindows{
		InitialStream: uint64(initial), MaxStream: uint64(maxStream),
		InitialConnection: uint64(initial + (512 << 10)), MaxConnection: uint64(maxConnection),
	}, sync.OnceFunc(func() { used.Add(-extra) })
}
