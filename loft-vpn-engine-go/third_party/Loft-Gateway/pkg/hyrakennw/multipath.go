package hyrakennw

import (
	"context"
	"errors"
	"net"
	"sync"
	"time"
)

// MultipathPaths is the number of distinct carriers needed at commit.
const MultipathPaths = bondPaths

// MultipathWindow is the local ceiling for the negotiated block window.
func MultipathWindow() int { return bondLocalWindow() }

var ErrMultipathBusy = errors.New("N(W): multipath admission full")

type bondBudget struct {
	mu               sync.Mutex
	sessions, blocks int
}

var processBonds bondBudget

// TryReserveMultipath reserves a logical session and its block window in both directions.
func TryReserveMultipath(maxWindow int) (window int, release func(), ok bool) {
	return processBonds.tryReserve(protocolResources, maxWindow)
}

func (budget *bondBudget) tryReserve(limits resourceLimits, maxWindow int) (window int, release func(), ok bool) {
	budget.mu.Lock()
	defer budget.mu.Unlock()
	total := limits.bondReceive / bondBlockSize
	capacity := min(bondSessionLimit, total/bondMinWindow)
	if budget.sessions >= capacity || maxWindow < bondMinWindow {
		return 0, nil, false
	}
	reservedForOthers := (capacity - budget.sessions - 1) * bondMinWindow
	window = min(maxWindow, bondWindowForResources(limits), total-budget.blocks-reservedForOthers)
	budget.sessions++
	budget.blocks += window
	return window, sync.OnceFunc(func() {
		budget.mu.Lock()
		budget.sessions--
		budget.blocks -= window
		budget.mu.Unlock()
	}), true
}

// NewMultipathStream takes ownership of authenticated, committed carriers and
// their admission permit on success. The caller owns both on failure.
func NewMultipathStream(lifetime context.Context, paths [MultipathPaths]net.Conn, rtts [MultipathPaths]time.Duration, window int, release func()) (*Stream, error) {
	if lifetime == nil || release == nil || window < bondMinWindow || window > MultipathWindow() {
		return nil, errBondProtocol
	}
	if err := lifetime.Err(); err != nil {
		return nil, err
	}
	for index, path := range paths {
		if path == nil || rtts[index] < 0 {
			return nil, errBondProtocol
		}
	}
	bond := newBondConn(lifetime, release)
	bond.mu.Lock()
	if err := lifetime.Err(); err != nil {
		bond.mu.Unlock()
		<-bond.done
		return nil, err
	}
	bond.window = window
	for index, path := range paths {
		bond.installPathLocked(index, path, rtts[index])
	}
	bond.mu.Unlock()
	return newStream(bond, nil, "tcp", "", false, nil), nil
}
