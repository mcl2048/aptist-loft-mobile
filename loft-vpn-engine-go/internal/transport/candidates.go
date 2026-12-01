package transport

import (
	"context"
	"net/netip"
	"time"
)

// Try only the bounded bootstrap answers supplied by the captured physical
// Network. Each failed candidate returns and joins its socket before the next
// starts. Share the caller's remaining deadline so one blackhole cannot starve
// every other address. There is no parallel dial, resolver fallback or timer
// after this user-owned operation returns.
func tryNodeAddresses[T any](ctx context.Context, addresses []netip.Addr, maxCandidate time.Duration, connect func(context.Context, netip.Addr) (T, error)) (T, error) {
	var empty T
	if len(addresses) == 0 || len(addresses) > 8 {
		return empty, fail("node_resolution_failed", nil)
	}
	unique := make([]netip.Addr, 0, len(addresses))
	for _, ip := range addresses {
		duplicate := false
		for _, seen := range unique {
			if seen == ip {
				duplicate = true
				break
			}
		}
		if !duplicate {
			unique = append(unique, ip)
		}
	}
	var last error
	for position, ip := range unique {
		if err := ctx.Err(); err != nil {
			return empty, err
		}
		budget := maxCandidate
		if deadline, ok := ctx.Deadline(); ok {
			share := time.Until(deadline) / time.Duration(len(unique)-position)
			if share <= 0 {
				return empty, context.DeadlineExceeded
			}
			if share < budget {
				budget = share
			}
		}
		attempt, cancel := context.WithTimeout(ctx, budget)
		result, err := connect(attempt, ip)
		cancel()
		if err == nil {
			return result, nil
		}
		last = err
		if ctx.Err() != nil {
			return empty, ctx.Err()
		}
		if !NodeTemporarilyUnreachable(err) {
			return empty, err
		}
	}
	return empty, last
}
