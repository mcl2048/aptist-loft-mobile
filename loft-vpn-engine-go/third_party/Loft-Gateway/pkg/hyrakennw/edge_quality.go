package hyrakennw

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"sort"
	"sync"
	"time"
)

const (
	edgeQualityEntries = 32
	edgeQualityTTL     = 5 * time.Minute
	edgeQualityFresh   = 2 * time.Minute
	edgeQualityCooloff = 90 * time.Second
	edgeQualityProbe   = 30 * time.Second
)

type edgeTargetContextKey struct{}

func edgeTargetID(target string) uint64 {
	digest := sha256.Sum256([]byte(target))
	return binary.BigEndian.Uint64(digest[:8])
}

func edgeTargetContext(ctx context.Context, target string) context.Context {
	return context.WithValue(ctx, edgeTargetContextKey{}, edgeTargetID(target))
}

func edgeTargetFromContext(ctx context.Context) uint64 {
	value, _ := ctx.Value(edgeTargetContextKey{}).(uint64)
	return value
}

type edgeQualityKey struct {
	route    splitRoute
	endpoint string
	target   uint64
	parallel int
}

type edgeQualitySample struct {
	rate                     uint64
	updated                  time.Time
	degradedUntil, lastProbe time.Time
	bad, good                int
	degraded                 bool
}

// A quality controller belongs to one immutable node/trust generation. Its
// measurements describe delivered application bytes, not network capacity or
// UDP loss. Only matched targets and concurrency can authorize a comparison.
type edgeQualityController struct {
	mu                     sync.Mutex
	scope                  string
	samples                map[edgeQualityKey]*edgeQualitySample
	probes                 map[uint64]time.Time
	nextWarm, nextRecovery time.Time
}

func newEdgeQualityController(scope ...string) *edgeQualityController {
	quality := &edgeQualityController{samples: make(map[edgeQualityKey]*edgeQualitySample), probes: make(map[uint64]time.Time)}
	if len(scope) != 0 {
		quality.scope = scope[0]
	}
	return quality
}

func (quality *edgeQualityController) pruneLocked(now time.Time) {
	for key, sample := range quality.samples {
		if now.Sub(sample.updated) > edgeQualityTTL {
			delete(quality.samples, key)
		}
	}
	for target, at := range quality.probes {
		if now.Sub(at) > edgeQualityTTL {
			delete(quality.probes, target)
		}
	}
}

func (quality *edgeQualityController) bestLocked(route splitRoute, target uint64, parallel int, now time.Time) uint64 {
	var best uint64
	for key, sample := range quality.samples {
		if key.route == route && key.target == target && (parallel == 0 || key.parallel == parallel) &&
			now.Sub(sample.updated) <= edgeQualityFresh && !sample.degraded {
			best = max(best, sample.rate)
		}
	}
	return best
}

func (quality *edgeQualityController) record(key edgeQualityKey, bytes uint64, elapsed time.Duration, now time.Time) {
	if quality == nil || key.target == 0 || key.endpoint == "" || key.parallel < 1 ||
		bytes < 64<<10 || elapsed < 500*time.Millisecond || elapsed > 15*time.Second {
		return
	}
	rate := uint64(float64(bytes) / elapsed.Seconds())
	if rate == 0 || rate > 1<<40 {
		return
	}
	quality.mu.Lock()
	quality.pruneLocked(now)
	sample := quality.samples[key]
	fresh, previousDegraded := sample == nil, sample != nil && sample.degraded
	if sample == nil {
		if len(quality.samples) >= edgeQualityEntries {
			var oldest edgeQualityKey
			var at time.Time
			for candidate, previous := range quality.samples {
				if at.IsZero() || previous.updated.Before(at) {
					oldest, at = candidate, previous.updated
				}
			}
			delete(quality.samples, oldest)
		}
		sample = new(edgeQualitySample)
		quality.samples[key] = sample
	}
	if !sample.updated.IsZero() && now.Sub(sample.updated) > 15*time.Second {
		sample.bad, sample.good = 0, 0
	}
	if sample.rate == 0 {
		sample.rate = rate
	} else {
		sample.rate = (3*sample.rate + rate) / 4
	}
	if key.route == splitH3 {
		reference := quality.bestLocked(splitH2, key.target, key.parallel, now)
		// A target can change its own production rate. An H3 historical high
		// alone cannot distinguish that from a slower edge. Require actual H2
		// delivery to the same target at the same physical concurrency.
		if reference != 0 && float64(rate) < float64(reference)*0.60 {
			sample.bad, sample.good = min(3, sample.bad+1), 0
			if sample.bad == 3 {
				if !sample.degraded {
					sample.degradedUntil = now.Add(edgeQualityCooloff)
				}
				sample.degraded = true
			}
		} else if reference != 0 && float64(rate) >= float64(reference)*0.85 {
			sample.bad, sample.good = 0, min(2, sample.good+1)
			if sample.good == 2 {
				sample.degraded = false
				sample.degradedUntil = time.Time{}
			}
		} else {
			sample.bad, sample.good = 0, 0
		}
	}
	sample.updated = now
	var details *edgeQualityStats
	stage := "edge_quality_sample"
	if phaseLogPath != "" && (fresh || previousDegraded != sample.degraded) {
		protocol := "h2"
		if key.route == splitH3 {
			protocol = "h3"
		}
		if sample.degraded {
			stage = "edge_quality_degraded"
		} else if previousDegraded {
			stage = "edge_quality_recovered"
		}
		details = &edgeQualityStats{Protocol: protocol, Endpoint: phaseIdentity(key.endpoint), TargetID: key.target, Parallel: key.parallel,
			Bytes: bytes, SampleMS: elapsed.Milliseconds(), BytesPerSecond: rate, Degraded: sample.degraded}
	}
	quality.mu.Unlock()
	if details != nil {
		logPhase(quality.scope, stage, now, nil, 0, phaseDetails{Quality: details})
	}
}

// Use the newest concurrency-specific measurement for each endpoint when
// ranking new work. An old healthy sample must not mask a newer degradation,
// and a stale poor sample must not override a newly measured recovery.
func (quality *edgeQualityController) latestH3Locked(endpoint string, target uint64, now time.Time) *edgeQualitySample {
	var latest *edgeQualitySample
	for key, sample := range quality.samples {
		if key.route == splitH3 && key.target == target && key.endpoint == endpoint && now.Sub(sample.updated) <= edgeQualityFresh &&
			(latest == nil || sample.updated.After(latest.updated)) {
			latest = sample
		}
	}
	return latest
}

func (client *Client) edgePeerRank(peer *physical, target uint64, now time.Time) int {
	carrier, ok := peer.raw.(*h2Conn)
	if !ok || carrier.edge == nil || carrier.observation == nil {
		return 0
	}
	rank := 2 * client.edgeQuality.endpointPenalty(carrier.observation.endpoint, target, now)
	if soft := carrier.observation.softStreams(); soft < h2TargetStreams && peer.active.Load() >= soft {
		rank++ // Prefer an available sibling before adding to POST contention.
	}
	return rank
}

func (quality *edgeQualityController) preferH2(target uint64, now time.Time) bool {
	if quality == nil || target == 0 {
		return false
	}
	quality.mu.Lock()
	defer quality.mu.Unlock()
	quality.pruneLocked(now)
	degraded := false
	for key, sample := range quality.samples {
		if key.route == splitH3 && key.target == target && now.Sub(sample.updated) <= edgeQualityFresh {
			if sample != quality.latestH3Locked(key.endpoint, target, now) {
				continue
			}
			if !sample.degraded {
				return false // A measured healthy H3 endpoint remains eligible.
			}
			degraded = true
		}
	}
	return degraded
}

func (quality *edgeQualityController) endpointPenalty(endpoint string, target uint64, now time.Time) int {
	if quality == nil || target == 0 {
		return 0
	}
	quality.mu.Lock()
	defer quality.mu.Unlock()
	if sample := quality.latestH3Locked(endpoint, target, now); sample != nil && sample.degraded {
		return 1
	}
	return 0
}

// An exploratory H2 flow needs previous positive H3 bytes, and is limited to
// one attempt per target every 30 seconds. It never manufactures a business
// request; only a caller's already-authorized new OPEN can carry that trial.
func (quality *edgeQualityController) needsH2(target uint64, now time.Time) bool {
	if quality == nil || target == 0 {
		return false
	}
	quality.mu.Lock()
	defer quality.mu.Unlock()
	quality.pruneLocked(now)
	if quality.bestLocked(splitH2, target, 0, now) != 0 {
		return false
	}
	for key, sample := range quality.samples {
		if key.route == splitH3 && key.target == target && now.Sub(sample.updated) <= edgeQualityFresh {
			return true
		}
	}
	return false
}

func (quality *edgeQualityController) claimH2Trial(target uint64, now time.Time) bool {
	if !quality.needsH2(target, now) {
		return false
	}
	quality.mu.Lock()
	defer quality.mu.Unlock()
	return quality.claimWarmLocked(target, now)
}

func (quality *edgeQualityController) claimWarmLocked(target uint64, now time.Time) bool {
	if now.Before(quality.nextWarm) {
		return false // Cache churn cannot turn new targets into an unbounded probe rate.
	}
	if previous := quality.probes[target]; !previous.IsZero() && now.Sub(previous) < edgeQualityProbe {
		return false
	}
	if len(quality.probes) >= edgeQualityEntries {
		var oldest uint64
		var at time.Time
		for candidate, previous := range quality.probes {
			if at.IsZero() || previous.Before(at) {
				oldest, at = candidate, previous
			}
		}
		delete(quality.probes, oldest)
	}
	quality.probes[target] = now
	quality.nextWarm = now.Add(edgeQualityProbe)
	return true
}

func (quality *edgeQualityController) warmDue(target uint64, now time.Time) bool {
	if quality == nil || target == 0 {
		return false
	}
	quality.mu.Lock()
	defer quality.mu.Unlock()
	return !now.Before(quality.nextWarm) && quality.recoveryDueLocked(target, now) &&
		(quality.probes[target].IsZero() || now.Sub(quality.probes[target]) >= edgeQualityProbe)
}

func (quality *edgeQualityController) claimH3Warm(target uint64, now time.Time) bool {
	if quality == nil || target == 0 {
		return false
	}
	quality.mu.Lock()
	defer quality.mu.Unlock()
	quality.pruneLocked(now)
	return quality.recoveryDueLocked(target, now) && quality.claimWarmLocked(target, now)
}

func (quality *edgeQualityController) claimH3Recovery(target uint64, now time.Time) bool {
	if quality == nil || target == 0 {
		return false
	}
	quality.mu.Lock()
	defer quality.mu.Unlock()
	quality.pruneLocked(now)
	if now.Before(quality.nextRecovery) || !quality.recoveryDueLocked(target, now) {
		return false
	}
	quality.markRecoveryLocked(target, now)
	return true
}

// A caller-owned new carrier combines warm and recovery admission atomically.
// It runs only after the physical permit is obtained; a queued or canceled
// caller cannot spend the probe or backdate its clocks.
func (quality *edgeQualityController) claimH3SetupTrial(target uint64, now time.Time) bool {
	if quality == nil || target == 0 {
		return false
	}
	quality.mu.Lock()
	defer quality.mu.Unlock()
	quality.pruneLocked(now)
	if now.Before(quality.nextRecovery) || !quality.recoveryDueLocked(target, now) || !quality.claimWarmLocked(target, now) {
		return false
	}
	quality.markRecoveryLocked(target, now)
	return true
}

func (quality *edgeQualityController) markRecoveryLocked(target uint64, now time.Time) {
	for key, sample := range quality.samples {
		if key.route == splitH3 && key.target == target && sample.degraded {
			sample.lastProbe = now
		}
	}
	quality.nextRecovery = now.Add(edgeQualityProbe)
}

// Establishing an optional carrier is not a delivered recovery trial. Check
// this without consuming the trial while capacity or a ready H3 owner is absent.
func (quality *edgeQualityController) recoveryDue(target uint64, now time.Time) bool {
	if quality == nil || target == 0 {
		return false
	}
	quality.mu.Lock()
	defer quality.mu.Unlock()
	quality.pruneLocked(now)
	return quality.recoveryDueLocked(target, now)
}

func (quality *edgeQualityController) recoveryDueLocked(target uint64, now time.Time) bool {
	var due bool
	for key, sample := range quality.samples {
		if key.route != splitH3 || key.target != target || !sample.degraded || now.Sub(sample.updated) > edgeQualityFresh ||
			sample != quality.latestH3Locked(key.endpoint, target, now) {
			continue
		}
		if !sample.lastProbe.IsZero() && now.Sub(sample.lastProbe) < edgeQualityProbe {
			return false // One delivered probe per target, including other endpoints.
		}
		due = due || !now.Before(sample.degradedUntil)
	}
	return due
}

func (quality *edgeQualityController) orderH3(endpoints []string, target uint64, now time.Time) {
	if quality == nil || target == 0 || len(endpoints) < 2 {
		return
	}
	quality.mu.Lock()
	defer quality.mu.Unlock()
	quality.pruneLocked(now)
	type rank struct {
		bad  int
		rate uint64
	}
	ranks := make(map[string]rank, len(endpoints))
	for _, endpoint := range endpoints {
		value := rank{}
		if sample := quality.latestH3Locked(endpoint, target, now); sample != nil {
			if sample.degraded {
				value.bad = 1
			} else {
				value.rate = max(value.rate, sample.rate)
			}
		}
		ranks[endpoint] = value
	}
	sort.SliceStable(endpoints, func(i, j int) bool {
		left, right := ranks[endpoints[i]], ranks[endpoints[j]]
		if left.bad != right.bad {
			return left.bad < right.bad
		}
		return left.rate > right.rate
	})
}

type edgeReadWindow struct {
	readers, parallel int
	bytes             uint64
	elapsed           time.Duration
	started, lastEnd  time.Time
	warmed            bool
	invalid           bool
}

type edgeCarrierObservation struct {
	mu        sync.Mutex
	quality   *edgeQualityController
	route     splitRoute
	endpoint  string
	active    func() int
	windows   map[uint64]*edgeReadWindow
	postEWMA  time.Duration
	postCount int
	postAt    time.Time
}

func (observation *edgeCarrierObservation) beginRead(target uint64, now time.Time) bool {
	if observation == nil || target == 0 {
		return false
	}
	observation.mu.Lock()
	defer observation.mu.Unlock()
	window := observation.windows[target]
	if window == nil {
		if len(observation.windows) >= 8 {
			var oldest uint64
			var at time.Time
			for candidate, previous := range observation.windows {
				if previous.readers == 0 && (at.IsZero() || previous.lastEnd.Before(at)) {
					oldest, at = candidate, previous.lastEnd
				}
			}
			if at.IsZero() {
				return false // Active sampling cannot consume an unbounded map.
			}
			delete(observation.windows, oldest)
		}
		window = new(edgeReadWindow)
		observation.windows[target] = window
	}
	parallel := 1
	if observation.active != nil {
		parallel = max(1, observation.active())
	}
	if window.readers == 0 {
		if !window.lastEnd.IsZero() && now.Sub(window.lastEnd) > 150*time.Millisecond || window.parallel != 0 && parallel != window.parallel {
			window.bytes, window.elapsed, window.warmed = 0, 0, false
		}
		window.started = now
		window.parallel = parallel
	} else if window.parallel != parallel {
		window.invalid = true // Never relabel an in-flight interval.
	}
	window.readers++
	return true
}

func (observation *edgeCarrierObservation) endRead(target uint64, count int, now time.Time, controlBlocked time.Duration) {
	observation.mu.Lock()
	window := observation.windows[target]
	if window == nil || window.readers == 0 {
		observation.mu.Unlock()
		return
	}
	window.readers--
	if count < 0 || window.invalid || observation.active != nil && max(1, observation.active()) != window.parallel {
		window.bytes, window.elapsed, window.warmed = 0, 0, false
		window.invalid = window.readers != 0
		window.lastEnd = now
		observation.mu.Unlock()
		return
	}
	if count > 0 {
		if window.warmed {
			window.bytes += uint64(count)
			window.elapsed += max(time.Duration(0), now.Sub(window.started)-controlBlocked)
		} else {
			window.warmed = true // Never charge a target's first-response wait.
		}
		window.started = now
	} else if window.readers == 0 {
		window.bytes, window.elapsed, window.warmed = 0, 0, false
	}
	window.lastEnd = now
	bytes, elapsed, parallel := window.bytes, window.elapsed, window.parallel
	if elapsed < 500*time.Millisecond || bytes < 64<<10 {
		observation.mu.Unlock()
		return
	}
	window.bytes, window.elapsed = 0, 0
	observation.mu.Unlock()
	observation.quality.record(edgeQualityKey{observation.route, observation.endpoint, target, parallel}, bytes, elapsed, now)
}

func (observation *edgeCarrierObservation) recordPost(elapsed time.Duration) {
	if observation == nil || elapsed <= 0 {
		return
	}
	observation.mu.Lock()
	if time.Since(observation.postAt) > edgeQualityFresh {
		observation.postEWMA, observation.postCount = 0, 0
	}
	if observation.postEWMA == 0 {
		observation.postEWMA = elapsed
	} else {
		observation.postEWMA = (3*observation.postEWMA + elapsed) / 4
	}
	observation.postCount = min(4, observation.postCount+1)
	observation.postAt = time.Now()
	observation.mu.Unlock()
}

func (observation *edgeCarrierObservation) softStreams() int32 {
	if observation == nil || observation.route != splitH3 {
		return h2TargetStreams
	}
	observation.mu.Lock()
	defer observation.mu.Unlock()
	if observation.postCount >= 3 && time.Since(observation.postAt) <= edgeQualityFresh && observation.postEWMA >= 250*time.Millisecond {
		return 2 // An optional sibling reduces control contention, within cap.
	}
	return h2TargetStreams
}
