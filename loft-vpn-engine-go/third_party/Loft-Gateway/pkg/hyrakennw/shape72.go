package hyrakennw

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	prng "math/rand/v2"
	"time"

	"loft.local/hydra"
	"loft.local/trafficprofile"
)

var wireProcessKey = func() [32]byte {
	var key [32]byte
	rand.Read(key[:])
	return key
}()

func nodeWireSeed(seed, scope, name, endpoint, direction string, profile *trafficprofile.Profile) [32]byte {
	var identity trafficprofile.Identity
	if profile != nil && profile.Identity != nil {
		identity = *profile.Identity
	}
	return authMAC(wireProcessKey[:], "wire-shape/v1", scope, name,
		[]byte(seed), []byte(endpoint), []byte(direction), []byte(identity.Material),
		[]byte(identity.Browser), []byte(identity.Locale), []byte(identity.CPU))
}

type wireShaper struct {
	engine     *hydra.Shaper
	enabled    bool
	autoJitter bool
	capacity   int
	splitKey   [32]byte
}

func newWireShaper(policy *hydra.Config, domain string, seed [32]byte, limits hydra.Limits, options hydra.TrafficOptions) (*wireShaper, error) {
	if policy == nil {
		policy = &hydra.Config{Enabled: true, AutoJitter: true, RotationSeconds: 300}
	}
	engine, err := hydra.NewDynamicV3(*policy, domain, seed, limits, options)
	if err != nil {
		return nil, err
	}
	return &wireShaper{
		engine: engine, enabled: policy.Enabled, autoJitter: policy.AutoJitter,
		capacity: limits.MaxPayload, splitKey: authMAC(seed[:], "native-split/v1", domain, ""),
	}, nil
}

func (shaper *wireShaper) Next(now time.Time, available int) hydra.Decision {
	decision := shaper.engine.Next(now, available)
	if shaper.enabled && shaper.capacity == maxFrame && decision.Payload > 0 {
		// Project the DynamicV3 sample onto a narrow bulk window. Never spend
		// more padding than Hydra charged or exceed the shared frame capacity.
		reduction := (maxFrame - decision.Payload) * 256 / maxFrame
		decision.Payload = min(available, maxFrame-reduction)
		decision.Padding = min(decision.Padding, maxFrame-decision.Payload)
	}
	return decision
}

func (shaper *wireShaper) SplitNative(now time.Time, total int, sequence uint64, lengths []int) error {
	if total < 0 || total > nativeMaxFragments*nativeChunk || len(lengths) != max(1, (total+nativeChunk-1)/nativeChunk) {
		return errors.New("N(W): invalid native fragment geometry")
	}
	if shaper.enabled {
		// Advance the same rotation clock without taking a DATA sample or padding.
		shaper.engine.Next(now, 0)
	}
	slack := len(lengths)*nativeChunk - total
	if !shaper.enabled || len(lengths) == 1 || slack == 0 {
		for index := range lengths {
			lengths[index] = min(total, nativeChunk)
			total -= lengths[index]
		}
		return nil
	}
	var material [40]byte
	copy(material[:], shaper.splitKey[:])
	binary.BigEndian.PutUint64(material[32:], shaper.engine.Snapshot().Generation)
	epoch := sha256.Sum256(material[:])
	weights := prng.NewPCG(binary.BigEndian.Uint64(epoch[:8]), binary.BigEndian.Uint64(epoch[8:16]))
	jitter := prng.NewPCG(binary.BigEndian.Uint64(epoch[16:24]), binary.BigEndian.Uint64(epoch[24:])^sequence)
	weightSum := 0
	for index := range lengths {
		weight := 32 + int(weights.Uint64()>>56)
		if shaper.autoJitter {
			weight += int(jitter.Uint64() >> 59)
		}
		lengths[index] = weight
		weightSum += weight
	}
	// Split the unused capacity by cumulative weight so rounding never adds
	// a fragment. The whole deficit is smaller than a single fragment.
	prefix, assigned := 0, 0
	for index, weight := range lengths {
		prefix += weight
		boundary := slack * prefix / weightSum
		lengths[index] = nativeChunk - (boundary - assigned)
		assigned = boundary
	}
	return nil
}
