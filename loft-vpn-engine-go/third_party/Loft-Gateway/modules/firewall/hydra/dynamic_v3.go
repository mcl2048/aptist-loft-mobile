package hydra

import "encoding/binary"

// DynamicV3Version is a sender-only profile domain. Old domains1..6 keep their
// exact derivation and random sequence; record keys, nonces and wire stay intact.
const DynamicV3Version = 7

// NewDynamicV3 specializes derivation to the writer's immutable mode and actual
// adapter geometry. Automatic DATA retains bounded three-regime runs. Optional
// PAD uses the existing feasible-range sampler, with the full operator cap for
// automatic inline records. There are no additional waits, queues or byte credit.
// Serialize every operation, including Snapshot, under the caller's writer mutex.
func NewDynamicV3(config Config, protocol string, seed [32]byte, limits Limits, options TrafficOptions) (*Shaper, error) {
	return newTraffic(config, protocol, seed, limits, options, DynamicV3Version)
}

func (s *Shaper) deriveDynamicV3(epoch uint64) {
	standalone := s.traffic.options.StandalonePaddingMinimum > 0
	// Fixed mode uses two profile blocks and one fixed candidate. Automatic
	// standalone uses three profile blocks; inline needs one extra alignment
	// chance. Neither automatic mode derives an unused fixed record candidate.
	blocks := 2
	if s.config.AutoJitter {
		blocks = 3
		if !standalone {
			blocks = 4
		}
	}
	var w [32]uint32
	for block := 0; block < blocks; block++ {
		r := s.digest("dynamic-profile", epoch, uint64(block))
		for i := 0; i < 8; i++ {
			w[block*8+i] = binary.BigEndian.Uint32(r[4*i : 4*i+4])
		}
	}
	c := s.limits.MaxPayload
	hiFloor := (3*c + 3) / 4
	hi := hiFloor + scale(w[0], c-hiFloor+1)
	percentFloor := s.config.ChunkMinPercent
	if percentFloor == 0 {
		percentFloor = 25
	}
	floor := (c*percentFloor + 99) / 100
	p := Snapshot{
		Generation: epoch, AlgorithmVersion: DynamicV3Version,
		ChunkMin: floor + scale(w[1], min((c+7)/8, hi-floor)+1), ChunkMax: hi,
		ChunkDistribution: scale(w[2], 6), BucketCount: 3 + scale(w[3], 6),
		BucketJitter: scale(w[4], 36), MixtureWeight: 20 + scale(w[5], 61),
		BandWidth: 5 + scale(w[6], 21), PaddingChance: 20 + scale(w[7], 61),
	}
	s.fixed, s.fixedPayload, s.fixedPadding, s.fixedAlign = [32]byte{}, 0, 0, false
	s.traffic.runRemaining, s.traffic.padPosition, s.traffic.small = 0, 0, false
	s.adaptive = adaptiveState{}
	if !s.config.AutoJitter {
		p.Batch = 1 + scale(w[8], 8)
		p.PaddingMax = scale(w[9], s.limits.MaxPadding+1)
		p.PaddingDistribution = scale(w[10], 6)
		p.PaddingRatioPermille = 50 + scale(w[11], 201)
		gap := s.config.PaddingGapMaxRecords
		if gap == 0 {
			gap = 16
		}
		p.PaddingStride = 1 + scale(w[12], gap)
		p.PaddingPhase = scale(w[13], p.PaddingStride)
		if standalone {
			p.PaddingMax = min(255, s.limits.MaxPadding)
		} else {
			p.AlignmentGrid = 16 << scale(w[14], 5)
			p.AlignmentResidue = scale(w[15], p.AlignmentGrid)
		}
		s.fixed = s.digest("fixed-record", epoch, 0)
		if !standalone {
			p.AlignmentChance = 25 + scale(binary.BigEndian.Uint32(s.fixed[24:28]), 51)
		}
		s.fixedPayload = sampleEnhanced(binary.BigEndian.Uint32(s.fixed[:4]), binary.BigEndian.Uint32(s.fixed[4:8]), p.ChunkMin, p.ChunkMax, p.ChunkDistribution, p)
	} else {
		p.BatchMin = 1 + scale(w[8], 4)
		p.BatchMax = p.BatchMin + 1 + scale(w[9], 8-p.BatchMin)
		p.Batch = p.BatchMin
		p.SmallChance = 15 + scale(w[10], 46)
		p.MiddleChance = 15 + scale(w[11], min(60, 90-p.SmallChance)-14)
		p.SmallBand, p.LargeBand = 20+scale(w[12], 36), 45+scale(w[13], 36)
		p.MiddleBand, p.RegimeJitter = 20+scale(w[14], 46), 5+scale(w[15], 16)
		p.RunDistribution = scale(w[16], 6)
		minimum, maximum := s.config.BurstMinRecords, s.config.BurstMaxRecords
		if minimum == 0 {
			minimum = 2
		}
		if maximum == 0 {
			maximum = 32
		}
		minimumCeiling := minimum + min(4, max(0, maximum-minimum-1))
		p.RunMin = minimum + scale(w[17], minimumCeiling-minimum+1)
		maximumFloor := p.RunMin
		if maximum > p.RunMin {
			maximumFloor++
		}
		p.RunMax = maximumFloor + scale(w[18], maximum-maximumFloor+1)
		p.BatchJitter = 1 + scale(w[19], 3)
		gap := s.config.PaddingGapMaxRecords
		if gap == 0 {
			gap = 16
		}
		p.PaddingGapMin, p.PaddingGapMax = 1, 1
		if gap > 1 {
			p.PaddingGapMax = 2 + scale(w[20], gap-1)
			p.PaddingGapMin = 1 + scale(w[21], min(4, p.PaddingGapMax-1))
		}
		p.PaddingGapDistribution = scale(w[22], 6)
		p.PaddingMax = s.limits.MaxPadding
		if standalone {
			p.PaddingMax = min(255, p.PaddingMax)
		} else {
			p.PaddingRatioPermille = 50 + scale(w[23], 201)
			p.AlignmentChance = 25 + scale(w[24], 51)
		}
		// DATA and PAD retain separate generators. Inline grid/residue comes from
		// each feasible PAD run, so no epoch alignment grid is derived here.
		s.jitter.Seed(s.digest("jitter-record", epoch, 0))
		s.traffic.pad.Seed(s.digest("jitter-padding", epoch, 0))
	}
	s.profile = p
	if s.config.RotationJitterPercent > 0 {
		s.adaptive.nextBoundary, s.adaptive.nextReachable = s.rotationBoundary(epoch + 1)
	}
}

// Fixed mode has an epoch-fixed candidate and cadence. It never initializes or
// advances automatic run state; budget/tail limits are still evaluated at send.
func (s *Shaper) dynamicV3FixedPadding() (int, bool) {
	p := s.profile
	position := s.traffic.padPosition
	s.traffic.padPosition++
	if position%uint64(p.PaddingStride) != uint64(p.PaddingPhase) {
		return 0, false
	}
	align := s.traffic.options.StandalonePaddingMinimum == 0 && percent(binary.BigEndian.Uint32(s.fixed[16:20])) < p.AlignmentChance
	if percent(binary.BigEndian.Uint32(s.fixed[20:24])) >= p.PaddingChance {
		return 0, align
	}
	minimum := s.traffic.options.StandalonePaddingMinimum
	if p.PaddingMax < minimum {
		return 0, false
	}
	return sampleEnhanced(binary.BigEndian.Uint32(s.fixed[8:12]), binary.BigEndian.Uint32(s.fixed[12:16]), minimum, p.PaddingMax, p.PaddingDistribution, p), align
}

func (s *Shaper) nextDynamicV3Fixed(available int) Decision {
	p := s.profile
	d := Decision{Batch: p.Batch}
	if available <= 0 {
		return d
	}
	d.Payload = min(available, s.fixedPayload)
	if s.traffic.options.StandalonePaddingMinimum > 0 || s.limits.PaddingPerSecond == 0 {
		return d
	}
	padding, align := s.dynamicV3FixedPadding()
	allowance := min(p.PaddingMax, d.Payload*p.PaddingRatioPermille/1000, d.Payload/4, s.limits.MaxPayload-d.Payload, int(s.tokens/1e9))
	padding = min(padding, allowance)
	if align {
		if aligned, ok := s.framing.alignmentPadding(d.Payload, allowance, p.AlignmentGrid, p.AlignmentResidue); ok {
			padding = aligned
		}
	}
	if s.framing.length(d.Payload, padding) > s.framing.length(d.Payload, 0) {
		d.Padding = padding
		s.tokens -= int64(padding) * 1e9
	}
	return d
}

func (s *Shaper) nextDynamicV3FixedStandalone(payload int) int {
	if s.limits.PaddingPerSecond == 0 {
		return 0
	}
	o := s.traffic.options
	allowance := min(payload/4, int(s.tokens/1e9)) - o.StandalonePaddingEnvelope
	if allowance < o.StandalonePaddingMinimum {
		return 0
	}
	padding, _ := s.dynamicV3FixedPadding()
	if padding == 0 {
		return 0
	}
	padding = min(padding, allowance)
	s.tokens -= int64(o.StandalonePaddingEnvelope+padding) * 1e9
	return padding
}
