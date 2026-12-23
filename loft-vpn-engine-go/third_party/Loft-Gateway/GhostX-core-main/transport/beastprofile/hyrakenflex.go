package beastprofile

// HyrakenFlexProfile pairs the two Flex modes on each physical QUIC sender.
// Beast uses bounded delivery compensation and recovers its nominal target on
// fresh ACKs. Flash keeps its gentle H3 startup and conservative loss rounds.
func HyrakenFlexProfile(targetRate uint64, flash, fixed bool) (uint64, Profile) {
	beastCeiling, profile := FixedRateProfile(targetRate, "lossy")
	if flash {
		beast := profile
		_, profile = HyrakenH3Profile(targetRate, HyrakenProfile("bulk"), true, "bulk")
		// Pair the clean targets as well as the compensated ceilings. The
		// latter uses Beast's already clamped 20 Gbps limit. Flash's own
		// ACK floor can keep its actual pacing below that upper bound.
		profile.maxTargetRate = max(1, beast.maxTargetRate*85/100)
		profile.maxPacingRate = max(1, beast.maxPacingRate*85/100)
	} else if !fixed {
		profile = HyrakenAutomaticProfile(profile)
	}
	profile.respondECN = true
	profile.MaxInFlight = maxInFlight
	return beastCeiling, profile
}
