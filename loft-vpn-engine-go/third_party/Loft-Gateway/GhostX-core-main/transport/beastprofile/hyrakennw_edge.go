package beastprofile

// HyrakenNWEdgeProfile paces the client's finite POSTs after the verified
// QUIC handshake. The input is the node's unscaled Beast budget in bytes/s.
func HyrakenNWEdgeProfile(beastBytesPerSecond uint64, flash bool) (uint64, Profile) {
	profile := HyrakenHybridProfile(beastBytesPerSecond, flash, "bulk")
	profile.MaxInFlight = maxInFlight
	profile.initialRate = min(profile.initialRate, 1_250_000)
	profile.maxTargetRate = profile.maxPacingRate
	profile.h3Ramp, profile.respondECN = true, true
	profile.edgeStartup = true
	profile.resilient, profile.freshRounds = !flash, flash
	if !flash {
		profile.MinAckRate = 0.5
	}
	return uint64(profile.maxPacingRate), HyrakenAutomaticProfile(profile)
}
