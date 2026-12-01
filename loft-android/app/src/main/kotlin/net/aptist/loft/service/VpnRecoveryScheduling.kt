package net.aptist.loft.service

/** Converts current platform/ownership facts into one Handler deadline. */
internal object VpnRecoveryScheduling {
    fun delay(eligible: Boolean, physicalAvailable: Boolean, returningFromOffline: Boolean,
        backoff: () -> Long?): Long? {
        if (!eligible || !physicalAvailable) return null
        if (returningFromOffline) return 0L
        return backoff()?.takeIf { it in 0L..300_000L }
    }
}
