package net.aptist.loft.service

import org.junit.Assert.*
import org.junit.Test

class VpnRecoverySchedulingTest {
    @Test fun offlineAndCancelledAttemptsHaveNoTimerOrBackoffWork() {
        var backoffCalls = 0
        repeat(10000) {
            assertNull(VpnRecoveryScheduling.delay(true, false, false) { backoffCalls++; 1000L })
            assertNull(VpnRecoveryScheduling.delay(false, true, false) { backoffCalls++; 1000L })
        }
        assertEquals(0, backoffCalls)
    }
    @Test fun networkReturnWakesImmediatelyAndOrdinaryFailuresRetainBoundedRustBackoff() {
        var calls = 0
        assertEquals(0L, VpnRecoveryScheduling.delay(true, true, true) { calls++; 300000L })
        assertEquals(0, calls)
        assertEquals(60000L, VpnRecoveryScheduling.delay(true, true, false) { calls++; 60000L })
        assertEquals(1, calls)
        assertNull(VpnRecoveryScheduling.delay(true, true, false) { -1L })
        assertNull(VpnRecoveryScheduling.delay(true, true, false) { 300001L })
        assertNull(VpnRecoveryScheduling.delay(true, true, false) { null })
    }
}
