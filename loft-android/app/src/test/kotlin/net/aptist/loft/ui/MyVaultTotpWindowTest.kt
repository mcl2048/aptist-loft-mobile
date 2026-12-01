package net.aptist.loft.ui

import org.junit.Assert.*
import org.junit.Test

class MyVaultTotpWindowTest {
    @Test fun delayedReceiptCannotDisplayAnExpiredOrFutureCode() {
        assertEquals(60000L, myVaultTotpValidUntil(59, 1u, 59999))
        assertNull(myVaultTotpValidUntil(59, 1u, 60000))
        assertNull(myVaultTotpValidUntil(59, 1u, 58000))
        assertNull(myVaultTotpValidUntil(Long.MAX_VALUE, 30u, Long.MAX_VALUE))
        assertNull(myVaultTotpValidUntil(59, 0u, 59000))
        assertNull(myVaultTotpValidUntil(59, 121u, 59000))
    }
}
