package net.aptist.loft.service

import org.junit.Assert.*
import org.junit.Test

class HubInputAdmissionTest {
    @Test fun largerPatchIsConfinedToVaultAndMeasuredInActualUtf8Bytes() {
        assertTrue(HubInputAdmission.valid("WP_VAULT_UPDATE", "a".repeat(32768)))
        assertFalse(HubInputAdmission.valid("WP_VAULT_UPDATE", "a".repeat(32769)))
        assertTrue(HubInputAdmission.valid("WP_VAULT_UPDATE", "文".repeat(10922)))
        assertFalse(HubInputAdmission.valid("WP_VAULT_UPDATE", "文".repeat(10923)))
        assertFalse(HubInputAdmission.valid("WP_SIGN_IN", "a".repeat(4097)))
        assertFalse(HubInputAdmission.valid("WP_VAULT_ACCESS", "a".repeat(4097)))
    }
    @Test fun privateLeaseInjectionRetainsExactPatchLiterals() {
        val raw = """{"changes":[{"path":"/custom_fields/0/value","value":123456789012345678901234},{"path":"/notes","value":"秘密"}]}"""
        val injected = HubInputAdmission.withLease(raw, "private-lease")
        assertTrue(injected.startsWith(raw.dropLast(1)))
        assertEquals("private-lease", org.json.JSONObject(injected).getString("lease"))
        assertThrows(IllegalArgumentException::class.java) { HubInputAdmission.withLease("""{"lease":"forged"}""", "real") }
    }

}
