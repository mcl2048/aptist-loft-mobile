package net.aptist.loft.service

/** Only the explicit Vault patch action admits a larger body; Binder remains below 64 KiB UTF-16. */
internal object HubInputAdmission {
    const val VAULT_PATCH_BYTES = 32 * 1024
    fun valid(action: String, value: String?): Boolean {
        if (value == null) return true
        if (action != "WP_VAULT_UPDATE") return value.length <= 4096
        if (value.length > VAULT_PATCH_BYTES) return false
        val encoded = value.toByteArray(Charsets.UTF_8)
        return try { encoded.size <= VAULT_PATCH_BYTES } finally { encoded.fill(0) }
    }
    fun withLease(input: String?, lease: String): String {
        val original = (input ?: "{}").trim()
        val objectValue = org.json.JSONObject(original)
        require(original.startsWith('{') && original.endsWith('}') && !objectValue.has("lease"))
        val separator = if (objectValue.length() == 0) "" else ","
        return original.dropLast(1) + separator + "\"lease\":" + org.json.JSONObject.quote(lease) + "}"
    }

}
