package net.aptist.loft.foundation

class DiscoveryPosts {
    private val submitted = mutableMapOf<String, Pair<String, ULong>>()

    fun admit(module: String, scope: String, revision: ULong, count: UInt): Boolean {
        if (module !in setOf("mail", "ping") || revision == 0uL || count !in 1u..99u) return false
        val identity = scope to revision
        return submitted.put(module, identity) != identity
    }
}
