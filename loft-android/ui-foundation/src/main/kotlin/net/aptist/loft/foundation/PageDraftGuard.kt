package net.aptist.loft.foundation

class PageDraftGuard {
    private class Lease(val epoch: Long, val edited: () -> Boolean)
    private var active: Lease? = null

    fun attach(epoch: Long, edited: () -> Boolean): () -> Unit {
        val lease = Lease(epoch, edited)
        active = lease
        return { if (active === lease) clear() }
    }

    fun dirty(epoch: Long): Boolean = active?.let { it.epoch == epoch && it.edited() } == true

    fun clear() { active = null }
}

fun workspaceDraftPending(hasText: Boolean, hasAttachment: Boolean, uncertainSend: Boolean): Boolean =
    hasText || hasAttachment || uncertainSend
