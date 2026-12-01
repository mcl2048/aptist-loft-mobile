package net.aptist.loft.ui

import net.aptist.loft.core.generated.HubAction
import net.aptist.loft.core.generated.HubSnapshot
import net.aptist.loft.foundation.Page

enum class MailFolder(val folder: String, private val portalAction: HubAction, private val wordpressAction: HubAction) {
    INBOX("inbox", HubAction.MAIL_INBOX, HubAction.WP_MAIL_INBOX),
    TRASH("trash", HubAction.MAIL_TRASH, HubAction.WP_MAIL_TRASH);

    internal fun action(scope: MailAccountScope): HubAction =
        if (scope.wordpressGeneration == null) portalAction else wordpressAction
}

internal data class MailPageRequest(val folder: MailFolder, val number: Int)

internal data class MailAccountScope(
    val hubGeneration: ULong,
    val origin: String?,
    val identity: String,
    val wordpressGeneration: ULong? = null,
    val issuer: String? = null,
) {
    override fun toString() = "MailAccountScope(<redacted>)"
}

internal fun HubSnapshot?.mailAccountScope(): MailAccountScope? {
    val snapshot = this ?: return null
    val wordpress = snapshot.wpAccount
    val username = wordpress?.username
    if (username != null) {
        return MailAccountScope(snapshot.generation, wordpress.baseUrl, username, wordpress.generation)
    }
    val portal = snapshot.session?.takeIf { it.mailAvailable } ?: return null
    return MailAccountScope(snapshot.generation, snapshot.origin, portal.subject, issuer = snapshot.issuer)
}

internal const val MAIL_REFRESH_INTERVAL_MS = 60_000L

internal fun LoftUiState.inboxRefreshScope(visible: Boolean): MailAccountScope? {
    if (!visible || !canChangeConfiguration || presentation.navigation.page != Page.MAIL || hubMessage != null ||
        mailPageNumber != 1 || (hubMail != null && hubMail.folder != MailFolder.INBOX.folder)) return null
    return hub.mailAccountScope()
}
