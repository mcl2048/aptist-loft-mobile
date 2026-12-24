package net.aptist.loft.ui

import net.aptist.loft.core.generated.HubAction
import net.aptist.loft.core.generated.HubMailMessage
import net.aptist.loft.core.generated.HubMailPage
import net.aptist.loft.core.generated.HubMailSummary
import net.aptist.loft.core.generated.HubSession
import net.aptist.loft.core.generated.HubSnapshot
import net.aptist.loft.core.generated.WpAccount
import net.aptist.loft.foundation.NavigationState
import net.aptist.loft.foundation.Page
import net.aptist.loft.foundation.PresentationState
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Test

class MailRefreshTest {
    private val portal = HubSession("portal-reader", "reader@example.invalid", true, true, 60u, durable = true)
    private val wordpress = WpAccount("https://wordpress.invalid", false, "wp-reader", 7u, 60u, false)
    private val snapshot = HubSnapshot(
        messageIndicators = emptyList(),
        generation = 1u,
        origin = "https://hub.invalid",
        issuer = "https://portal.invalid",
        mailSupported = true,
        notesDiscoveryRequired = false,
        transactionPending = false,
        session = portal,
        wpAccount = wordpress,
    )
    private val mail = LoftUiState(
        hub = snapshot,
        availability = ServiceAvailability.AVAILABLE,
        presentation = PresentationState(navigation = NavigationState(Page.MAIL)),
    )

    @Test fun foregroundFirstInboxPageCanRefresh() {
        assertNotNull(mail.inboxRefreshScope(visible = true))
        val inbox = mail.copy(hubMail = HubMailPage("inbox", emptyList(), "next"))
        assertEquals(snapshot.mailAccountScope(), inbox.inboxRefreshScope(visible = true))
        assertNull(inbox.inboxRefreshScope(visible = false))
        assertNull(inbox.copy(presentation = PresentationState()).inboxRefreshScope(visible = true))
        assertNull(inbox.copy(availability = ServiceAvailability.UNAVAILABLE).inboxRefreshScope(visible = true))
    }

    @Test fun skipsTrashLaterPagesAndOpenMessage() {
        val inbox = HubMailPage("inbox", emptyList(), "next")
        val row = HubMailSummary("message", "sender", "recipient", "subject", "1", false, "inbox", 0u, 0u)
        assertNull(mail.copy(hubMail = inbox.copy(folder = "trash")).inboxRefreshScope(visible = true))
        assertNull(mail.copy(hubMail = inbox, mailPageNumber = 2).inboxRefreshScope(visible = true))
        assertNull(mail.copy(hubMail = inbox, hubMessage = HubMailMessage(row, "body", null, false, emptyList()))
            .inboxRefreshScope(visible = true))
    }

    @Test fun accountGenerationFencesReceiptsButRenewalRetainsScope() {
        val before = snapshot.mailAccountScope()
        assertEquals(before, snapshot.copy(wpAccount = wordpress.copy(expiresInSeconds = 120u)).mailAccountScope())
        assertNotEquals(before, snapshot.copy(wpAccount = wordpress.copy(generation = 8u)).mailAccountScope())
        assertNotEquals(before, snapshot.copy(wpAccount = wordpress.copy(baseUrl = "https://another.invalid")).mailAccountScope())
        assertNotEquals(before, snapshot.copy(wpAccount = wordpress.copy(username = null)).mailAccountScope())
    }

    @Test fun wordpressActionsStayBoundToWordpressAndPortalRequiresMailGrant() {
        val wordpressScope = checkNotNull(snapshot.mailAccountScope())
        assertEquals(HubAction.WP_MAIL_INBOX, MailFolder.INBOX.action(wordpressScope))
        assertEquals(HubAction.WP_MAIL_TRASH, MailFolder.TRASH.action(wordpressScope))

        val portalSnapshot = snapshot.copy(wpAccount = null)
        val portalScope = checkNotNull(portalSnapshot.mailAccountScope())
        assertEquals(HubAction.MAIL_INBOX, MailFolder.INBOX.action(portalScope))
        assertEquals(HubAction.MAIL_TRASH, MailFolder.TRASH.action(portalScope))
        assertNull(portalSnapshot.copy(session = portal.copy(mailAvailable = false)).mailAccountScope())
    }
}
