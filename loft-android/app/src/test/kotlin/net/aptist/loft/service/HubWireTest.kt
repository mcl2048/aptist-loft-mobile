package net.aptist.loft.service

import net.aptist.loft.core.generated.HubMailAttachment
import net.aptist.loft.core.generated.HubMailMessage
import net.aptist.loft.core.generated.HubMailPage
import net.aptist.loft.core.generated.HubMailSummary
import net.aptist.loft.core.generated.HubSession
import net.aptist.loft.core.generated.HubSnapshot
import org.junit.Assert.*
import org.junit.Test
import java.io.IOException

class HubWireTest {
    private val profile = HubSnapshot(
        messageIndicators = emptyList(),
        generation = 1u, origin = "https://hub.invalid", issuer = "https://idp.invalid/api/idp",
        mailSupported = true, notesDiscoveryRequired = false, transactionPending = false,
        session = HubSession("subject", "guest@example.invalid", true, true, 60u, durable = true),
        wpAccount = null,
    )
    private val row = HubMailSummary("a".repeat(64), "Example Sender", "Example Recipient", "Review", "2026-01-01T00:00:00Z",
        false, "inbox", 1u, 100u)

    @Test fun strictBodyAndDiscoveryFramesRejectMixedVersionsAndScope() {
        val revision = "e".repeat(64)
        val item = net.aptist.loft.core.generated.MessageIndicator("ping", revision, 4uL, 3u, 1u)
        val body = net.aptist.loft.core.generated.MailBodyChunk(row.id, revision, 0u, 3u, byteArrayOf(1, 2, 3), null, ULong.MAX_VALUE)
        val descriptor = net.aptist.loft.core.generated.MailBodyDescriptor(row.id, revision,
            net.aptist.loft.core.generated.MailBodyKind.TEXT, 3u, false, ULong.MAX_VALUE)
        val encoded = HubWire.encode(HubResult(profile.copy(messageIndicators = listOf(item)), mailChunk = body))
        val decoded = HubWire.decode(encoded)
        assertEquals(item, decoded.snapshot.messageIndicators.single())
        assertArrayEquals(body.data, decoded.mailChunk?.data)
        assertEquals(ULong.MAX_VALUE, decoded.mailChunk?.instanceId)
        val bodyFrame = HubWire.decode(HubWire.encode(HubResult(profile, mailBody = descriptor))).mailBody
        assertEquals(descriptor, bodyFrame)
        assertThrows(IOException::class.java) { HubWire.decode(encoded.apply { this[0] = 10 }) }
        assertThrows(IOException::class.java) { HubWire.encode(HubResult(profile, mailChunk = body.copy(nextOffset = 3u))) }
        assertThrows(IOException::class.java) { HubWire.encode(HubResult(profile, mailChunk = body.copy(instanceId = 0uL))) }
        assertThrows(IOException::class.java) { HubWire.encode(HubResult(profile, mailBody = descriptor.copy(instanceId = 0uL))) }
        assertThrows(IOException::class.java) { HubWire.encode(HubResult(profile.copy(messageIndicators = listOf(item, item)))) }
    }

    @Test fun userMailRetainsOriginalReadStatusAndPageCursor() {
        val page = HubMailPage("inbox", listOf(row), "next")
        val receipt = HubWire.decode(HubWire.encode(HubResult(profile, page = page)))
        assertEquals(profile, receipt.snapshot)
        assertEquals(page, receipt.page)
        assertFalse(checkNotNull(receipt.page).messages.single().read)
    }

    @Test fun expiredMailGrantPreservesAuthenticatedIdentity() {
        val expired = profile.copy(session = profile.session?.copy(mailAvailable = false, expiresInSeconds = 0u))
        val actual = HubWire.decode(HubWire.encode(HubResult(expired))).snapshot
        assertNotNull(actual.session)
        assertEquals("subject", actual.session?.subject)
        assertTrue(actual.session?.mailAccess == true)
        assertFalse(actual.session?.mailAvailable == true)
    }

    @Test fun identityOnlySessionUsesEnrollmentAwareWire() {
        val identityOnly = profile.copy(session = profile.session?.copy(
            mailAccess = false, mailAvailable = false, expiresInSeconds = 0u,
        ), notesDiscoveryRequired = true)
        val encoded = HubWire.encode(HubResult(identityOnly))
        assertEquals(11, encoded.first().toInt())
        val projected = HubWire.decode(encoded).snapshot
        assertTrue(projected.notesDiscoveryRequired)
        val restored = checkNotNull(projected.session)
        assertTrue(restored.durable)
        assertEquals("subject", restored.subject)
        assertFalse(restored.mailAccess)
        assertFalse(restored.mailAvailable)
    }

    @Test fun completeBoundedDetailCarriesTheFileDescriptorsMetadataOnly() {
        val attachments = List(100) { index -> HubMailAttachment("${index + 100}", "e".repeat(192), "m".repeat(120), 4u) }
        val message = HubMailMessage(row.copy(attachmentCount = 100u), "z".repeat(16 * 1024), null, true, attachments)
        val encoded = HubWire.encode(HubResult(profile, message = message))
        assertTrue(encoded.size <= HubWire.MAX_BYTES)
        assertEquals(message, HubWire.decode(encoded).message)
        assertThrows(IOException::class.java) { HubWire.decode(encoded + byteArrayOf(0)) }
    }

    @Test fun htmlAndPlainMailboxPreviewFitTheWireBudget() {
        val message = HubMailMessage(row.copy(attachmentCount = 0u), "z".repeat(16 * 1024), "<b>Heading</b>" + "z".repeat(16 * 1024 - 14), false, emptyList())
        val encoded = HubWire.encode(HubResult(profile, message = message))
        assertTrue(encoded.size <= HubWire.MAX_BYTES)
        assertEquals(message, HubWire.decode(encoded).message)
    }
    @Test fun vaultChunkCrossesPrivateWireWithoutLossAndNeverExceedsBinderBudget() {
        val data = ByteArray(32768) { (it % 251).toByte() }
        val chunk = net.aptist.loft.core.generated.WpVaultChunk("record:0", "a".repeat(64), 0uL, 33554432uL, data, 32768uL)
        val encoded = HubWire.encode(HubResult(profile, vaultChunk = chunk))
        assertTrue(encoded.size < HubWire.MAX_BYTES)
        val decoded = HubWire.decode(encoded).vaultChunk!!
        assertArrayEquals(data, decoded.data)
        assertEquals(chunk.totalBytes, decoded.totalBytes)
        assertEquals(chunk.nextOffset, decoded.nextOffset)
        assertThrows(IOException::class.java) { HubWire.decode(encoded + byteArrayOf(0)) }
    }

    @Test fun vaultWriteAuthorityAndAppliedReceiptCrossThePrivateBoundary() {
        val account = net.aptist.loft.core.generated.WpAccount("https://wp.invalid", false, "owner", 7uL, 3600u, true)
        val saved = net.aptist.loft.core.generated.WpVaultSaved("b".repeat(32), "record:3", "a".repeat(64), true)
        val value = HubWire.decode(HubWire.encode(HubResult(profile.copy(wpAccount = account), vaultSaved = saved)))
        assertTrue(value.snapshot.wpAccount!!.vaultWriteEnabled)
        assertEquals(saved, value.vaultSaved)
        val readOnly = HubWire.decode(HubWire.encode(HubResult(profile.copy(wpAccount = account.copy(vaultWriteEnabled = false)))))
        assertFalse(readOnly.snapshot.wpAccount!!.vaultWriteEnabled)
    }

    @Test fun namedFoldersAndWindowCursorsRemainBoundedInPrivateWire() {
        val rows = List(20) { net.aptist.loft.core.generated.WpVaultFolder("folder:$it", "s".repeat(512), "文".repeat(341), "#123abc", true) }
        val page = net.aptist.loft.core.generated.WpVaultFolderPage("a".repeat(64), rows, 43uL, 20uL, "previous", "next", "record:7", false)
        val bytes = HubWire.encode(HubResult(profile, vaultFolders = page))
        assertTrue(bytes.size < HubWire.MAX_BYTES)
        assertEquals(page, HubWire.decode(bytes).vaultFolders)
        assertThrows(IOException::class.java) { HubWire.encode(HubResult(profile, vaultFolders = page.copy(folders = rows + rows.first()))) }
    }

    @Test fun protectedOfflineCacheAndTotpKeepTheirBoundsAndExpiry() {
        val cache = net.aptist.loft.core.generated.WpVaultCacheStatus(true, "b".repeat(64), 123uL, 100000uL, 67108864uL, false, 0uL, true)
        val totp = net.aptist.loft.core.generated.WpVaultTotp("12345678".toByteArray(), 30u, 1u)
        val encoded = HubWire.encode(HubResult(profile, vaultCache = cache, vaultTotp = totp))
        val decoded = HubWire.decode(encoded)
        assertEquals(cache, decoded.vaultCache)
        assertArrayEquals(totp.code, decoded.vaultTotp!!.code)
        assertEquals(1u, decoded.vaultTotp!!.remainingSeconds)
        val expired = totp.copy(remainingSeconds = 31u)
        assertThrows(IOException::class.java) { HubWire.decode(HubWire.encode(HubResult(profile, vaultTotp = expired))) }
        val malformed = totp.copy(code = "password".toByteArray())
        assertThrows(IOException::class.java) { HubWire.decode(HubWire.encode(HubResult(profile, vaultTotp = malformed))) }
    }

}
