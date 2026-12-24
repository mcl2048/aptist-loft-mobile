package net.aptist.loft.service

import net.aptist.loft.core.generated.HubMailAttachment
import net.aptist.loft.core.generated.HubMailMessage
import net.aptist.loft.core.generated.HubMailPage
import net.aptist.loft.core.generated.HubMailSummary
import net.aptist.loft.core.generated.HubSession
import net.aptist.loft.core.generated.HubSnapshot
import net.aptist.loft.core.generated.WpVaultPage
import net.aptist.loft.core.generated.WpVaultSummary
import net.aptist.loft.core.generated.WpVaultFolder
import net.aptist.loft.core.generated.WpVaultFolderPage
import net.aptist.loft.core.generated.WpVaultSaved
import net.aptist.loft.core.generated.WpVaultChunk
import net.aptist.loft.core.generated.WpAccount
import net.aptist.loft.core.generated.WpVaultCacheStatus
import net.aptist.loft.core.generated.WpVaultTotp
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.IOException
import java.nio.ByteBuffer
import net.aptist.loft.core.generated.MessageIndicator
import net.aptist.loft.core.generated.MailBodyChunk
import net.aptist.loft.core.generated.MailBodyDescriptor
import net.aptist.loft.core.generated.MailBodyKind

internal class HubResult(
    val snapshot: HubSnapshot,
    val browserUrl: String? = null,
    val page: HubMailPage? = null,
    val message: HubMailMessage? = null,
    val notesSyncEligible: Boolean = false,
    val vaultPage: WpVaultPage? = null,
    val vaultChunk: WpVaultChunk? = null,
    val vaultSaved: WpVaultSaved? = null,
    val vaultFolders: WpVaultFolderPage? = null,
    val vaultCache: WpVaultCacheStatus? = null,
    val vaultTotp: WpVaultTotp? = null,
    val mailBody: MailBodyDescriptor? = null,
    val mailChunk: MailBodyChunk? = null,
)

internal object HubWire {
    const val MAX_BYTES = 60 * 1024
    private const val MAX_TEXT = 16 * 1024

    internal fun encode(result: HubResult): ByteArray {
        val bytes = ByteArrayOutputStream()
        DataOutputStream(bytes).use { out ->
            out.writeByte(11)
            validate(result)
            out.writeInt(result.snapshot.messageIndicators.size)
            result.snapshot.messageIndicators.forEach {
                out.text(it.moduleId); out.text(it.scopeId); out.writeLong(it.revision.toLong())
                out.writeInt(it.pendingCount.toInt()); out.writeInt(it.newCount.toInt())
            }
            with(result.snapshot) {
                out.writeLong(generation.toLong())
                out.optional(origin); out.optional(issuer)
                out.writeBoolean(mailSupported); out.writeBoolean(transactionPending)
                out.writeBoolean(session != null)
                session?.let {
                    out.text(it.subject)
                    out.optional(it.email)
                    out.writeBoolean(it.mailAccess)
                    out.writeInt(it.expiresInSeconds.toInt())
                    out.writeBoolean(it.mailAvailable)
                    out.writeBoolean(it.durable)
                }
                out.writeBoolean(notesDiscoveryRequired)
                out.writeBoolean(wpAccount != null)
                wpAccount?.let {
                    out.text(it.baseUrl)
                    out.writeBoolean(it.trustUnverifiedCertificate)
                    out.optional(it.username)
                    out.writeLong(it.generation.toLong())
                    out.writeInt(it.expiresInSeconds.toInt())
                    out.writeBoolean(it.vaultWriteEnabled)
                }
            }
            out.writeBoolean(result.notesSyncEligible)
            out.optional(result.browserUrl)
            out.writeBoolean(result.page != null)
            result.page?.let { page ->
                out.text(page.folder); out.optional(page.cursor)
                out.writeInt(page.messages.size)
                page.messages.forEach { out.summary(it) }
            }
            out.writeBoolean(result.vaultPage != null)
            result.vaultPage?.let { page ->
                out.text(page.revision); out.writeLong(page.total.toLong()); out.optional(page.cursor)
                if (page.items.size > 20) throw IOException()
                out.writeInt(page.items.size)
                out.text(page.folder); out.writeLong(page.offset.toLong()); out.optional(page.previousCursor)
                page.items.forEach { row ->
                    out.text(row.id); out.text(row.title); out.text(row.itemType); out.text(row.updatedAt)
                    out.writeBoolean(row.hasTotp); out.writeBoolean(row.archived)
                }
            }
            out.writeBoolean(result.vaultChunk != null)
            result.vaultChunk?.let { chunk ->
                out.optional(chunk.id); out.text(chunk.revision); out.writeLong(chunk.offset.toLong()); out.writeLong(chunk.totalBytes.toLong())
                if (chunk.data.size > 32768) throw IOException()
                out.writeInt(chunk.data.size); out.write(chunk.data)
                out.writeBoolean(chunk.nextOffset != null); chunk.nextOffset?.let { out.writeLong(it.toLong()) }
            }
            out.writeBoolean(result.vaultFolders != null)
            result.vaultFolders?.let { page ->
                out.text(page.revision); out.writeLong(page.total.toLong()); out.writeLong(page.offset.toLong())
                out.optional(page.previousCursor); out.optional(page.cursor); out.optional(page.id); out.writeBoolean(page.unfiled)
                if (page.folders.size > 20) throw IOException()
                out.writeInt(page.folders.size)
                page.folders.forEach { folder ->
                    out.text(folder.key); out.optional(folder.sourceId); out.text(folder.name)
                    out.optional(folder.color); out.writeBoolean(folder.filterable)
                }
            }
            out.writeBoolean(result.vaultSaved != null)
            result.vaultSaved?.let { saved ->
                out.text(saved.operationId); out.text(saved.id); out.text(saved.revision); out.writeBoolean(saved.applied)
            }
            out.writeBoolean(result.message != null)
            result.message?.let { message ->
                out.summary(message.summary); out.text(message.text); out.writeBoolean(message.truncated)
                out.writeInt(message.attachments.size)
                message.attachments.forEach { out.text(it.id); out.text(it.filename); out.text(it.mime); out.writeInt(it.size.toInt()) }
                out.optional(message.html)
            }
            out.writeBoolean(result.vaultCache != null)
            result.vaultCache?.let {
                out.writeBoolean(it.available); out.optional(it.revision); out.writeLong(it.syncedAt.toLong())
                out.writeLong(it.recordCount.toLong()); out.writeLong(it.totalBytes.toLong()); out.writeBoolean(it.syncing)
                out.writeLong(it.downloadedBytes.toLong()); out.writeBoolean(it.offline)
            }
            out.writeBoolean(result.vaultTotp != null)
            result.vaultTotp?.let {
                if (it.code.size !in 6..10) throw IOException()
                out.writeInt(it.code.size); out.write(it.code); out.writeInt(it.period.toInt()); out.writeInt(it.remainingSeconds.toInt())
            }
            out.writeBoolean(result.mailBody != null)
            result.mailBody?.let {
                out.text(it.messageId); out.text(it.revision); out.text(it.kind.name)
                out.writeInt(it.totalBytes.toInt()); out.writeBoolean(it.sourceTruncated)
                out.writeLong(it.instanceId.toLong())
            }
            out.writeBoolean(result.mailChunk != null)
            result.mailChunk?.let {
                out.text(it.messageId); out.text(it.revision); out.writeInt(it.offset.toInt()); out.writeInt(it.totalBytes.toInt())
                out.writeInt(it.data.size); out.write(it.data); out.writeBoolean(it.nextOffset != null)
                it.nextOffset?.let { offset -> out.writeInt(offset.toInt()) }
                out.writeLong(it.instanceId.toLong())
            }
        }
        if (bytes.size() !in 1..MAX_BYTES) throw IOException()
        return bytes.toByteArray()
    }

    internal fun decode(bytes: ByteArray): HubResult {
        if (bytes.size !in 1..MAX_BYTES) throw IOException()
        val input = DataInputStream(ByteArrayInputStream(bytes))
        if (input.readUnsignedByte() != 11) throw IOException()
        val indicators = List(input.count(2)) {
            MessageIndicator(input.text(), input.text(), input.readLong().toULong(), input.readInt().toUInt(), input.readInt().toUInt())
        }
        val generation = input.readLong().toULong()
        val origin = input.optional(); val issuer = input.optional()
        val mailSupported = input.flag(); val transactionPending = input.flag()
        val session = if (input.flag()) {
            val subject = input.text()
            val email = input.optional()
            val mailAccess = input.flag()
            val remaining = input.readInt().toUInt()
            HubSession(subject, email, mailAccess, input.flag(), remaining, durable = input.flag())
        } else null
        val notesDiscoveryRequired = input.flag()
        val wpAccount = if (input.flag()) {
            WpAccount(input.text(), input.flag(), input.optional(), input.readLong().toULong(), input.readInt().toUInt(), input.flag())
        } else null
        val snapshot = HubSnapshot(
            generation = generation,
            origin = origin,
            issuer = issuer,
            mailSupported = mailSupported,
            notesDiscoveryRequired = notesDiscoveryRequired,
            transactionPending = transactionPending,
            session = session,
            wpAccount = wpAccount,
            messageIndicators = java.util.Collections.unmodifiableList(indicators),
        )
        val notesSyncEligible = input.flag()
        val browser = input.optional()
        val page = if (input.flag()) {
            val folder = input.text(); val cursor = input.optional()
            HubMailPage(folder, List(input.count(20)) { input.summary() }, cursor)
        } else null
        val vaultPage = if (input.flag()) {
            val revision = input.text(); val total = input.readLong().toULong(); val cursor = input.optional()
            val count = input.count(20)
            val folder = input.text(); val offset = input.readLong().toULong(); val previous = input.optional()
            WpVaultPage(revision, List(count) {
                WpVaultSummary(input.text(), input.text(), input.text(), input.text(), input.flag(), input.flag())
            }, total, cursor, folder, offset, previous)
        } else null
        val vaultChunk = if (input.flag()) {
            val id = input.optional(); val revision = input.text(); val offset = input.readLong().toULong(); val total = input.readLong().toULong()
            val data = ByteArray(input.count(minOf(32768, input.available() - 4)))
            input.readFully(data)
            val next = if (input.flag()) input.readLong().toULong() else null
            WpVaultChunk(id, revision, offset, total, data, next)
        } else null
        val vaultFolders = if (input.flag()) {
            val revision = input.text(); val total = input.readLong().toULong(); val offset = input.readLong().toULong()
            val previous = input.optional(); val cursor = input.optional(); val id = input.optional(); val unfiled = input.flag()
            val folders = List(input.count(20)) {
                WpVaultFolder(input.text(), input.optional(), input.text(), input.optional(), input.flag())
            }
            WpVaultFolderPage(revision, folders, total, offset, previous, cursor, id, unfiled)
        } else null
        val vaultSaved = if (input.flag()) WpVaultSaved(input.text(), input.text(), input.text(), input.flag()) else null
        val message = if (input.flag()) {
            val summary = input.summary(); val text = input.text(); val truncated = input.flag()
            val attachments = List(input.count(100)) {
                HubMailAttachment(input.text(), input.text(), input.text(), input.readInt().toUInt())
            }
            HubMailMessage(summary = summary, text = text, html = input.optional(), truncated = truncated, attachments = attachments)
        } else null
        val cache = if (input.flag()) WpVaultCacheStatus(input.flag(), input.optional(), input.readLong().toULong(),
            input.readLong().toULong(), input.readLong().toULong(), input.flag(), input.readLong().toULong(), input.flag()) else null
        val totp = if (input.flag()) {
            val length = input.count(10)
            if (length < 6) throw IOException()
            val code = ByteArray(length); input.readFully(code)
            if (code.any { it < 48 || it > 57 }) throw IOException()
            val period = input.readInt(); val remaining = input.readInt()
            if (period !in 15..300 || remaining !in 1..period) throw IOException()
            WpVaultTotp(code, period.toUInt(), remaining.toUInt())
        } else null
        val body = if (input.flag()) {
            val id = input.text(); val revision = input.text(); val name = input.text()
            val kind = MailBodyKind.entries.find { it.name == name } ?: throw IOException()
            MailBodyDescriptor(id, revision, kind, input.readInt().toUInt(), input.flag(), input.readLong().toULong())
        } else null
        val chunk = if (input.flag()) {
            val id = input.text(); val revision = input.text(); val offset = input.readInt().toUInt(); val total = input.readInt().toUInt()
            val data = ByteArray(input.count(minOf(32768, input.available())))
            try {
                input.readFully(data)
                MailBodyChunk(id, revision, offset, total, data, if (input.flag()) input.readInt().toUInt() else null,
                    input.readLong().toULong())
            } catch (failure: IOException) { data.fill(0); throw failure }
        } else null
        return try {
            if (input.available() != 0) throw IOException()
            HubResult(snapshot, browser, page, message, notesSyncEligible, vaultPage, vaultChunk, vaultSaved, vaultFolders,
                cache, totp, body, chunk).also(::validate)
        } catch (failure: IOException) { chunk?.data?.fill(0); throw failure }
    }

    private val digest = Regex("[a-f0-9]{64}")
    private fun validate(result: HubResult) {
        val indicators = result.snapshot.messageIndicators
        if (indicators.size > 2 || indicators.distinctBy { it.moduleId }.size != indicators.size || indicators.any {
                it.moduleId !in setOf("mail", "ping") || !digest.matches(it.scopeId) || it.revision == 0uL ||
                    it.pendingCount > 99u || it.newCount > 99u
            }) throw IOException()
        result.mailBody?.let {
            if (it.messageId.length !in 1..256 || !digest.matches(it.revision) || it.instanceId == 0uL || it.totalBytes > 2097152u || result.mailChunk != null ||
                (result.message != null && result.message.summary.id != it.messageId)) throw IOException()
        }
        result.mailChunk?.let {
            val end = it.offset.toLong() + it.data.size
            if (it.messageId.length !in 1..256 || !digest.matches(it.revision) || it.instanceId == 0uL || it.totalBytes > 2097152u ||
                it.data.size > 32768 || (it.data.isEmpty() && it.totalBytes != 0u) || end > it.totalBytes.toLong() ||
                it.nextOffset != end.toUInt().takeIf { offset -> offset < it.totalBytes }) throw IOException()
        }
    }

    private fun DataOutputStream.summary(row: HubMailSummary) {
        text(row.id); text(row.from); text(row.to); text(row.subject); text(row.receivedAt); writeBoolean(row.read)
        text(row.folder); writeInt(row.attachmentCount.toInt()); writeInt(row.size.toInt())
    }
    private fun DataInputStream.summary() = HubMailSummary(text(), text(), text(), text(), text(), flag(), text(), readInt().toUInt(), readInt().toUInt())
    private fun DataOutputStream.optional(value: String?) { writeBoolean(value != null); value?.let { text(it) } }
    private fun DataInputStream.optional(): String? = if (flag()) text() else null
    private fun DataOutputStream.text(value: String) {
        val utf8 = value.toByteArray(Charsets.UTF_8)
        try {
            if (utf8.size > MAX_TEXT) throw IOException()
            writeInt(utf8.size); write(utf8)
        } finally { utf8.fill(0) }
    }
    private fun DataInputStream.text(): String {
        val size = count(minOf(MAX_TEXT, available() - Int.SIZE_BYTES))
        val bytes = ByteArray(size)
        try {
            readFully(bytes)
            return Charsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(bytes)).toString()
        } finally { bytes.fill(0) }
    }
    private fun DataInputStream.count(max: Int): Int = readInt().also { if (it !in 0..max) throw IOException() }
    private fun DataInputStream.flag(): Boolean = when (readUnsignedByte()) {
        0 -> false
        1 -> true
        else -> throw IOException()
    }
}
