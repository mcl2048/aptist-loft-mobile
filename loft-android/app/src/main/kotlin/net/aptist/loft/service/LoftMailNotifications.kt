package net.aptist.loft.service

import android.Manifest
import android.app.Notification
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import net.aptist.loft.MainActivity
import net.aptist.loft.BuildConfig
import net.aptist.loft.core.generated.AppCore
import net.aptist.loft.core.generated.MessageIndicator
import net.aptist.loft.R
import net.aptist.loft.foundation.*

enum class MailPlatformSubmission { NOT_ATTEMPTED, SETTINGS_DENIED, SUBMITTED, UNAVAILABLE }
data class MailDeliveryReceipt(val admission: MailEventOffer, val platform: MailPlatformSubmission)

/** Inert until a real Rust authority/provider adapter is supplied by a product. */
internal class LoftMailNotifications(private val app: Context, private val labels: () -> Context,
    authority: MailEventAuthority = DenyAllMailEvents) {
    private val gate = MailNotificationGate(authority)

    private val posts = DiscoveryPosts()
    private var initialized = false
    private val shown = mutableMapOf<String, Pair<String, ULong>>()

    @Synchronized fun reconcile(core: AppCore, discovery: MessageIndicator? = null) {
        if (initialized && shown.isEmpty() && discovery == null) return
        val current = runCatching { core.hubSnapshot() }.getOrNull() ?: return revoke()
        val manager = app.getSystemService(NotificationManager::class.java)
        val access = LoftNotificationChannels.access(app)
        for (module in listOf("mail", "ping")) {
            val ping = module == "ping"
            val id = if (ping) LoftNotificationChannels.PING_NOTIFICATION else LoftNotificationChannels.MAIL_NOTIFICATION
            val item = current.messageIndicators.singleOrNull { it.moduleId == module && it.pendingCount > 0u }
            val visible = if (ping) access.ping else access.mail
            if (item == null || visible !in setOf(NotificationAccessStatus.ALLOWED, NotificationAccessStatus.CHANNEL_QUIET)) {
                if (shown.remove(module) != null || !initialized) manager.cancel(id)
                continue
            }
            val identity = item.scopeId to item.revision
            if (shown[module]?.first != item.scopeId) {
                if (shown.remove(module) != null || !initialized) manager.cancel(id)
            }
            if (discovery == null || discovery.moduleId != module || discovery.scopeId != item.scopeId ||
                discovery.revision != item.revision || !posts.admit(module, item.scopeId, item.revision, discovery.newCount)) continue
            val channel = if (ping) LoftNotificationChannels.PING_CHANNEL else LoftNotificationChannels.MAIL_CHANNEL
            val action = if (ping) LoftNotificationChannels.OPEN_PING else LoftNotificationChannels.OPEN_MAIL
            val open = PendingIntent.getActivity(app, id, Intent(app, MainActivity::class.java).setAction(action)
                .addFlags(Intent.FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_SINGLE_TOP),
                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
            val localized = labels()
            val ttl = current.wpAccount?.takeIf { it.username != null }?.expiresInSeconds ?: current.session?.expiresInSeconds ?: 0u
            if (ttl == 0u) continue
            val notification = Notification.Builder(app, channel)
                .setSmallIcon(if (ping) R.drawable.ic_ping else R.drawable.ic_mail)
                .setContentTitle(localized.getString(if (ping) R.string.ping_notification_title else R.string.mail_notification_title))
                .setContentText(localized.getString(if (ping) R.string.ping_notification_body else R.string.mail_notification_body))
                .setCategory(if (ping) Notification.CATEGORY_MESSAGE else Notification.CATEGORY_EMAIL)
                .setVisibility(Notification.VISIBILITY_PRIVATE).setTimeoutAfter(ttl.toLong() * 1000)
                .setContentIntent(open).setAutoCancel(false).setOnlyAlertOnce(true).build()
            if (Build.VERSION.SDK_INT < 33 || app.checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) == PackageManager.PERMISSION_GRANTED) {
                manager.notify(id, notification)
                shown[module] = identity
            }
        }
        initialized = true
    }

    @Synchronized fun receive(raw: ByteArray): MailDeliveryReceipt {
        val nowMillis = System.currentTimeMillis()
        val admission = gate.offer(raw, nowMillis)
        if (admission != MailEventOffer.ACCEPTED) return MailDeliveryReceipt(admission, MailPlatformSubmission.NOT_ATTEMPTED)
        val access = LoftNotificationChannels.access(app).mail
        if (access != NotificationAccessStatus.ALLOWED && access != NotificationAccessStatus.CHANNEL_QUIET) {
            revoke()
            return MailDeliveryReceipt(admission, MailPlatformSubmission.SETTINGS_DENIED)
        }
        val summaries = gate.drain(nowMillis)
        val summary = summaries.singleOrNull()
        if (summary == null || summary.scope.productId != BuildConfig.PRODUCT_ID) {
            revoke()
            return MailDeliveryReceipt(MailEventOffer.DENIED, MailPlatformSubmission.NOT_ATTEMPTED)
        }
        if (Build.VERSION.SDK_INT >= 33 && app.checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
            revoke()
            return MailDeliveryReceipt(admission, MailPlatformSubmission.SETTINGS_DENIED)
        }
        return try {
            val localized = labels()
            LoftNotificationChannels.ensure(localized)
            val open = PendingIntent.getActivity(app, 2, Intent(app, MainActivity::class.java)
                .setAction(LoftNotificationChannels.OPEN_MAIL)
                .addFlags(Intent.FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_SINGLE_TOP),
                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
            val public = Notification.Builder(app, LoftNotificationChannels.MAIL_CHANNEL).setSmallIcon(R.drawable.ic_mail)
                .setContentTitle(localized.getString(R.string.mail_notification_title)).setContentText(localized.getString(R.string.mail_notification_body)).build()
            val notification = Notification.Builder(app, LoftNotificationChannels.MAIL_CHANNEL).setSmallIcon(R.drawable.ic_mail)
                .setContentTitle(localized.getString(R.string.mail_notification_title)).setContentText(localized.getString(R.string.mail_notification_body))
                .setPublicVersion(public).setVisibility(Notification.VISIBILITY_PRIVATE).setCategory(Notification.CATEGORY_EMAIL)
                .setNumber(summary.countHint).setContentIntent(open).setAutoCancel(true).setOnlyAlertOnce(true).build()
            app.getSystemService(NotificationManager::class.java).notify(LoftNotificationChannels.MAIL_NOTIFICATION, notification)
            // notify() confirms platform submission. Visibility/provider delivery
            // have separate receipts and are not inferred here.
            MailDeliveryReceipt(admission, MailPlatformSubmission.SUBMITTED)
        } catch (_: Exception) { revoke(); MailDeliveryReceipt(admission, MailPlatformSubmission.UNAVAILABLE) }
    }

    @Synchronized fun revoke() {
        gate.revoke()
        shown.clear()
        runCatching { app.getSystemService(NotificationManager::class.java).cancel(LoftNotificationChannels.PING_NOTIFICATION) }
        runCatching { app.getSystemService(NotificationManager::class.java).cancel(LoftNotificationChannels.MAIL_NOTIFICATION) }
    }
}
