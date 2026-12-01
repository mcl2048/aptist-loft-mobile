package net.aptist.loft.service

import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.ServiceConnection
import android.os.Binder
import android.os.IBinder
import android.os.Process
import androidx.work.BackoffPolicy
import androidx.work.Constraints
import androidx.work.CoroutineWorker
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.NetworkType
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.withTimeoutOrNull
import net.aptist.loft.ipc.ILoftControl
import net.aptist.loft.ipc.ILoftHubEvents
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicLong

internal object AssistantConfigSchedule {
    private const val PERIODIC = "assistant-config-periodic-v1"
    private val constraints = Constraints.Builder().setRequiredNetworkType(NetworkType.CONNECTED)
        .setRequiresBatteryNotLow(true).build()

    fun configure(context: Context, eligible: Boolean) {
        val manager = WorkManager.getInstance(context)
        if (eligible) {
            val request = PeriodicWorkRequestBuilder<AssistantConfigWorker>(60, TimeUnit.MINUTES, 15, TimeUnit.MINUTES)
                .setConstraints(constraints)
                .setBackoffCriteria(BackoffPolicy.EXPONENTIAL, 30, TimeUnit.SECONDS)
                .build()
            manager.enqueueUniquePeriodicWork(PERIODIC, ExistingPeriodicWorkPolicy.KEEP, request)
        } else {
            manager.cancelUniqueWork(PERIODIC)
        }
    }


}

class AssistantConfigWorker(context: Context, parameters: WorkerParameters) : CoroutineWorker(context, parameters) {
    override suspend fun doWork(): Result {
        val requestId = ids.incrementAndGet()
        val pending = CompletableDeferred<String>()
        var control: ILoftControl? = null
        var refreshing = false
        val callback = object : ILoftHubEvents.Stub() {
            override fun onResult(id: Long, code: String, payload: ByteArray) {
                try {
                    if (Binder.getCallingUid() != Process.myUid() || id != requestId || payload.size > 16384) return
                    if (code != "ok") { pending.complete(code); return }
                    val value = org.json.JSONObject(payload.toString(Charsets.UTF_8))
                    if (!refreshing && value.optBoolean("configured") && value.optBoolean("refresh_due")) {
                        refreshing = true
                        runCatching { control?.executeWorkspace(requestId, "{\"action\":\"refresh\"}", null, null, this) }
                            .onFailure { pending.complete("unavailable") }
                    } else pending.complete("ok")
                } catch (_: Exception) { pending.complete("invalid_response") }
                finally { payload.fill(0) }
            }
        }
        val connection = object : ServiceConnection {
            override fun onServiceConnected(name: ComponentName, service: IBinder) {
                control = ILoftControl.Stub.asInterface(service)
                runCatching { control?.executeWorkspace(requestId, "{\"action\":\"status\"}", null, null, callback) }
                    .onFailure { pending.complete("unavailable") }
            }
            override fun onServiceDisconnected(name: ComponentName) { pending.complete("unavailable") }
            override fun onBindingDied(name: ComponentName) { pending.complete("unavailable") }
            override fun onNullBinding(name: ComponentName) { pending.complete("unavailable") }
        }
        val bound = applicationContext.bindService(Intent(applicationContext, LoftCoreService::class.java),
            connection, Context.BIND_AUTO_CREATE)
        val outcome = if (bound) try {
            withTimeoutOrNull(85_000) { pending.await() }
        } finally {
            runCatching { control?.cancelWorkspace(requestId) }
            applicationContext.unbindService(connection)
        } else null
        if (outcome in setOf("not_signed_in", "access_denied")) AssistantConfigSchedule.configure(applicationContext, false)
        if (outcome in setOf("ok", "not_signed_in", "session_expired", "access_denied", "no_server", "invalid_request")) {
            return Result.success()
        }
        return if (runAttemptCount < 2) Result.retry() else Result.success()
    }

    private companion object { val ids = AtomicLong() }
}
