package net.aptist.loft.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedCard
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.produceState
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.repeatOnLifecycle
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext
import net.aptist.loft.R
import net.aptist.loft.core.generated.WpVaultTotp

@Composable
internal fun MyVaultCacheInfo(state: MyVaultDisplay, locale: String) {
    if (state.offline) Text(stringResource(R.string.my_vault_offline), style = MaterialTheme.typography.labelMedium)
    state.cache?.takeIf { it.available }?.let { cache ->
        val date = myVaultDate(cache.syncedAt.toString(), locale) ?: "—"
        Text(stringResource(R.string.my_vault_cache_info, date, cache.recordCount.toString()),
            style = MaterialTheme.typography.bodySmall, color = LocalLoftColors.current.secondaryText)
    }
    if (state.syncBusy) {
        LinearProgressIndicator(Modifier.fillMaxWidth())
        Text(stringResource(R.string.my_vault_syncing), style = MaterialTheme.typography.bodySmall)
    }
    if (state.syncProblem != null) Text(stringResource(if (state.cache?.available == true) R.string.my_vault_sync_failed else R.string.my_vault_sync_no_cache),
        style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error)
}

/** Codes exist only while this record is visible in the protected foreground page. */
@Composable
internal fun MyVaultTotp(document: MyVaultDocument, specification: MyVaultDocument.Span, model: MyVaultPresentation) {
    val lifecycle = LocalLifecycleOwner.current.lifecycle
    val raw by produceState<String?>(null, document, specification) {
        value = withContext(Dispatchers.Default) { runCatching { document.rawValue(specification, 4096) }.getOrNull() }
    }
    var revealed by remember(document) { mutableStateOf(true) }
    var code by remember(document) { mutableStateOf<WpVaultTotp?>(null) }
    var unavailable by remember(document) { mutableStateOf(false) }
    var expiresAt by remember(document) { mutableLongStateOf(0L) }
    var tick by remember(document) { mutableLongStateOf(System.currentTimeMillis()) }
    DisposableEffect(model, document) {
        onDispose { model.cancelTotp(); code?.code?.fill(0); code = null }
    }
    LaunchedEffect(model, document, raw, revealed, lifecycle) {
        lifecycle.repeatOnLifecycle(Lifecycle.State.STARTED) {
            var admitted = true
            unavailable = false
            try {
                if (revealed) while (true) {
                    tick = System.currentTimeMillis()
                    if (tick >= expiresAt || code?.let { tick < expiresAt - it.period.toLong() * 1000L } == true) {
                        code?.code?.fill(0); code = null
                    }
                    val now = tick / 1000
                    // The countdown is local; one native calculation per validity window.
                    if (code == null && !unavailable) model.generateTotp(raw, now) { value ->
                        val deadline = value?.let { myVaultTotpValidUntil(now, it.remainingSeconds, System.currentTimeMillis()) }
                        if (!admitted || deadline == null) value?.code?.fill(0)
                        if (admitted) {
                            code?.code?.fill(0)
                            code = value.takeIf { deadline != null }
                            expiresAt = deadline ?: 0L
                            unavailable = value == null
                        }
                    }
                    delay(1000)
                }
            } finally {
                admitted = false
                model.cancelTotp()
                code?.code?.fill(0); code = null
            }
        }
    }
    OutlinedCard(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            MyVaultHeading(R.string.my_vault_totp_code)
            if (revealed) {
                val current = code
                if (current != null) {
                    val description = stringResource(R.string.my_vault_totp_code)
                    val text = current.code.toString(Charsets.UTF_8)
                    Text(text, style = MaterialTheme.typography.headlineMedium,
                        modifier = Modifier.semantics { contentDescription = description + ": " + text })
                    Text(stringResource(R.string.my_vault_totp_remaining, ((expiresAt - tick + 999L) / 1000L).coerceAtLeast(0L).toInt()),
                        style = MaterialTheme.typography.bodySmall)
                    Row {
                        CopyVaultValue(text)
                        TextButton(onClick = { revealed = false }) { Text(stringResource(R.string.my_vault_hide)) }
                    }
                } else {
                    Text(stringResource(if (unavailable) R.string.my_vault_totp_unavailable else R.string.my_vault_totp_loading))
                    TextButton(onClick = { revealed = false }) { Text(stringResource(R.string.my_vault_hide)) }
                }
            } else TextButton(onClick = { unavailable = false; revealed = true }) { Text(stringResource(R.string.my_vault_reveal)) }
        }
    }
}

/** Never display a receipt that waited past its code window on a busy worker. */
internal fun myVaultTotpValidUntil(generatedSeconds: Long, remaining: UInt, nowMillis: Long): Long? = runCatching {
    if (generatedSeconds < 0 || remaining !in 1u..120u) return null
    val start = Math.multiplyExact(generatedSeconds, 1000L)
    val end = Math.addExact(start, remaining.toLong() * 1000L)
    end.takeIf { nowMillis in start until end }
}.getOrNull()
