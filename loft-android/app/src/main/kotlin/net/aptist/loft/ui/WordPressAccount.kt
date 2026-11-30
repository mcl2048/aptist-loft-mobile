package net.aptist.loft.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.DialogProperties
import androidx.compose.ui.window.SecureFlagPolicy
import net.aptist.loft.R

@Composable
internal fun WordPressAccount(state: LoftUiState, model: LoftViewModel) {
    val account = state.hub?.wpAccount
    var base by remember { mutableStateOf(account?.baseUrl.orEmpty()) }
    var trustUnverified by remember { mutableStateOf(account?.trustUnverifiedCertificate == true) }
    var username by remember { mutableStateOf("") }
    var password by remember { mutableStateOf("") }
    var token by remember { mutableStateOf("") }
    var logoutSubmitted by remember { mutableStateOf(false) }
    val enabled = state.canChangeConfiguration && !state.hubBusy && state.pendingRequest == null
    val credentialsReady = base.isNotBlank() && token.isNotBlank() && username.isNotBlank() && password.isNotEmpty()
    val signedInAs = account?.username

    LaunchedEffect(account?.baseUrl, account?.trustUnverifiedCertificate) {
        if (account != null) {
            base = account.baseUrl
            trustUnverified = account.trustUnverifiedCertificate
        }
    }
    LaunchedEffect(signedInAs) {
        if (signedInAs != null) {
            password = ""
            token = ""
        }
    }
    LaunchedEffect(state.wpPvsRequired, credentialsReady) {
        if (state.wpPvsRequired && !credentialsReady && signedInAs == null) model.cancelWordPressLogin()
    }

    HorizontalDivider(color = LocalLoftColors.current.divider)
    Text(stringResource(R.string.wp_login_title), style = MaterialTheme.typography.titleMedium)
    if (signedInAs != null) {
        Text(signedInAs, style = MaterialTheme.typography.bodyLarge)
        Text(account.baseUrl, style = MaterialTheme.typography.bodySmall)
        LinkButton(onClick = { logoutSubmitted = true; model.logoutWordPress() }, enabled = enabled) {
            Text(stringResource(R.string.hub_sign_out))
        }
    } else {
        val editable = enabled && !state.wpPvsRequired
        WordPressField(base, { base = it.take(1024) }, R.string.wp_site_url, editable, KeyboardType.Uri)
        WordPressField(token, { token = it.take(1024) }, R.string.wp_api_token, editable, KeyboardType.Password)
        WordPressField(username, { username = it.take(256) }, R.string.wp_username, editable)
        WordPressField(password, { password = it.take(1024) }, R.string.wp_password, editable, KeyboardType.Password)
        Row(
            Modifier.fillMaxWidth().heightIn(min = 48.dp).toggleable(
                value = trustUnverified, enabled = editable, role = Role.Switch,
                onValueChange = { trustUnverified = it },
            ),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text(stringResource(R.string.wp_trust_certificate), modifier = Modifier.weight(1f))
            Switch(checked = trustUnverified, onCheckedChange = null, enabled = editable)
        }
        if (trustUnverified) Text(stringResource(R.string.wp_certificate_help), style = MaterialTheme.typography.bodySmall)
        PrimaryButton(R.string.hub_sign_in, {
            logoutSubmitted = false
            model.signInWordPress(base, trustUnverified, token.trim(), username.trim(), password)
        }, editable && credentialsReady)
        if (state.wpPvsRequired && credentialsReady) {
            WordPressPvsDialog(
                busy = state.hubBusy,
                status = state.wpLoginStatus,
                onCancel = model::cancelWordPressLogin,
                onVerify = { code ->
                    model.signInWordPress(base, trustUnverified, token.trim(), username.trim(), password, code)
                },
            )
        } else if (state.wpLoginStatus != null || state.hubBusy && !logoutSubmitted) {
            HubStatus(state.copy(hubStatus = state.wpLoginStatus))
        }
    }
    if (logoutSubmitted) HubStatus(state)
}

@Composable
internal fun WordPressPvsDialog(busy: Boolean, status: String?, onCancel: () -> Unit, onVerify: (String) -> Unit) {
    var code by remember { mutableStateOf("") }
    val focus = remember { FocusRequester() }
    LaunchedEffect(Unit) { focus.requestFocus() }
    val rejected = status == "wp_mfa_invalid"
    LaunchedEffect(rejected) { if (rejected) code = "" }
    AlertDialog(
        onDismissRequest = onCancel,
        properties = DialogProperties(securePolicy = SecureFlagPolicy.SecureOn),
        title = { Text(stringResource(R.string.wp_pvs_title)) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                Text(stringResource(R.string.wp_mfa_required))
                WordPressField(code, { code = it.take(128) }, R.string.wp_mfa, !busy,
                    KeyboardType.Password, Modifier.focusRequester(focus))
                when {
                    busy -> Text(stringResource(R.string.hub_working))
                    rejected -> Text(stringResource(R.string.wp_mfa_invalid),
                        color = MaterialTheme.colorScheme.error,
                        modifier = Modifier.semantics { liveRegion = LiveRegionMode.Polite })
                    status != null && status != "wp_mfa" -> HubStatus(LoftUiState(hubStatus = status))
                }
            }
        },
        confirmButton = {
            Button(onClick = { onVerify(code.trim()) }, enabled = !busy && code.isNotBlank()) {
                Text(stringResource(R.string.confirm))
            }
        },
        dismissButton = { TextButton(onClick = onCancel) { Text(stringResource(R.string.cancel)) } },
    )
}

@Composable
private fun WordPressField(value: String, onChange: (String) -> Unit, label: Int, enabled: Boolean,
    type: KeyboardType = KeyboardType.Text, modifier: Modifier = Modifier) {
    OutlinedTextField(
        value = value, onValueChange = onChange, label = { Text(stringResource(label)) },
        modifier = modifier.fillMaxWidth(), singleLine = true, enabled = enabled,
        keyboardOptions = KeyboardOptions(autoCorrectEnabled = false, keyboardType = type),
        visualTransformation = if (type == KeyboardType.Password) PasswordVisualTransformation()
            else VisualTransformation.None,
    )
}
