package net.aptist.loft.ui

import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import net.aptist.loft.R

@Composable
internal fun WordPressAccount(state: LoftUiState, model: LoftViewModel) {
    val account = state.hub?.wpAccount
    var base by remember { mutableStateOf("") }
    var pin by remember { mutableStateOf("") }
    var username by remember { mutableStateOf("") }
    var password by remember { mutableStateOf("") }
    var token by remember { mutableStateOf("") }
    var mfa by remember { mutableStateOf("") }
    var submitted by remember { mutableStateOf(false) }
    val enabled = state.canChangeConfiguration && !state.hubBusy && state.pendingRequest == null

    LaunchedEffect(account?.baseUrl, account?.certificatePin) {
        if (account != null) {
            base = account.baseUrl
            pin = account.certificatePin.orEmpty()
        }
    }
    LaunchedEffect(state.hubBusy, account?.username, state.hubStatus) {
        if (account?.username != null || (submitted && !state.hubBusy && state.hubStatus != "wp_mfa")) {
            password = ""
            token = ""
            mfa = ""
        }
    }

    HorizontalDivider(color = LocalLoftColors.current.divider)
    Text(stringResource(R.string.wp_login_title), style = MaterialTheme.typography.titleMedium)
    val signedInAs = account?.username
    if (signedInAs != null) {
        Text(signedInAs, style = MaterialTheme.typography.bodyLarge)
        Text(account.baseUrl, style = MaterialTheme.typography.bodySmall)
        LinkButton(onClick = { submitted = true; model.logoutWordPress() }, enabled = enabled) {
            Text(stringResource(R.string.hub_sign_out))
        }
    } else {
        WordPressField(base, { base = it.take(1024) }, R.string.wp_site_url, enabled, KeyboardType.Uri)
        WordPressField(token, { token = it.take(1024) }, R.string.wp_api_token, enabled, KeyboardType.Password)
        WordPressField(username, { username = it.take(256) }, R.string.wp_username, enabled)
        WordPressField(password, { password = it.take(1024) }, R.string.wp_password, enabled, KeyboardType.Password)
        if (state.hubStatus == "wp_mfa") {
            WordPressField(mfa, { mfa = it.take(128) }, R.string.wp_mfa, enabled, KeyboardType.Password)
        }
        WordPressField(pin, { pin = it.take(95) }, R.string.wp_certificate_pin, enabled)
        Text(stringResource(R.string.wp_certificate_help), style = MaterialTheme.typography.bodySmall)
        PrimaryButton(R.string.hub_sign_in, {
            submitted = true
            model.signInWordPress(base, pin, token.trim(), username.trim(), password, mfa.trim())
        }, enabled && base.isNotBlank() && token.isNotBlank() && username.isNotBlank() && password.isNotEmpty() &&
            (state.hubStatus != "wp_mfa" || mfa.isNotBlank()))
    }
    if (submitted) HubStatus(state)
}

@Composable
private fun WordPressField(value: String, onChange: (String) -> Unit, label: Int, enabled: Boolean,
    type: KeyboardType = KeyboardType.Text) {
    OutlinedTextField(
        value = value, onValueChange = onChange, label = { Text(stringResource(label)) },
        modifier = Modifier.fillMaxWidth(), singleLine = true, enabled = enabled,
        keyboardOptions = KeyboardOptions(autoCorrectEnabled = false, keyboardType = type),
        visualTransformation = if (type == KeyboardType.Password) PasswordVisualTransformation()
            else androidx.compose.ui.text.input.VisualTransformation.None,
    )
}
