package net.aptist.loft.ui.workspace

import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.DialogProperties
import androidx.compose.ui.window.SecureFlagPolicy
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import net.aptist.loft.R

/** Native Compose only. Content is transient and cleared whenever this page stops. */
@Composable
internal fun WorkspaceScreen(model: WorkspacePresentation, assistant: Boolean, modifier: Modifier = Modifier) {
    val state by model.ui.collectAsState()
    val context = LocalContext.current
    val lifecycle = LocalLifecycleOwner.current
    DisposableEffect(model, assistant, lifecycle) {
        val observer = LifecycleEventObserver { _, event ->
            when (event) {
                Lifecycle.Event.ON_START -> model.show(assistant)
                Lifecycle.Event.ON_STOP -> model.hide()
                else -> Unit
            }
        }
        lifecycle.lifecycle.addObserver(observer)
        onDispose { lifecycle.lifecycle.removeObserver(observer); model.hide(discardPicker = true) }
    }
    var clearDialog by remember { mutableStateOf(false) }
    var saveTarget by remember { mutableStateOf<Triple<Long, Boolean, Long>?>(null) }
    var pickTicket by remember { mutableStateOf(0L) }
    val picker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (model.finishPicker(pickTicket)) {
            if (uri != null) model.chooseAttachment(context, uri) else model.resumeAfterPicker()
        }
    }
    val saver = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("application/octet-stream")) { uri ->
        val target = saveTarget
        saveTarget = null
        if (target != null && model.finishPicker(target.third)) {
            if (uri != null) model.save(context, uri, target.first, target.second) else model.resumeAfterPicker()
        }
    }
    BackHandler(enabled = !assistant && state.partner != null) { model.backContacts() }
    Column(modifier.fillMaxSize().imePadding()) {
        WorkspaceHeader(state, model, onClear = { clearDialog = true })
        if (!state.signedIn) {
            Column(Modifier.padding(24.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                Text(stringResource(R.string.workspace_sign_in), style = MaterialTheme.typography.bodyLarge)
                Text(stringResource(R.string.workspace_account_hint), style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        } else {
            if (state.busy) LinearProgressIndicator(Modifier.fillMaxWidth().height(2.dp)) else Spacer(Modifier.height(2.dp))
            state.problem?.let { code ->
                Text(stringResource(workspaceProblem(code)), Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 8.dp)
                    .semantics { liveRegion = LiveRegionMode.Polite }, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall)
            }
            if (state.saved) Text(stringResource(R.string.workspace_saved), Modifier.padding(horizontal = 16.dp, vertical = 6.dp), style = MaterialTheme.typography.bodySmall)
            if (!assistant && state.partner == null) {
                ContactDirectory(state, model, Modifier.weight(1f))
            } else {
                if (assistant) {
                    AssistantConversation(state, Modifier.weight(1f)) { id ->
                        saveTarget = Triple(id, true, model.beginPicker())
                        saver.launch("assistant-image.png")
                    }
                } else {
                    PingConversation(state, model, Modifier.weight(1f)) { file ->
                        saveTarget = Triple(file.id, false, model.beginPicker())
                        saver.launch(file.name)
                    }
                }
                Composer(state, model, onPick = { pickTicket = model.beginPicker(); picker.launch(if (assistant) arrayOf("image/png", "image/jpeg", "image/webp", "application/pdf") else arrayOf("*/*")) },
                    onSend = { model.submit(context) })
            }
        }
    }
    if (clearDialog) AlertDialog(onDismissRequest = { clearDialog = false },
        title = { Text(stringResource(R.string.workspace_clear_title)) }, text = { Text(stringResource(R.string.workspace_clear_body)) },
        confirmButton = { TextButton(onClick = { clearDialog = false; model.clearConversation() }) { Text(stringResource(R.string.workspace_clear)) } },
        dismissButton = { TextButton(onClick = { clearDialog = false }) { Text(stringResource(R.string.workspace_cancel)) } },
        properties = DialogProperties(securePolicy = SecureFlagPolicy.SecureOn))
}

@Composable
private fun WorkspaceHeader(state: WorkspaceUiState, model: WorkspacePresentation, onClear: () -> Unit) {
    Row(Modifier.fillMaxWidth().padding(start = 16.dp, end = 8.dp, top = 12.dp, bottom = 12.dp), verticalAlignment = Alignment.CenterVertically) {
        if (!state.assistant && state.partner != null) IconButton(onClick = model::backContacts) {
            Icon(painterResource(R.drawable.ic_arrow_back), stringResource(R.string.workspace_back))
        }
        Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
            Text(state.partner?.name.takeIf { !state.assistant } ?: stringResource(if (state.assistant) R.string.workspace_assistant else R.string.workspace_ping),
                style = MaterialTheme.typography.headlineSmall, maxLines = 2, overflow = TextOverflow.Ellipsis, modifier = Modifier.semantics { heading() })
            if (state.assistant && state.model.isNotBlank()) Text(state.model, style = MaterialTheme.typography.labelMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant, maxLines = 1, overflow = TextOverflow.Ellipsis)
        }
        if (state.assistant && state.messages.isNotEmpty()) IconButton(onClick = onClear, enabled = !state.busy) {
            Icon(painterResource(R.drawable.ic_notes_delete), stringResource(R.string.workspace_clear))
        }
        IconButton(onClick = { if (!state.assistant && state.partner != null) model.loadMessages() else model.refresh() }, enabled = state.signedIn && !state.busy) {
            Icon(painterResource(R.drawable.ic_refresh), stringResource(R.string.workspace_refresh))
        }
    }
    HorizontalDivider()
}

@Composable
private fun AssistantConversation(state: WorkspaceUiState, modifier: Modifier, saveImage: (Long) -> Unit) {
    val scroll = rememberLazyListState()
    val last = state.messages.lastOrNull()
    LaunchedEffect(last?.id, last?.parts?.size, last?.parts?.lastOrNull()?.length) {
        val info = scroll.layoutInfo
        if (info.totalItemsCount > 0 && (info.visibleItemsInfo.lastOrNull()?.index ?: 0) >= info.totalItemsCount - 3) scroll.scrollToItem(info.totalItemsCount - 1)
    }
    LazyColumn(modifier.fillMaxWidth(), state = scroll, verticalArrangement = Arrangement.spacedBy(6.dp)) {
        if (state.messages.isEmpty()) item {
            Column(Modifier.fillMaxWidth().padding(horizontal = 24.dp, vertical = 36.dp), verticalArrangement = Arrangement.spacedBy(14.dp)) {
                Box(Modifier.size(42.dp).background(MaterialTheme.colorScheme.primaryContainer, CircleShape), contentAlignment = Alignment.Center) {
                    Icon(painterResource(R.drawable.ic_loft), null, Modifier.size(24.dp), tint = MaterialTheme.colorScheme.onPrimaryContainer)
                }
                Text(stringResource(R.string.workspace_greeting), style = MaterialTheme.typography.headlineMedium)
                Text(stringResource(if (state.configured) R.string.workspace_assistant_ready else R.string.workspace_assistant_setup),
                    style = MaterialTheme.typography.bodyLarge, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        }
        state.messages.forEach { message ->
            item(key = "heading-${message.id}") {
                Row(Modifier.fillMaxWidth().padding(start = 20.dp, end = 20.dp, top = 18.dp, bottom = 4.dp),
                    horizontalArrangement = if (message.role == "user") Arrangement.End else Arrangement.Start) {
                    Text(stringResource(if (message.role == "user") R.string.workspace_you else R.string.workspace_assistant),
                        style = MaterialTheme.typography.labelLarge, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
            }
            // Native text slices become separate lazy items. A long answer remains
            // complete without asking Compose to lay out a multi-megabyte Text.
            message.parts.filterNot { message.hasImage && it == "Image" }.forEachIndexed { index, part ->
                item(key = "text-${message.id}-$index") {
                    Row(Modifier.fillMaxWidth().padding(horizontal = 16.dp), horizontalArrangement = if (message.role == "user") Arrangement.End else Arrangement.Start) {
                        Surface(shape = RoundedCornerShape(18.dp), color = if (message.role == "user") MaterialTheme.colorScheme.surfaceContainerHigh else MaterialTheme.colorScheme.surface,
                            modifier = Modifier.widthIn(max = 760.dp)) {
                            SelectionContainer { Text(part, Modifier.padding(horizontal = 12.dp, vertical = 8.dp), style = MaterialTheme.typography.bodyLarge) }
                        }
                    }
                }
            }
            message.image?.let { image -> item(key = "image-${message.id}") {
                Image(image, stringResource(R.string.workspace_generated_image), Modifier.fillMaxWidth().heightIn(max = 420.dp).padding(16.dp), contentScale = ContentScale.Fit)
            } }
            if (message.hasImage) item(key = "save-${message.id}") {
                TextButton(onClick = { saveImage(message.id) }, modifier = Modifier.padding(horizontal = 16.dp), enabled = !state.busy) {
                    Text(stringResource(R.string.workspace_save_image))
                }
            }
            if (!message.complete && !state.streaming) item(key = "incomplete-${message.id}") {
                Text(stringResource(R.string.workspace_incomplete), Modifier.padding(horizontal = 28.dp, vertical = 6.dp), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error)
            }
        }
        item { Spacer(Modifier.height(16.dp)) }
    }
}

@Composable
private fun ContactDirectory(state: WorkspaceUiState, model: WorkspacePresentation, modifier: Modifier) {
    var query by remember { mutableStateOf("") }
    Column(modifier.fillMaxWidth()) {
        Row(Modifier.fillMaxWidth().padding(12.dp), verticalAlignment = Alignment.CenterVertically) {
            OutlinedTextField(query, { query = it.take(128) }, label = { Text(stringResource(R.string.workspace_search_people)) },
                modifier = Modifier.weight(1f), singleLine = true, enabled = !state.busy)
            TextButton(onClick = { model.search(query) }, enabled = !state.busy) { Text(stringResource(R.string.workspace_search)) }
        }
        LazyColumn(Modifier.weight(1f)) {
            if (state.contacts.isEmpty() && !state.busy) item { Text(stringResource(R.string.workspace_no_contacts), Modifier.padding(24.dp), style = MaterialTheme.typography.bodyLarge) }
            items(state.contacts, key = { it.id }) { contact ->
                Row(Modifier.fillMaxWidth().clickable(enabled = !state.busy, role = Role.Button) { model.selectPartner(contact) }.padding(16.dp),
                    verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                    Box(Modifier.size(40.dp).background(MaterialTheme.colorScheme.secondaryContainer, CircleShape), contentAlignment = Alignment.Center) {
                        Text(contact.name.take(1).uppercase(), style = MaterialTheme.typography.titleMedium, color = MaterialTheme.colorScheme.onSecondaryContainer)
                    }
                    Text(contact.name, style = MaterialTheme.typography.titleMedium, maxLines = 2, overflow = TextOverflow.Ellipsis)
                }
                HorizontalDivider(Modifier.padding(start = 68.dp))
            }
            if (state.previousContacts != null) item {
                TextButton(onClick = { model.loadContacts(true) }, modifier = Modifier.fillMaxWidth(), enabled = !state.busy) { Text(stringResource(R.string.workspace_more_contacts)) }
            }
        }
    }
}

@Composable
private fun PingConversation(state: WorkspaceUiState, model: WorkspacePresentation, modifier: Modifier, saveFile: (PingFile) -> Unit) {
    LazyColumn(modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        if (state.previousMessages != null) item {
            TextButton(onClick = { model.loadMessages(true) }, modifier = Modifier.fillMaxWidth(), enabled = !state.busy) { Text(stringResource(R.string.workspace_older_messages)) }
        }
        if (state.pingMessages.isEmpty() && !state.busy) item { Text(stringResource(R.string.workspace_new_conversation), Modifier.padding(24.dp)) }
        state.pingMessages.forEach { message ->
          message.parts.forEachIndexed { index, part -> item(key = "ping-${message.id}-part-$index") {
            Row(Modifier.fillMaxWidth().padding(horizontal = 16.dp), horizontalArrangement = if (message.mine) Arrangement.End else Arrangement.Start) {
                Surface(shape = RoundedCornerShape(18.dp), color = if (message.mine) MaterialTheme.colorScheme.primaryContainer else MaterialTheme.colorScheme.surfaceContainer,
                    modifier = Modifier.widthIn(max = 640.dp)) {
                    Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        SelectionContainer { Text(part, style = MaterialTheme.typography.bodyLarge) }
                    }
                }
            }
          } }
          if (message.attachment != null || message.pending) item(key = "ping-${message.id}-attachment") {
            Row(Modifier.fillMaxWidth().padding(horizontal = 16.dp), horizontalArrangement = if (message.mine) Arrangement.End else Arrangement.Start) {
                Surface(shape = RoundedCornerShape(18.dp), color = if (message.mine) MaterialTheme.colorScheme.primaryContainer else MaterialTheme.colorScheme.surfaceContainer,
                    modifier = Modifier.widthIn(max = 640.dp)) {
                    Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        message.attachment?.let { file ->
                            message.image?.let { image -> Image(image, stringResource(R.string.workspace_attached_image), Modifier.fillMaxWidth().heightIn(max = 300.dp), contentScale = ContentScale.Fit) }
                            Text(file.name, style = MaterialTheme.typography.labelLarge, fontWeight = FontWeight.SemiBold)
                            if (file.downloadable) TextButton(onClick = { saveFile(file) }, enabled = !state.busy) { Text(stringResource(R.string.workspace_save_file)) }
                            else Text(stringResource(R.string.workspace_legacy_attachment), style = MaterialTheme.typography.bodySmall)
                        }
                        if (message.pending) Text(stringResource(R.string.workspace_reply_pending), style = MaterialTheme.typography.bodySmall)
                    }
                }
            }
          }
        }
        item { Spacer(Modifier.height(8.dp)) }
    }
}

@Composable
private fun Composer(state: WorkspaceUiState, model: WorkspacePresentation, onPick: () -> Unit, onSend: () -> Unit) {
    Surface(tonalElevation = 2.dp) {
        Column(Modifier.fillMaxWidth().padding(12.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            if (state.uncertainSend) Text(stringResource(R.string.workspace_uncertain_send), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error)
            state.attachment?.let { attachment ->
                Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                    Text(attachment.name, Modifier.weight(1f), style = MaterialTheme.typography.labelMedium, maxLines = 1, overflow = TextOverflow.Ellipsis)
                    IconButton(onClick = model::removeAttachment, enabled = !state.busy && !state.uncertainSend) {
                        Icon(painterResource(R.drawable.ic_notes_close), stringResource(R.string.workspace_remove_attachment))
                    }
                }
                if (state.assistant && attachment.mime.startsWith("image/")) TextButton(onClick = { model.editImage(!state.editImage) }, enabled = !state.busy) {
                    Text(stringResource(if (state.editImage) R.string.workspace_edit_enabled else R.string.workspace_edit_image))
                }
            }
            OutlinedTextField(state.draft, model::draft, modifier = Modifier.fillMaxWidth(), minLines = 1, maxLines = 5,
                placeholder = { Text(stringResource(if (state.assistant) R.string.workspace_ask else R.string.workspace_message)) },
                enabled = !state.busy && !state.uncertainSend)
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                IconButton(onClick = onPick, enabled = !state.busy && !state.uncertainSend) {
                    Icon(painterResource(R.drawable.ic_add), stringResource(R.string.workspace_attach))
                }
                if (state.busy) TextButton(onClick = model::stop) { Text(stringResource(R.string.workspace_stop)) }
                else Button(onClick = onSend, enabled = (!state.assistant || state.configured) && (state.draft.isNotBlank() || state.attachment != null)) {
                    Text(stringResource(if (state.uncertainSend) R.string.workspace_retry_send else R.string.workspace_send))
                }
            }
        }
    }
}

private fun workspaceProblem(code: String): Int = when (code) {
    "not_signed_in", "access_denied" -> R.string.workspace_access_error
    "too_large", "invalid_file", "invalid_request" -> R.string.workspace_file_error
    "not_found" -> R.string.workspace_missing_error
    "rate_limited" -> R.string.workspace_rate_error
    "incompatible_server", "no_server" -> R.string.workspace_provider_error
    "incomplete_response" -> R.string.workspace_incomplete
    "cancelled" -> R.string.workspace_cancelled
    else -> R.string.workspace_connection_error
}
