package net.aptist.loft.ui

import androidx.activity.compose.LocalActivity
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
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.PrimaryTabRow
import androidx.compose.material3.Surface
import androidx.compose.material3.Tab
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.key
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.stateDescription
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import net.aptist.loft.MainActivity
import net.aptist.loft.R
import net.aptist.loft.core.generated.HubMailMessage
import net.aptist.loft.core.generated.HubMailSummary
import net.aptist.loft.foundation.Page
import java.text.DateFormat
import java.time.Instant
import java.util.Date
import java.util.Locale

@OptIn(ExperimentalMaterial3Api::class)
@Composable
internal fun MailboxScreen(state: LoftUiState, model: LoftViewModel, dual: Boolean, modifier: Modifier = Modifier) {
    val scope = state.hub.mailAccountScope()
    Column(modifier.fillMaxSize().widthIn(max = 720.dp)) {
        if (scope == null) {
            Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp)) {
                Text(stringResource(R.string.mail_title), style = MaterialTheme.typography.headlineSmall,
                    modifier = Modifier.semantics { heading() })
                HubStatus(state)
                Text(stringResource(if (state.hub?.mailSupported == true) R.string.hub_mail_consent else R.string.hub_mail_choose_server))
                LinkButton(onClick = { model.navigate(Page.ACCOUNT) }) { Text(stringResource(R.string.account_title)) }
                LinkButton(onClick = { model.navigate(Page.SETTINGS) }) { Text(stringResource(R.string.settings_title)) }
            }
            return@Column
        }

        val page = state.hubMail
        val folder = if (page?.folder == MailFolder.TRASH.folder) MailFolder.TRASH else MailFolder.INBOX
        val selectedFolder = state.mailLoadingFolder.takeIf { page == null } ?: folder
        val enabled = state.canChangeConfiguration && !state.hubBusy && state.pendingRequest == null
        key(scope, folder, state.mailPageNumber) {
            val listScroll = rememberLazyListState()
            val message = state.hubMessage
            if (message != null && !dual) {
                MailboxReadingPane(message, state, model)
            } else {
                Row(Modifier.fillMaxWidth().padding(start = 16.dp, end = 8.dp, top = 8.dp, bottom = 8.dp),
                    verticalAlignment = Alignment.CenterVertically) {
                    Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                        Text(stringResource(R.string.mail_title), style = MaterialTheme.typography.headlineSmall,
                            modifier = Modifier.semantics { heading() })
                        val accountName = if (scope.wordpressGeneration != null) scope.identity else state.hub?.session?.email
                        accountName?.let { Text(it, style = MaterialTheme.typography.bodyMedium, maxLines = 1, overflow = TextOverflow.Ellipsis) }
                        scope.origin?.let {
                            Text(it, style = MaterialTheme.typography.bodySmall, color = LocalLoftColors.current.secondaryText,
                                maxLines = 2, overflow = TextOverflow.Ellipsis)
                        }
                    }
                    IconButton(onClick = { model.loadHubMail(folder) }, enabled = enabled) {
                        Icon(painterResource(R.drawable.ic_refresh), stringResource(R.string.hub_mail_refresh))
                    }
                }
                PrimaryTabRow(selectedTabIndex = selectedFolder.ordinal) {
                    MailFolder.entries.forEach { tab ->
                        Tab(selected = selectedFolder == tab, enabled = enabled, onClick = { model.loadHubMail(tab) },
                            text = { Text(stringResource(if (tab == MailFolder.INBOX) R.string.hub_inbox else R.string.hub_trash)) })
                    }
                }
                if (state.hubBusy) LinearProgressIndicator(Modifier.fillMaxWidth().height(2.dp)) else Spacer(Modifier.height(2.dp))
                if (!state.hubBusy && state.hubStatus != null) {
                    Column(Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 8.dp)) { HubStatus(state) }
                }
                LazyColumn(Modifier.weight(1f).fillMaxWidth(), state = listScroll) {
                    if (page != null && page.messages.isEmpty()) {
                        item { Text(stringResource(R.string.hub_mail_empty), Modifier.padding(24.dp), style = MaterialTheme.typography.bodyMedium) }
                    }
                    items(page?.messages.orEmpty(), key = { it.id }) { row ->
                        MailRow(row, state.locale, enabled, selected = dual && row.id == message?.summary?.id) {
                            model.readHubMail(row.id)
                        }
                    }
                }
                if (state.mailPageNumber > 1 || page?.cursor != null) {
                    Surface(color = MaterialTheme.colorScheme.surface) {
                        Column {
                            HorizontalDivider(color = LocalLoftColors.current.divider)
                            Row(Modifier.fillMaxWidth().padding(horizontal = 8.dp), horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically) {
                                if (state.mailPageNumber > 1) {
                                    LinkButton(onClick = { model.loadHubMail(folder) }, modifier = Modifier.weight(1f), enabled = enabled) {
                                        Text(stringResource(R.string.hub_mail_first))
                                    }
                                } else Spacer(Modifier.weight(1f))
                                if (page?.cursor != null) {
                                    LinkButton(onClick = { model.loadHubMail(folder, next = true) }, modifier = Modifier.weight(1f), enabled = enabled) {
                                        Text(stringResource(R.string.hub_mail_next))
                                    }
                                } else Spacer(Modifier.weight(1f))
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun MailRow(row: HubMailSummary, locale: String, enabled: Boolean, selected: Boolean, onOpen: () -> Unit) {
    val readState = stringResource(if (row.read) R.string.hub_mail_read else R.string.hub_mail_unread)
    val date = remember(row.receivedAt, locale) { mailDate(row.receivedAt, locale) }
    Row(Modifier.fillMaxWidth().heightIn(min = 72.dp)
        .background(if (selected) MaterialTheme.colorScheme.surfaceContainerHigh else MaterialTheme.colorScheme.surface)
        .clickable(enabled = enabled, role = Role.Button, onClick = onOpen)
        .semantics { stateDescription = readState }
        .padding(horizontal = 16.dp, vertical = 12.dp), horizontalArrangement = Arrangement.spacedBy(10.dp)) {
        Box(Modifier.padding(top = 6.dp).size(8.dp).background(
            if (row.read) androidx.compose.ui.graphics.Color.Transparent else MaterialTheme.colorScheme.primary, CircleShape))
        Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Text(row.from, style = MaterialTheme.typography.bodyMedium, maxLines = 1, overflow = TextOverflow.Ellipsis,
                fontWeight = if (row.read) FontWeight.Normal else FontWeight.SemiBold)
            Text(row.subject.ifBlank { stringResource(R.string.hub_no_subject) }, style = MaterialTheme.typography.titleMedium,
                color = MaterialTheme.colorScheme.onSurface, fontWeight = if (row.read) FontWeight.Normal else FontWeight.SemiBold,
                maxLines = 2, overflow = TextOverflow.Ellipsis)
            Text(date, style = MaterialTheme.typography.bodySmall, color = LocalLoftColors.current.secondaryText)
            if (row.attachmentCount > 0u) {
                Text(pluralStringResource(R.plurals.hub_mail_attachment_count, row.attachmentCount.toInt(), row.attachmentCount.toInt()),
                    style = MaterialTheme.typography.bodySmall, color = LocalLoftColors.current.secondaryText)
            }
        }
    }
    HorizontalDivider(Modifier.padding(start = 34.dp), color = LocalLoftColors.current.divider)
}

@Composable
internal fun MailboxReadingPane(message: HubMailMessage, state: LoftUiState, model: LoftViewModel) {
    Column(Modifier.fillMaxSize().widthIn(max = 720.dp)) {
        MailMessage(message, state, model)
    }
}

@Composable
private fun MailMessage(message: HubMailMessage, state: LoftUiState, model: LoftViewModel) {
    val activity = LocalActivity.current as? MainActivity
    val enabled = state.canChangeConfiguration && !state.hubBusy && state.pendingRequest == null
    LinkButton(onClick = model::closeMailMessage) {
        Icon(painterResource(R.drawable.ic_arrow_back), null, Modifier.padding(end = 6.dp).size(24.dp))
        Text(stringResource(R.string.hub_mail_back))
    }
    HorizontalDivider(color = LocalLoftColors.current.divider)
    key(message.summary.id) {
        val reading = state.mailReading
        LazyColumn(Modifier.fillMaxSize().padding(horizontal = 16.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)) {
            item {
                Text(message.summary.subject.ifBlank { stringResource(R.string.hub_no_subject) },
                    style = MaterialTheme.typography.headlineSmall, modifier = Modifier.semantics { heading() })
                Text(stringResource(R.string.hub_mail_header_value, stringResource(R.string.hub_mail_from), message.summary.from))
                if (message.summary.to.isNotBlank()) {
                    Text(stringResource(R.string.hub_mail_header_value, stringResource(R.string.hub_mail_to), message.summary.to))
                }
                val date = remember(message.summary.receivedAt, state.locale) { mailDate(message.summary.receivedAt, state.locale) }
                Text(date, style = MaterialTheme.typography.bodySmall, color = LocalLoftColors.current.secondaryText)
                Text(stringResource(if (message.summary.read) R.string.hub_mail_read else R.string.hub_mail_unread),
                    style = MaterialTheme.typography.bodySmall, color = LocalLoftColors.current.secondaryText)
                HorizontalDivider(color = LocalLoftColors.current.divider)
            }
            if (state.readingPending) item { LinearProgressIndicator(Modifier.fillMaxWidth()) }
            if (reading != null && reading.rows.isNotEmpty()) {
                items(reading.rows) { row ->
                    MailBodyRow(row) { target ->
                        if (activity != null && !activity.launchHubBrowser(target)) {
                            android.widget.Toast.makeText(activity, R.string.mail_link_failed, android.widget.Toast.LENGTH_SHORT).show()
                        }
                    }
                }
            } else item {
                SelectionContainer { Text(message.text.ifBlank { stringResource(R.string.hub_no_body) }) }
            }
            item {
                if (state.readingFailed) {
                    Text(stringResource(R.string.mail_body_failed), style = MaterialTheme.typography.bodySmall)
                    LinkButton(onClick = { model.readHubMail(message.summary.id) }, enabled = enabled) {
                        Text(stringResource(R.string.mail_body_retry))
                    }
                }
                if (reading?.sourceTruncated == true || reading == null && message.truncated) {
                    Text(stringResource(R.string.hub_mail_truncated), style = MaterialTheme.typography.bodySmall)
                }
                if (message.truncated && state.hub?.wpAccount?.username == null) {
                    LinkButton(onClick = { model.startHubExport(null) { media, name -> activity?.launchHubExport(media, name) == true } },
                        enabled = enabled) { Text(stringResource(R.string.hub_save_text)) }
                }
                if (message.attachments.isNotEmpty()) {
                    Text(stringResource(R.string.hub_attachments), style = MaterialTheme.typography.titleMedium,
                        modifier = Modifier.semantics { heading() })
                    message.attachments.forEach { attachment ->
                        LinkButton(onClick = { model.startHubExport(attachment.id) { media, name -> activity?.launchHubExport(media, name) == true } },
                            enabled = enabled, modifier = Modifier.fillMaxWidth()) {
                            Text(stringResource(R.string.hub_save_attachment, attachment.filename))
                        }
                    }
                }
                HubStatus(state)
            }
        }
    }
}

private fun mailDate(value: String, locale: String): String = runCatching {
    val instant = value.toLongOrNull()?.let(Instant::ofEpochSecond) ?: Instant.parse(value)
    DateFormat.getDateTimeInstance(DateFormat.MEDIUM, DateFormat.SHORT, Locale.forLanguageTag(locale))
        .format(Date.from(instant))
}.getOrDefault(value)
