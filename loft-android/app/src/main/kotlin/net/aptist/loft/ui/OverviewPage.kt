@file:OptIn(androidx.compose.foundation.layout.ExperimentalLayoutApi::class)

package net.aptist.loft.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import net.aptist.loft.R
import net.aptist.loft.foundation.ModuleCatalog
import net.aptist.loft.foundation.ModuleId
import net.aptist.loft.foundation.LayoutMode
import net.aptist.loft.foundation.Page

internal val LoftUiState.mailTabAvailable: Boolean
    get() = hub?.mailSupported == true || hub?.wpAccount?.username != null

@Composable
internal fun OverviewPage(
    state: LoftUiState,
    model: LoftViewModel,
    dual: Boolean,
    modifier: Modifier = Modifier,
) {
    Column(modifier.fillMaxSize()) {
        PassportLeaf(Modifier.fillMaxWidth().weight(1f), spineRight = dual && state.presentation.layout.mode == LayoutMode.TWO_COLUMNS) {
            PassportHeading()
            NativeNotice(state)
            Text(stringResource(R.string.passport_turn_hint), color = LocalLoftColors.current.secondaryText,
                style = MaterialTheme.typography.bodySmall)
            OverviewAccount(state) { model.navigate(Page.ACCOUNT) }
            if (!dual) OverviewShortcuts(state, model::navigate)
        }
    }
}

@Composable
internal fun PassportLeaf(modifier: Modifier, spineRight: Boolean = false, content: @Composable ColumnScope.() -> Unit) {
    BoxWithConstraints(modifier, contentAlignment = Alignment.TopCenter) {
        val margin = if (maxWidth < 300.dp) 8.dp else 12.dp
        Column(
            Modifier.widthIn(max = 568.dp).fillMaxWidth().fillMaxHeight().padding(margin)
                .passportCover(passportStock(), LocalLoftColors.current.link, spineRight)
                .padding(start = if (spineRight) 5.dp else 16.dp, end = if (spineRight) 16.dp else 5.dp,
                    top = 5.dp, bottom = 5.dp)
                .verticalScroll(rememberScrollState()).padding(margin),
            verticalArrangement = Arrangement.spacedBy(12.dp), content = content,
        )
    }
}

@Composable
private fun OverviewAccount(state: LoftUiState, onClick: () -> Unit) {
    val hub = state.hub
    val status = when {
        hub?.session != null -> R.string.hub_signed_in
        hub != null || state.native?.core?.let { it.serverAddress == null } == true -> R.string.anonymous
        else -> R.string.overview_account_unavailable
    }
    Surface(
        onClick = onClick,
        enabled = state.pendingRequest == null,
        modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
        shape = RoundedCornerShape(6.dp),
        color = Color.Transparent,
        border = BorderStroke(1.dp, LocalLoftColors.current.secondaryText.copy(alpha = 0.5f)),
    ) {
        Row(
            Modifier.padding(12.dp),
            horizontalArrangement = Arrangement.spacedBy(10.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Box(Modifier.size(36.dp).background(MaterialTheme.colorScheme.primaryContainer, RoundedCornerShape(4.dp)),
                contentAlignment = Alignment.Center) {
                Icon(painterResource(R.drawable.ic_account), contentDescription = null, tint = LocalLoftColors.current.link)
            }
            Column(Modifier.weight(1f)) {
                Text(stringResource(R.string.module_account), style = MaterialTheme.typography.titleMedium)
                Text(stringResource(status), color = LocalLoftColors.current.secondaryText)
            }
            Icon(painterResource(R.drawable.ic_chevron), contentDescription = null, modifier = Modifier.size(18.dp))
        }
    }
}

@Composable
internal fun OverviewShortcuts(state: LoftUiState, navigate: (Page) -> Unit) {
    val modules = ModuleCatalog.homeShortcuts(mailAvailable = state.mailTabAvailable)
    Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
        Text(
            stringResource(R.string.overview_shortcuts),
            style = MaterialTheme.typography.titleMedium,
            modifier = Modifier.semantics { heading() },
        )
        BoxWithConstraints(Modifier.fillMaxWidth()) {
            val columns = overviewColumns(maxWidth.value, LocalDensity.current.fontScale)
            FlowRow(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp),
                maxItemsInEachRow = columns,
            ) {
                modules.forEach { module ->
                    OverviewShortcut(module, state.indicator(module), state.pendingRequest == null, { navigate(ModuleCatalog.entry(module)) }, Modifier.weight(1f))
                }
            }
        }
    }
}

@Composable
private fun OverviewShortcut(module: ModuleId, indicator: net.aptist.loft.core.generated.MessageIndicator?, enabled: Boolean, onClick: () -> Unit, modifier: Modifier) {
    val ink = LocalLoftColors.current.link
    Surface(
        onClick = onClick,
        enabled = enabled,
        shape = RoundedCornerShape(8.dp),
        color = MaterialTheme.colorScheme.surface,
        border = BorderStroke(1.dp, LocalLoftColors.current.divider),
        modifier = modifier.heightIn(min = 48.dp),
    ) {
        Column(Modifier.padding(12.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Box(Modifier.size(34.dp).border(1.dp, ink, CircleShape), contentAlignment = Alignment.Center) {
                Icon(
                    painterResource(moduleIcon(module)),
                    contentDescription = null,
                    tint = ink,
                    modifier = Modifier.size(20.dp),
                )
                MessageBadge(indicator, Modifier.align(Alignment.TopEnd))
            }
            Text(stringResource(moduleTitle(module)), style = MaterialTheme.typography.titleMedium,
                color = MaterialTheme.colorScheme.onSurface)
        }
    }
}


private fun overviewColumns(width: Float, fontScale: Float): Int = if (width >= 228f * fontScale) 2 else 1
