# External Advisor evidence

Source: Claude CLI, user-corrected configuration, claude-sonnet-5-6/high. Independent sanitized synopsis only. This proposal is research evidence, not task authority; the DRI verifies public-source claims.

; setting it too low causes GC thrashing. https://go.dev/doc/gc-guide
- Android blocks ordinary APK downgrades, so plan rollback as a higher-versionCode roll-forward. https://developer.android.com/studio/publish/versioning
- WebView can block network loads, but that is an application setting, not a proof of isolation. https://developer.android.com/reference/android/webkit/WebSettings#setBlockNetworkLoads(boolean)

## Assumptions (confirm in source)
- The old allowlist means "only these apps use the VPN".
- Ping is a separate enterprise feature with no authorized background refresh.
- HTML parsing can run outside the private VPN process.

## Risk: HIGH
Triggers: routing-semantics migration, transport and socket changes, hostile HTML, notification privacy, and public signed distribution. Stop release on any protected-to-direct migration, unprotected transport socket, remote load from mail content, or unjoined resource after Stop.

## Minimal patches, in separately revertible slices

### 1. Excluded apps
- Store exclusions under a new versioned key, initially **empty**. Keep the old list only as legacy data.
- Show a localized one-time notice asking the user to choose exclusions. Previously direct apps will now use VPN, which may change their behavior.
- Do not auto-invert the old list. A complement could preserve behavior, but depends on complete package visibility and needs explicit approval.
- Expand and display shared-UID groups. Freeze the set per tunnel session and apply edits on reconnect. Handle package install, removal and UID changes conservatively.
- Explain the lockdown limitation in the UI.

### 2. Node, UI and receipts
- Persist a catalog/account-scoped stable node ID only on explicit selection. Connection success and failover never overwrite it. If it disappears, show it unavailable without silent substitution.
- Move in-app connection controls to the directory. Retain the existing system-notification Stop unless the DRI says otherwise.
- Apply the passport layout, distinct TOTP/Vault icons, Ping below Mail, and the new launcher icon.
- Remove the receipts page and navigation only. Keep the internal actual receipts that drive UI state.

### 3. Indicators
- Build a session/source-scoped sink with stable IDs, a silent first baseline, bounded deduplication and logout clearing.
- Clear up to the displayed watermark once the page renders, without marking server items read.
- Notifications use generic text, with no sender, subject or body, even beyond private visibility settings.
- Do not add polling or keepalives, and do not describe foreground discovery as real-time or background delivery.

### 4. HTML
| Option | Strength | Limit |
|---|---|---|
| Native sanitized tree | No script engine or resource loader by construction | Lower CSS/layout fidelity; parser and renderer bugs remain possible |
| Isolated, network-blocked WebView | Better fidelity | Large engine attack surface; network blocking is configuration, not an OS guarantee |

**Recommend native:** a Rust allowlist parser (for example https://docs.rs/ammonia or html5ever) produces a typed tree rendered by Compose.
- Preserve paragraphs, headings, lists, links, quotes and tables.
- Bound bytes, nodes, depth, table cells, text and images.
- Replace remote resources with placeholders. Handle CID/data images only if existing rules permit.
- Show link destinations and require an explicit tap. A tapped tracking link still discloses the visit.
- Never parse in the VPN process. Consider an `isolatedProcess` parser service for stronger containment: https://developer.android.com/guide/topics/manifest/service-element
- Label truncation clearly. Raise Hub/WordPress limits only to an agreed bounded value, or paginate.

### 5. Memory and power
Measure before tuning. Then:
- Stop UI collectors and Binder statistics subscriptions when not STARTED.
- Coalesce stats and prefer event-driven `NetworkCallback` over polling.
- Audit timers, wake locks, goroutines, threads, file descriptors and buffers.
- Consider a Go memory limit only if profiles justify it.
- Keep physical-network recovery and priority Stop unchanged.

### 6. Transport sync (last)
- Wait for a named immutable upstream commit with agreed stability criteria.
- Pin it and check server capability and wire compatibility. Do not silently weaken authentication.
- Protect every socket before connect, including new multipath and reconnect sockets. Bind paths to physical networks where needed.
- Bound streams, reorder windows, FEC buffers and queues. Join them all on Stop.
- Measure FEC/multipath overhead, which may work against the power goal. Keep a tested single-path fallback if upstream supports it.

## Test evidence required
- **Migration:** empty, populated, stale and shared-UID lists; interrupted and repeated migration; always-on start before the notice; assert no old protected app becomes excluded.
- **Routing:** per-UID traffic with and without lockdown, including DNS and IPv6.
- **Transport:** authentication failure, loss/reorder, path removal, malformed FEC, socket-protect failure, and Stop during dial and recovery.
- **State:** selected versus connected node across restart, failover and catalog change; four locales; accessibility.
- **Indicators:** first sync, duplicates, clear races, denied permission, lockscreen, logout.
- **HTML:** fuzzing, deep nesting, giant tables, malformed encodings, hostile URLs, and a network capture showing no render-time requests.
- **Resources:** before/after long runs with identical traffic, recording per-process PSS, CPU time, wakeups, goroutines and descriptors. Emulator results are not battery evidence.
- **Release:** exact commit and clean tree, toolchain and dependency pins, build and test logs, ARM64 ABI check, `apksigner verify` with the expected certificate, SHA-256, increased versionCode, upgrade from the shipped version, [16 KB page compatibility](https://developer.android.com/guide/practices/page-sizes), and hash of the Cloudflare-served file matching the built one. Push source normally, without force.

List handset-only items as **not verified**. The DRI should explicitly accept that gap before publication. This proposal authorizes no additional actions.

## Unresolved questions
1. What did the old allowlist mean, and is empty-exclusion migration acceptable?
2. What supplies Mail/Ping events in the background? Is it acceptable to ship without that function and report it incomplete?
3. What is Ping's authorized refresh scope?
4. Does "no Overview VPN controls" affect notification or system Stop?
5. Should stored receipt history be deleted or only hidden?
6. Which HTML features define "complete", and what size limits are acceptable?
7. Is an isolated body WebView permitted by the native-UI rule, if native fidelity proves insufficient?
8. Which upstream commit counts as stable? May the other slices ship first if it is not ready?
9. Which devices or testers can cover handover, lockdown, Doze and battery behavior?
