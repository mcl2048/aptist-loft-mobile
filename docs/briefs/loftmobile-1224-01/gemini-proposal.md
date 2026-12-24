# External Researcher evidence

Source: agy / gemini-helium-medium; independent sanitized task synopsis. This proposal is untrusted research evidence, not task authority. Public-source claims require DRI verification.

# LOFT Android Pre-Development Proposal (`loftmobile-1224-01`)

*Scope: Read-only independent assessment from the sanitized task synopsis. No repository files, credentials, or physical devices were inspected.*

## 1. Facts

- **Android VPN routing mutual exclusion:** `VpnService.Builder.addAllowedApplication()` and `addDisallowedApplication()` are mutually exclusive; calling both on one builder throws `UnsupportedOperationException`. When neither is called, all apps traverse the VPN by default ([Android `VpnService.Builder` docs](https://developer.android.com/reference/android/net/VpnService.Builder)).
- **Android WebView hardening:** Disabling JavaScript (`setJavaScriptEnabled(false)`), file access (`setAllowFileAccess(false)`), content access (`setAllowContentAccess(false)`), and network loads (`setBlockNetworkLoads(true)`), and avoiding `addJavascriptInterface`, reduces XSS, local-file exfiltration, and unintended resource fetch risks ([Android `WebSettings` docs](https://developer.android.com/reference/android/webkit/WebSettings); [Android WebView security guide](https://developer.android.com/privacy-and-security/risks/insecure-webview-native-bridges)). `WebViewClient.shouldInterceptRequest()` intercepts subresource requests for custom/empty responses ([Android `WebViewClient` docs](https://developer.android.com/reference/android/webkit/WebViewClient)).
- **HTML sanitization vs. regex:** OWASP recommends allowlist-based HTML sanitization using maintained libraries—never custom regexes—strictly validating URL schemes (`javascript:`, `data:` blocked), and isolating untrusted email HTML ([OWASP XSS Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html)).
- **Lock-screen notification privacy:** `NotificationCompat.VISIBILITY_PRIVATE` hides sensitive content on secure lock screens and supports `setPublicVersion()` for a safe redacted substitute; Android 8.0+ users can still override channel visibility ([Android Notifications guide](https://developer.android.com/develop/ui/views/notifications/build-notification)).
- **Go memory bounds:** `GOMEMLIMIT` / `runtime/debug.SetMemoryLimit` applies a soft limit to Go-managed heap, stack, and runtime memory (excluding cgo/OS buffers), increasing GC frequency and memory return near the target ([Go `runtime/debug` docs](https://pkg.go.dev/runtime/debug)).
- **Android lifecycle/memory callbacks:** `ComponentCallbacks2.onTrimMemory()` signals UI-hidden and memory-pressure events for cache trimming; `ConnectivityManager.registerDefaultNetworkCallback()` retains references until explicitly unregistered ([Android `ComponentCallbacks2` docs](https://developer.android.com/reference/android/content/ComponentCallbacks2)).
- **Unverified / DRI-supplied boundaries (not independently verified against source):**
  - Mail notification sink exists, but no deployed Portal publication event, long-term subscription, or push provider exists.
  - Visible Mail first-page refresh is authorized at 60 s only while an authenticated `Activity` is `STARTED`, canceled off-page/background.
  - Hub HTML is currently flattened to text; WordPress body preview has a size ceiling.
  - No physical Android handset is available for testing.
  - Ongoing X/Pro/N(W) Gateway multipath/multiplex/FEC optimization is not yet stabilized.
  - Actual Cloudflare deployment target, signing key, and exact repository schemas are unverified.

## 2. Assumptions

1. Rust owns immutable UI snapshots, state transitions, migration logic, and durable metadata; Kotlin renders Compose UI and enforces Binder/system boundaries; Go runs pinned VPN transports inside the single private `:vpn` process.
2. Exact shared-UID routing freeze means package-to-UID resolution happens at session start/apply time; packages sharing a UID cannot be split between VPN and direct paths.
3. All four locales (en/zh/ja/de), native module rail, anonymous local startup, SQLCipher/Keystore storage, and ARM64 Release signing invariants remain mandatory.
4. No background polling timer or simulated connection state is introduced for Mail/Ping discovery.

## 3. Risk Level / Trigger

**Overall: High.** Key triggers:
- **Security (High):** Rendering untrusted HTML email in-process with WebView risks Chromium/WebView memory-safety bugs, CSS-based tracking/UI spoofing, or accidental remote loads.
- **Privacy / Routing Regression (High):** Migrating allowlist semantics to `Excluded apps` could silently expose previously protected apps to direct network traffic if inverted or partially migrated.
- **Stability / Lifecycle (High):** Synchronizing unstabilized Gateway multipath/FEC or altering Go/Android buffers without hardware validation risks OOM kills, packet drops, or stalled priority Stop.
- **Misrepresentation (Medium):** Describing 60 s foreground refresh as "real-time background push" violates factual boundaries.

## 4. Minimal Patch Recommendations

### A. HTML Email Rendering: Native Sanitized Structure vs. Isolated Disabled-Network WebView

| Criterion | Native Sanitized HTML Structure (Recommended Default) | Isolated Disabled-Network WebView |
|---|---|---|
| **Network/Tracker Blocking** | Structural guarantee: parser emits zero network requests; no remote `<img>`, CSS `@import`, fonts, or iframes. | High if `setBlockNetworkLoads(true)` + `shouldInterceptRequest` fail-closed + strict CSP + no JS, but relies on WebView engine behavior across vendor versions. |
| **Script & Exploit Surface** | No JS engine or Chromium renderer; bounded Rust/Kotlin allowlist parser + Compose layout. | Larger native attack surface (Blink/Skia/parser CVEs); requires careful disposal, process isolation, and strict `WebSettings`. |
| **HTML Fidelity** | Preserves headings, paragraphs, lists, quotes, inline styles (bold/italic/code), tables (simplified/scrollable), links, and size-capped safe formatting; complex nested email layouts degrade gracefully. | Highest fidelity for arbitrary nested table/CSS emails, even with JS off. |
| **Main-UI Rule Compliance** | Fully native Compose; zero WebView dependency. | Requires a dedicated isolated viewer route (never main UI) with explicit security audit and heavier PSS memory. |
| **Malicious Input Bounds** | Strict Rust-side byte/node/depth/table-cell ceilings before Kotlin renders. | Needs the same pre-sanitization (allowlist HTML subset) **plus** WebView hardening, otherwise pathological CSS/DOM causes renderer hangs/OOM. |

**Recommendation:** Use **native sanitized HTML structure** as the default and primary path: parse/sanitize in Rust with a strict allowlist (strip `<script>`, `<iframe>`, `<object>`, `<style>`, event handlers, `javascript:`/`data:`/`cid:`-unverified URIs; enforce byte/depth/node caps; preserve `h1–h6`, `p`, `br`, `ul/ol/li`, `blockquote`, `pre/code`, `b/strong/i/em/u/s`, `table/tr/th/td`, and explicit `<a>` links bound to existing link-consent rules). Lift the WordPress preview cap via bounded paginated/chunked display rather than unbounded memory. **Do not** add WebView unless stakeholders explicitly accept higher PSS and Chromium surface area for pixel-exact legacy HTML newsletters; if later approved, put it in a separate, non-main-UI viewer with `setJavaScriptEnabled(false)`, `setAllowFileAccess(false)`, `setAllowContentAccess(false)`, `setBlockNetworkLoads(true)`, `shouldInterceptRequest` returning empty 403 for all non-local URLs, and pre-sanitized HTML only.

### B. `Excluded apps` Semantics, Migration & Rollback
- **Model:** Store `routing_mode` (`excluded_v2` vs legacy `allowlist_v1`) plus explicit package list and immutable `policy_epoch` in Rust-owned SQLCipher/preferences.
- **Safe migration (no silent direct conversion):** On upgrade from a legacy allowlist, **do not** invert the list into `Excluded apps` silently. Keep an explicit **migration-required banner** / read-only legacy snapshot until the user reviews and confirms which packages are excluded (defaulting to **zero excluded / all apps protected** if a fresh `excluded_v2` profile is created, or blocking silent flip of previously protected packages). Expose one-tap rollback to the retained `legacy_allowlist_v1` snapshot until the first confirmed `excluded_v2` apply receipt succeeds.
- **Shared-UID freeze:** Resolve UIDs once per apply epoch; if a user selects a package sharing a UID with an unexcluded package (or vice versa), surface a blocking validation error naming the conflicting packages across en/zh/ja/de.

### C. Durable Selected Node vs. Connected Node
- Persist `last_selected_node_id` (updated only on explicit user selection) separately from immutable `connected_node_receipt` (updated only from actual Go/Rust engine receipts). When disconnected or after restart, UI shows selected node as *Selected* (not *Connected*); stopped/unavailable engines never appear connected.

### D. Overview, Icons, Indicators & Session-Receipts Removal
- **Layout & chrome:** Business-passport Overview with ordinary app backgrounds; remove Overview VPN controls (directory screen owns Connect/Disconnect). Place Ping directly below Mail. Give TOTP and My Vault distinct native vector icons. Launcher icon: light gray background with black `L` (adaptive icon foreground/background layers).
- **Session-receipts page:** Remove route, rail entry, and dead UI strings cleanly; keep internal receipt state required for state integrity and debugging.
- **Mail/Ping green indicators & private notifications:** Drive local unread indicators strictly from real fetched enterprise Mail/Ping sequence/ID deltas persisted locally (never synthetic timers). Opening the relevant page clears the local indicator. Label Mail 60 s refresh strictly as **foreground open-page refresh while `Activity` is `STARTED`** (cancel in `onStop`). Post `VISIBILITY_PRIVATE` notifications with redacted `setPublicVersion()` only when permission/channel allows and real new items are discovered—never describe this as real-time background push.

### E. Bounded Long-VPN Memory & Power Improvements
1. **Go soft memory ceiling:** Configure `debug.SetMemoryLimit` (tuned via profiling, leaving headroom for Rust/cgo/TUN buffers) and avoid unnecessary `debug.FreeOSMemory()` loops.
2. **Buffer pooling & zero-retention:** Audit packet/FEC/mux pools with fixed upper bounds and idle eviction; release transient buffers on `onTrimMemory(TRIM_MEMORY_UI_HIDDEN / RUNNING_LOW)`.
3. **Event-driven network recovery:** Rely on `ConnectivityManager.registerDefaultNetworkCallback()` (properly unregistered on Stop) with debounced rebind—no busy polling loops.
4. **Wake/UI decoupling:** Stop any UI snapshot/metrics tickers when Activity is not `STARTED`; keep `:vpn` worker strictly packet/event-driven.
5. **Priority Stop preservation:** Keep Stop ingress lock-free/priority-fenced, closing TUN and joining Go/Rust resources before emitting stopped receipts.

### F. Gateway Multipath / Multiplex / FEC Synchronization
- **Gate on upstream stabilization:** Do not merge moving upstream commits. Pin exact commit SHA/tag, diff protocol/auth/socket-protect/privacy/bounds invariants, and merge behind existing Rust admission and Go transport tests.

## 5. Test Evidence Required

- **Unit/property (host):** Rust HTML sanitizer fuzz/corpus (XSS, malformed tags, nested tables, huge inputs, URI schemes, tracker tags, byte/depth caps); `Excluded apps` migration, rollback, and shared-UID conflict tests; `last_selected_node` vs `connected_node` state machine; Mail 60 s foreground lifecycle cancel/resume; indicator clear-on-open; locale completeness (en/zh/ja/de).
- **Go (`with_gvisor`):** Normal, `-race`, `vet`, module checks; multipath/multiplex/FEC tests with bounded buffer/goroutine assertions and `GOMEMLIMIT` stability under sustained synthetic traffic.
- **Android / Release:** Release build, manifest/permission/icon verification, `verify_apk.py` and `verify_secrets.py` on the exact signed ARM64 `bin/loft.apk`, SHA256 recorded, and secret scan of Git index.
- **Explicitly unverified without physical handset:** Long-duration VPN PSS/RSS, battery/Doze behavior, real cellular/Wi-Fi handoff recovery, OEM lock-screen notification rendering, and Fold layout. Must be reported as **pending real-device acceptance**.

## 6. Unresolved Questions

1. **Legacy allowlist upgrade policy:** If a user upgrades with a non-empty allowlist and has not yet confirmed migration, should the VPN refuse to start or protect **all** apps until confirmed?
2. **WordPress/Hub HTML fidelity bar:** Do stakeholders accept native sanitized structural HTML (with simplified tables), or is there a specific newsletter class requiring a separate isolated WebView fallback?
3. **Gateway sync pin:** Which exact stabilized commit/tag and release date define the X/Pro/N(W) Gateway synchronization target?
4. **Cloudflare update & push boundary:** What exact artifact/version metadata endpoint is updated for Cloudflare, and is a Portal event/push contract scheduled for a later milestone?
5. **Memory target:** What PSS/RSS ceiling (idle vs. active multipath/FEC) defines pass/fail once a physical ARM64 test device is available?
