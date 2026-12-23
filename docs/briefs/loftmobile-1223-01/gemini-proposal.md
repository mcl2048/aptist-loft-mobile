# Gemini research proposal

External read-only evidence from `gemini-helium-medium`. Exit0, elapsed83.9s. Only the sanitized task and supplied architectural facts were sent. The CLI warned that `--mode plan` has no effect with slash expansion disabled. The invocation used an isolated task-owned directory and terminal sandbox, with no source access requested. The integrator reviews these claims against the local source.

# Advisory Proposal — LOFT Mobile Task `loftmobile-1223-01`

> **Scope & Status Notice:** This is a single, bounded, read-only advisory proposal derived exclusively from the sanitized task summary supplied by the integrator and authoritative public documentation. No repository files, private task files, credentials, or device logs were accessed. No tests were executed, and no claim of build readiness, device acceptance, or production stability is made. All external technical recommendations require integrator verification against pinned repository sources before adoption.

---

## 1. Facts with Sources

### 1.1 Integrator-Supplied Observed Facts (Not Independently Verified)
- Task freeze date is `2026-12-23`. Deliverables requested: (1) Hyraken N(W) link import and native VPN execution for direct, WebSocket, HTTP/2, and HTTP/3 using local Gateway protocol sources; (2) left/right reader page-turn gestures with a skeuomorphic passport effect and an Overview passport redesign; (3) HyrakenX and Hyraken Pro synchronization with Gateway `8.0.99-LYNX`; (4) signed ARM64 Release APK, updated existing Cloudflare Hub (public Pages + private Rust Worker service binding + D1), verification, and source push.
- Architecture boundaries: Rust owns business state, immutable snapshots, encrypted SQLCipher node persistence, and one-use service tickets; Kotlin owns native Compose UI, Binder, and Android capabilities; Go owns the source-pinned transport adapter in a single private `:vpn` service.
- Privacy and lifecycle invariants: physical sockets must be bound/protected before use; shared DNS Fake-IP and RTC enforcement precede all transports; original TUN stays blocked during loss and cleanup; `Ready` requires actual authenticated/TUN/protection receipts and joined pending owners; `Stop` performs priority cancellation with completion on a reserved worker; node bootstrap DNS uses only the captured physical network.
- Current N(W) client gaps: supports direct/WSS/split HTTP/2/HTTP/3, lacks an exported non-traffic readiness API, and reference HTTP/3 assumes a managed UDP bridge. Native integration therefore needs reviewed socket and completion ownership.
- UI invariants: persistent stable module IDs, light/dark themes, `en`/`zh`/`ja`/`de` locales, sensitive-window/gesture protections, and Fold-safe panes. No handset is confirmed available yet.

### 1.2 Authoritative Public Facts
- **Android `VpnService` socket protection & binding:** `VpnService.prepare(Context)` must be checked before establishing a VPN because another VPN may have been selected. `VpnService.protect(...)` must be called on tunnel sockets/FDs *before* connecting so gateway traffic bypasses the TUN interface and avoids circular routing. When sockets are explicitly bound to a physical `Network` via `Network.bindSocket(...)`, underlying network tracking must be updated when the default network changes.
  - Sources: [Android VpnService docs](https://developer.android.com/reference/android/net/VpnService) (also reflected via Android Developers VPN guide search results).
- **Jetpack Compose `graphicsLayer` and pager effects:** `Modifier.graphicsLayer` applies transforms (`alpha`, `scaleX`, `scaleY`, `translationX`, `translationY`, `rotationZ`, etc.) in the **Draw** phase, avoiding recomposition and relayout during gesture-driven drags and `HorizontalPager` / `VerticalPager` transitions. Gesture offsets from `pointerInput` or `AnchoredDraggable` can feed `graphicsLayer` directly.
  - Sources: [Compose Graphics Modifiers](https://developer.android.com/develop/ui/compose/graphics/draw/modifiers), [Compose Pagers](https://developer.android.com/develop/ui/compose/layouts/pager), [Compose Animation Performance](https://developer.android.com/develop/ui/compose/animation/introduction).
- **Compose accessibility & reduced motion:** Standard Material 3 / Compose motion honors system reduced-motion / animator-scale preferences, while custom `graphicsLayer` animations must explicitly respect reduced-motion settings to avoid vestibular strain.
  - Sources: [Android Accessibility](https://developer.android.com/guide/topics/ui/accessibility), [Compose Accessibility](https://developer.android.com/develop/ui/compose/accessibility).
- **Foldables & adaptive layouts:** `WindowSizeClass` (via `currentWindowAdaptiveInfo()`) classifies viewport width/height independently (`Compact`, `Medium`, `Expanded`, and newer large-screen classes) for multi-window and foldable posture changes. Canonical Compose layouts (`ListDetailPaneScaffold`, `SupportingPaneScaffold`) and hinge-aware strategies avoid placing interactive content directly across a physical fold/hinge.
  - Sources: [Build adaptive apps with Compose](https://developer.android.com/develop/ui/compose/layouts/adaptive), [WindowSizeClass](https://developer.android.com/develop/ui/compose/layouts/adaptive/use-window-size-classes), [Canonical Layouts](https://developer.android.com/develop/ui/compose/layouts/adaptive/canonical-layouts).
- **Go cancellation, deadlines, and socket control:** `net.Dialer.DialContext` ties dial cancellation and deadlines to `context.Context`, aborting in-flight dials when canceled and superseding `Dialer.Timeout` if the context expires earlier. On established `net.Conn` instances, `SetDeadline`, `SetReadDeadline`, and `SetWriteDeadline` unblock stalled I/O.
  - Sources: [Go `net` package](https://pkg.go.dev/net), [Go `context` package](https://pkg.go.dev/context).
- **TLS 1.3 (RFC 8446):** Parameters negotiated for 0-RTT early data—including version, cipher suite, and **ALPN**—MUST match the PSK used (`NewSessionTicket`-derived PSKs inherit the originating connection's ALPN). 0-RTT lacks forward secrecy and has no protocol-level replay protection, so it is unsafe for non-idempotent operations without application-layer replay mitigation. Post-handshake `KeyUpdate` (Section 4.6.3) rotates traffic keys independently per direction before record-count limits are reached.
  - Sources: [RFC 8446 — TLS 1.3](https://www.rfc-editor.org/rfc/rfc8446).
- **QUIC (RFC 9000) & HTTP/3 (RFC 9114):** HTTP/3 delegates stream lifecycle, flow control, and independent directional **half-close** (`FIN`) to QUIC (RFC 9000). `GOAWAY` (`type=0x07`) is sent on the control stream; unlike HTTP/2, its identifier (bidirectional stream ID from server→client; push ID from client→server) marks the *first* stream/push ID that will **not** be processed, allowing lower-ID in-flight streams to finish gracefully. For `CONNECT` tunneling, clients should avoid prematurely half-closing the send side while awaiting responses when peer half-close semantics depend on it.
  - Sources: [RFC 9000 — QUIC](https://www.rfc-editor.org/rfc/rfc9000), [RFC 9114 — HTTP/3](https://www.rfc-editor.org/rfc/rfc9114).
- **`quic-go` ownership & resource bounds:**
  - `http3.Transport.Close()` closes all established and cached QUIC connections and renders the transport permanently unusable; `http3.Transport.CloseIdleConnections()` closes only idle connections without disrupting active requests.
  - `http3.Server.IdleTimeout` tracks only HTTP/3 application-layer idleness (transport `PING` frames do not reset it). Client/transport idle lifetime is controlled by `quic.Config.MaxIdleTimeout` (defaults to `30s` if zero; actual timeout is `min(local, peer)`).
  - `quic.Config.MaxIncomingStreams` bounds concurrent peer-initiated bidirectional streams (defaults to `100`; negative disables).
  - `quic.Config.DisablePathMTUDiscovery` disables DPLPMTUD (RFC 8899). `quic.Transport` demultiplexes connections over a single `net.PacketConn` and, on `*net.UDPConn`, attempts kernel options such as the IP Don't Fragment (DF) bit for PMTUD and ECN.
  - Sources: [`quic-go/http3` pkg.go.dev](https://pkg.go.dev/github.com/quic-go/quic-go/http3), [`quic-go` pkg.go.dev](https://pkg.go.dev/github.com/quic-go/quic-go), [`quic-go` Transport docs](https://quic-go.net/docs/quic/transport/).

---

## 2. Assumptions (Explicitly Separated from Facts)

1. **Reader scope:** Left/right page-turn gestures currently switch **main module tabs** using the existing persistent stable module IDs (clarification pending). Sub-page pagination inside a module is excluded unless confirmed.
2. **No hidden polling / static idle UI:** The skeuomorphic passport effect is strictly gesture-driven or transition-driven and settles to a static frame (`0` continuous animations, timers, or shimmer loops when idle).
3. **Gateway `8.0.99-LYNX` compatibility:** Public N(W) protocol wire framing, auth tokens, and ALPN values match the local Gateway `8.0.99-LYNX` source pin; no unauthenticated bypass or downgraded fallback is permitted.
4. **0-RTT policy:** Unless the Gateway protocol explicitly provides replay-safe framing and idempotency guarantees, HTTP/3 early data (0-RTT) is assumed **disabled** for VPN tunnel setup and control messages.
5. **Cloudflare Hub deployment scope:** Updating the existing Hub implies reusing the current Pages + private Rust Worker service binding + D1 schema migration discipline, without exposing Worker secrets or admin bearers to the APK.
6. **Hardware availability:** Because no physical handset is confirmed available, final physical-network, radio handoff, Fold hinge, PSS, DNS-leak, and power acceptance remain gated until a real device is supplied.

---

## 3. Risks, Severity, and Triggering Conditions

| ID | Severity | Risk | Triggering Condition | Advisory Mitigation Direction |
|---|---|---|---|---|
| R1 | **Critical** | **Circular routing / DNS or IP leak during H3 bootstrap** | UDP socket for `quic.Transport` is created or connected before `protect()` and physical `Network.bindSocket()` succeed, or bootstrap DNS uses the system/TUN resolver. | Enforce socket-creation hook (`Control` / protected `PacketConn` factory) that binds and protects *before* dial/first packet. Reject readiness if receipt lacks protection confirmation. Use captured physical network for bootstrap DNS only. |
| R2 | **Critical** | **Orphaned Go goroutines or leaked `quic.Transport` / UDP sockets on `Stop` or switch** | Calling `http3.Transport.Close()` without canceling in-flight dial contexts, without closing the wrapped `net.PacketConn`, or returning from `Stop` before joined owner receipts complete. | Tie every dial, handshake, and control stream to one cancellable attempt `context.Context`. On `Stop`, cancel immediately on Binder ingress; on the reserved worker, close `http3.Transport`, close `quic.Transport`, close the underlying `PacketConn`, and join all pending goroutines before releasing TUN block. |
| R3 | **High** | **False `Ready` state from lack of non-traffic readiness API** | Treating TCP/QUIC handshake completion, socket allocation, or cached DNS as `Ready` when Gateway authentication, transport upgrade, or TUN/protection receipts have not completed. | Add an explicit readiness contract in the Go adapter bound to authenticated Gateway receipt + active transport framing check + TUN/protection receipt. Do not emit `Ready` on partial success or stale generation. |
| R4 | **High** | **HTTP/3 PMTUD / DF-bit packet drops or MTU black holes over mobile VPN paths** | `quic.Transport` sets DF bit / runs DPLPMTUD over cellular/NAT/TUN paths where ICMP Fragmentation Needed is filtered, stalling H3 handshakes or large frames. | Verify `DisablePathMTUDiscovery` and conservative packet-size ceilings against synthetic lossy/low-MTU UDP paths before enabling PMTUD in production. |
| R5 | **High** | **Half-close and `GOAWAY` mismatch across direct, WSS, H2, and H3** | Treating `EOF` on one stream direction as full tunnel teardown, or failing to stop opening new streams after HTTP/3 `GOAWAY` while draining IDs below the cutoff. | Preserve per-transport directional half-close semantics (`FIN` vs full close) and implement explicit `GOAWAY` drain/reconnect gating on HTTP/3 without dropping active lower-ID streams prematurely. |
| R6 | **High** | **TLS 1.3 0-RTT replay or ALPN mismatch** | Enabling `DialEarly` / 0-RTT for non-idempotent tunnel authentication or reusing a session ticket across incompatible ALPN values. | Keep 0-RTT disabled for tunnel establishment and authentication; strictly pin ALPN and TLS 1.3 certificate/auth verification to Gateway profile settings. |
| R7 | **Medium** | **Unbounded memory/FD growth in `quic-go` / HTTP/2 / WSS** | High peer stream counts, slow readers, or repeated profile switches with unclosed idle connections. | Explicitly cap `MaxIncomingStreams`, `MaxIncomingUniStreams`, `MaxIdleTimeout`, frame/buffer sizes, and idle connection pool lifetime; close idle connections on network changes. |
| R8 | **Medium** | **Compose page-turn gesture conflicts with system back gesture, horizontal lists, sensitive-window protections, or Fold hinge** | Edge-swipes trigger Android predictive back instead of tab flip; drag competes with scrollable child content; passport crease renders over the physical hinge; continuous animation runs on idle. | Limit gesture capture to non-edge horizontal zones with proper nested-scroll priority; use `WindowSizeClass` / posture awareness to align passport spine/fold or fall back to single-page; drive `graphicsLayer` strictly from gesture/transition state; honor reduced motion (instant crossfade/switch); keep keyboard/TalkBack/rail navigation as full non-gesture alternatives. |
| R9 | **Medium** | **Scope creep / drift from syncing HyrakenX, Hyraken Pro, Gateway, APK, and Cloudflare Hub in one task** | Undefined exact pin commits or schema compatibility across client, Gateway `8.0.99-LYNX`, and Hub D1/Worker bindings. | Lock explicit source pins for Gateway, HyrakenX, Hyraken Pro, and Hub; separate verified host/synthetic results from unverified handset checks. |
| R10 | **Low–Medium** | **Localization / RTL / accessibility regression on skeuomorphic passport UI** | Fixed card geometry clips `de`/`zh`/`ja` strings, or bitmap-only passport textures hide semantics from TalkBack. | Use adaptive text containers tested across `en`/`zh`/`ja`/`de` and large font scales; keep real Compose semantic nodes and content descriptions; ensure light/dark contrast remains readable. |

---

## 4. Proposed Task Wording (Small Diff)

```diff
- (1) support Hyraken N(W) link import and reliable native VPN execution for direct, WebSocket, HTTP2 and HTTP3; protocol sources are the local Gateway.
+ (1) support Hyraken N(W) link import (encrypted SQLCipher persistence, redacted snapshots) and native VPN execution for direct, WebSocket, HTTP/2, and HTTP/3 pinned to local Gateway 8.0.99-LYNX sources. Reuse mature protocol code with reviewed socket protection/physical-network binding before connect, explicit non-traffic authenticated readiness receipts, directional half-close/GOAWAY handling, 0-RTT disabled by default, bounded stream/idle/buffer limits, and joined cancellation/socket teardown on the reserved Stop worker.

- (2) add left/right reader page-turn gestures to switch tabs, with a realistic skeuomorphic passport effect, and redesign Overview as a passport. Reader scope is being clarified, with main module tabs as the current assumption.
+ (2) redesign Overview as a passport surface and add left/right page-turn gestures for main module tabs (pending final scope confirmation) using draw-phase graphicsLayer transitions driven solely by gesture/transition state (no continuous idle animation or hidden timers). Preserve persistent module IDs, system edge-back/gesture guards, light/dark themes, en/zh/ja/de locales, TalkBack/non-gesture rail alternatives, reduced-motion fallback, and Fold/hinge-safe adaptive panes.

- (3) synchronize HyrakenX and Hyraken Pro with latest Gateway. Deliver signed ARM64 Release APK, update existing Cloudflare Hub, verify and push source.
+ (3) synchronize HyrakenX and Hyraken Pro against the pinned Gateway 8.0.99-LYNX source identity. Deliver the verified signed ARM64 Release APK and update the existing Cloudflare Hub (Pages + private Rust Worker binding + D1) without bundling Worker/admin secrets into the APK. Record distinct verification scopes (host/synthetic vs emulator vs physical handset) before pushing source.
```

---

## 5. Unresolved Questions (Need Integrator / Product Confirmation)

1. **Reader scope:** Do left/right page-turn gestures apply *only* to top-level main module tabs, or also to sub-pages within Overview/Passport or other modules?
2. **Gateway `8.0.99-LYNX` readiness contract:** Can the local Gateway protocol expose or tolerate a deterministic, authenticated, non-traffic readiness/probe exchange across all four transports (direct, WSS, split HTTP/2, HTTP/3), and how are its timeouts/failures distinguished from idle closes?
3. **HTTP/3 UDP bridge replacement:** Should the Go adapter own a single `quic.Transport` over a protected, physical-network-bound `*net.UDPConn` per attempt, or share a bounded socket manager across reconnects?
4. **Network handoff policy:** On Wi-Fi ↔ cellular switch, should the adapter tear down and recreate protected sockets immediately (keeping original TUN blocked) or attempt QUIC connection migration? (Migration typically conflicts with explicit single-network `bindSocket` invariants unless carefully designed.)
5. **Passport visual & motion budget:** What specific visual cues define "realistic skeuomorphic passport" (paper texture, stamp/watermark, spine shadow, lighting) while staying static at idle and maintaining readability in dark mode and `de`/`zh`/`ja`?
6. **Physical handset availability:** When will at least one physical ARM64 Android handset (and ideally a foldable or emulator fold profile) be available for real-network, DNS-leak, PSS, and power acceptance?
7. **Cloudflare Hub coupling:** Are D1 schema migrations or Worker API contract changes required for `8.0.99-LYNX`, and is a staging/preview environment available before production Hub update?

---

## 6. Acceptance Evidence (Scoped by Environment)

### 6.1 Host / Synthetic Server Evidence (Required Before Merge)
- **Synthetic interoperability matrix:** Real local synthetic servers for direct, WSS, split HTTP/2, and HTTP/3 speaking the pinned Gateway `8.0.99-LYNX` framing and TLS 1.3 authentication:
  - Happy path: authenticated readiness receipt, bidirectional data, directional **half-close** (`FIN` without premature full teardown), clean close.
  - HTTP/3 specifics: `GOAWAY` drain (in-flight lower-ID streams finish; new streams rejected/reconnected), `0-RTT` disabled verification, ALPN mismatch rejection, invalid certificate/auth rejection, low-MTU / packet-drop simulation.
  - Cancellation & partial success: `Stop` during DNS bootstrap, during TLS/QUIC handshake, after socket connect but before auth receipt, and mid-stream; assert `Ready` is never emitted on partial success.
  - Bounded resources: goroutine count, open FD count, and heap growth return to baseline across repeated start/fail/stop cycles (with race detector enabled for Go).
  - Socket ordering test: assert `protect()` and physical `bindSocket()` hooks fire strictly *before* outbound `connect`/`WriteTo`.
- **Rust / Android unit & contract checks:** Import validation, encrypted SQLCipher persistence, redacted paginated snapshots, one-use ticket expiry/reuse rejection, strict schema/envelope checks, and Compose state tests verifying `graphicsLayer` idle stability, reduced-motion fallback, persistent module IDs, and `en`/`zh`/`ja`/`de` string completeness.
- **Source & artifact identity:** Exact commit/source pins for Gateway `8.0.99-LYNX`, HyrakenX, Hyraken Pro, Go dependencies (`quic-go`), and Hub; SHA-256, manifest/version/signature verification, and secret-scan receipts for the signed ARM64 Release APK.
- **Cloudflare Hub verification:** Non-secret dry-run/migration verification, Worker binding isolation check (no admin/Portal [REDACTED] to APK), and explicit endpoint smoke test report.

### 6.2 Emulator Evidence (Distinct from Handset)
- Compose UI rendering across light/dark themes, `en`/`zh`/`ja`/`de` locales, large font scales, TalkBack focus traversal, and reduced-motion enabled.
- Foldable posture / `WindowSizeClass` transition checks (single-pane compact vs dual-pane expanded/book posture without interactive controls crossing the hinge).
- Edge-gesture conflict check: system back gesture remains operable alongside interior horizontal page-turn drags.

### 6.3 Physical Handset Evidence (Cannot Be Inferred from Host or Emulator)
- Real cellular/Wi-Fi protection & DNS-leak verification (verifying zero bypass around TUN during loss, cleanup, and reconnect).
- Real carrier/NAT UDP behavior for HTTP/3 (MTU/DF-bit/PMTUD, idle NAT timeout vs `MaxIdleTimeout`/keepalive).
- Measured PSS memory footprint, FD stability, battery/power behavior during idle (confirming zero hidden polling or continuous passport animation), and physical foldable hinge ergonomics if a foldable device is available.
- **Reporting rule:** Until physical handset checks execute, release reports must explicitly label handset DNS, Fold, PSS, and power acceptance as **pending / not verified**.
