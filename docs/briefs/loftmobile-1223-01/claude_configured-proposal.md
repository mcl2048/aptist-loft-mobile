# Claude research proposal

External read-only evidence from `claude-opus-5-6`, high effort, using the user-updated provider `https://aiapi.codes`. The supported `opus` alias resolved to the same actual model. Exit0, elapsed133.5s, one completed turn. Only the sanitized task and supplied architectural facts were sent. Public citations were supplied from model knowledge and require integrator verification.

# Advisory proposal: loftmobile-1223-01

**Status:** proposal only. I used the sanitized task and public knowledge, with no repository access, builds or tests. Public sources are cited from knowledge and were not re-fetched here, so the integrator should check section numbers, library versions and platform limits before adoption.

**Labels**
- **[C]** context reported by the integrator, not verified by me
- **[P]** public source
- **[A]** assumption
- **[R]** recommendation

## 1. Summary of recommendations

1. **Settle N(W) readiness first.** The public client has no non-traffic readiness API [C], yet Ready requires an authentication receipt [C]. If the protocol never acknowledges authentication before user traffic, no client-side adapter can honestly produce that receipt.
2. **Give each physical socket one owner.** For HTTP/3, this means a protected UDP socket, one QUIC transport on it, one HTTP/3 client, and a joined close in reverse order.
3. **Treat the page turn as a finger-driven transition.** It should commit once, run no idle animation, and have a non-gesture equivalent.
4. **Let the passport present state, not create it.** Overview renders the Rust snapshot, and a "valid" stamp appears only for actual Ready.
5. **Identify Gateway by commit and content digest.** The version string `8.0.99-LYNX` alone is insufficient.
6. **Check the APK size against Hub hosting limits early.** Cloudflare Pages has a per-file limit that a multi-runtime APK could exceed.

## 2. Facts with sources

### 2.1 Supplied context [C]

- Rust owns business state, snapshots, encrypted persistence and one-use tickets. Kotlin owns UI, Binder and Android capabilities. Go owns the source-pinned transport adapter in one private VPN service.
- Sockets must be bound/protected before use. Fake-IP DNS and RTC enforcement precede all transports. TUN stays blocked during loss and cleanup.
- Ready requires real authentication, TUN and protection receipts, plus joined pending owners.
- The N(W) client supports direct, WSS, split HTTP/2 and HTTP/3. Its reference H3 path assumes a managed UDP bridge.
- No handset is confirmed. The Hub uses public Pages, a private Rust Worker service binding and D1.

### 2.2 Android VPN and packaging [P]

- `VpnService.protect()` keeps a socket's traffic outside the VPN and returns a success value that must be checked. [VpnService](https://developer.android.com/reference/android/net/VpnService)
- `Network.bindSocket()` binds a socket to a specific network; the socket must not already be connected. [Network](https://developer.android.com/reference/android/net/Network)
- Apps targeting Android 14+ must declare foreground service types. `systemExempted` lists VPN apps among eligible uses. [FGS types](https://developer.android.com/about/versions/14/changes/fgs-types-required)
- Some Android 15+ devices use 16 KB memory pages, which affects native library alignment. [Page sizes](https://developer.android.com/guide/practices/page-sizes)
- `apksigner` verifies APK signatures and reports certificates. Alignment must precede signing. [apksigner](https://developer.android.com/tools/apksigner)

### 2.3 Compose, accessibility and foldables [P]

- Compose has composition, layout and drawing phases. Deferring reads to a later phase, such as through lambda-based `graphicsLayer`, can avoid recomposition. [Phases](https://developer.android.com/develop/ui/compose/phases), [performance](https://developer.android.com/develop/ui/compose/performance/bestpractices)
- `graphicsLayer` supports rotation, camera distance, transform origin, clipping and alpha. [Graphics modifiers](https://developer.android.com/develop/ui/compose/graphics/draw/modifiers)
- `PagerState` distinguishes current, target and settled pages. [Pager](https://developer.android.com/develop/ui/compose/layouts/pager)
- Pointer events pass through Initial, Main and Final passes, and consumption coordinates competing handlers. [Gestures](https://developer.android.com/develop/ui/compose/touch-input/pointer-input/understand-gestures)
- System back uses both side edges, and gesture exclusion is limited in size. [Gesture navigation](https://developer.android.com/develop/ui/views/touch-and-input/gestures/gesturenav)
- `ValueAnimator.areAnimatorsEnabled()` reports whether animators are enabled system-wide. [ValueAnimator](https://developer.android.com/reference/android/animation/ValueAnimator)
- `FoldingFeature` exposes state, orientation, bounds and whether the fold separates the window. [Fold-aware apps](https://developer.android.com/develop/ui/compose/layouts/adaptive/foldables/make-your-app-fold-aware)
- WCAG 2.2 covers contrast (1.4.3, 1.4.11), alternatives to path gestures (2.5.1) and dragging (2.5.7), and interaction-triggered animation (2.3.3, AAA). [WCAG 2.2](https://www.w3.org/TR/WCAG22/)

### 2.4 Go ownership and cancellation [P]

- `Dialer.Control` and `ControlContext` run after socket creation and before dialing. `ListenConfig.Control` runs before binding. After a successful `DialContext`, context expiry does not affect the connection. [net](https://pkg.go.dev/net)
- Closing a `net.Conn` unblocks pending reads and writes. Deadlines are absolute times. [net.Conn](https://pkg.go.dev/net#Conn)
- After a TLS write timeout, the TLS state is corrupt and later writes fail. `CloseWrite` closes only the write side. [crypto/tls](https://pkg.go.dev/crypto/tls#Conn)
- A `RoundTripper` may close the request body in another goroutine after `RoundTrip` returns, so return is not proof of completion. [RoundTripper](https://pkg.go.dev/net/http#RoundTripper)
- `http.Transport` can retry some requests after network errors, depending on idempotency and body replayability. [http.Transport](https://pkg.go.dev/net/http#Transport)

### 2.5 Protocols [P]

| Topic | Requirement or property | Source |
|---|---|---|
| TLS closure | `close_notify` closes the sender's write direction; the read direction may remain open | [RFC 8446 §6.1](https://www.rfc-editor.org/rfc/rfc8446#section-6.1) |
| TLS 0-RTT | Weaker replay protection; needs an application profile | [RFC 8446 §8, App. E.5](https://www.rfc-editor.org/rfc/rfc8446#section-8) |
| WebSocket | Client frames are masked; no data frames may follow Close, so there is no native half-close | [RFC 6455 §5, §7](https://www.rfc-editor.org/rfc/rfc6455) |
| HTTP/2 | Per-stream half-closed states, flow control, GOAWAY and rules for safe retry | [RFC 9113 §5.1, §6.8, §6.9, §8.7](https://www.rfc-editor.org/rfc/rfc9113) |
| HTTP/3 connection | Uses ALPN `h3`, authenticated authority and SNI; UDP blocking can prevent connection | [RFC 9114 §3](https://www.rfc-editor.org/rfc/rfc9114#section-3) |
| HTTP/3 lifecycle | Defines request cancellation/rejection, GOAWAY and resource-exhaustion concerns | [RFC 9114 §4.1.1, §5.2, §10.5](https://www.rfc-editor.org/rfc/rfc9114) |
| QUIC | Client Initial datagrams need at least 1200 bytes of UDP payload | [RFC 9000 §14.1](https://www.rfc-editor.org/rfc/rfc9000#section-14.1) |

### 2.6 quic-go [P]

- One `net.PacketConn` must be handled by only one `quic.Transport`. A caller-supplied socket remains the caller's responsibility to close. [quic.Transport](https://pkg.go.dev/github.com/quic-go/quic-go#Transport)
- `http3.Transport` accepts a custom dial function. Without one, it creates its own UDP socket, which would bypass LOFT's protection step. [http3](https://pkg.go.dev/github.com/quic-go/quic-go/http3#Transport)
- Closing a QUIC stream closes only its send direction. The receive side must be read to completion or cancelled. [Streams](https://quic-go.net/docs/quic/streams/)
- `quic.Config` exposes handshake and idle timeouts, receive windows and incoming stream limits. [quic.Config](https://pkg.go.dev/github.com/quic-go/quic-go#Config)

API names have changed between quic-go releases, so check them against the version Gateway pins.

### 2.7 Cloudflare [P]

- Service bindings let one Worker call another without a public URL. [Service bindings](https://developers.cloudflare.com/workers/runtime-apis/bindings/service-bindings/)
- Pages has a documented per-asset size limit (25 MiB to my knowledge). [Pages limits](https://developers.cloudflare.com/pages/platform/limits/)

## 3. Assumptions

| ID | Assumption | If false |
|---|---|---|
| A1 | "Reader" describes the page-turn style, applied to main module tabs | Gesture host and tests change; passport Overview is largely unaffected |
| A2 | "Protocol sources are the local Gateway" makes its link grammar and wire behavior authoritative | A separate specification and conflict rule are needed |
| A3 | "WebSocket" means the Gateway's WSS mode; plaintext WS is excluded | Security review is needed before allowing plaintext |
| A4 | Small additive readiness/socket hooks are acceptable in Gateway, or as a reviewed pinned patch | Native Ready may be unachievable for N(W) |
| A5 | HyrakenX and Hyraken Pro have identifiable source trees and release rules | Item 3 cannot be scoped or verified |
| A6 | The existing Android signing identity is available to the integrator | An in-place update cannot be delivered |
| A7 | "Latest Gateway" means a revision frozen for this task | Synchronization becomes a moving target |

## 4. Proposed design

### 4.1 Link import [R]

- Derive the grammar from Gateway's parser and shared test vectors. Do not infer it from sample links.
- Parse in Rust into a typed, versioned node. Kotlin passes bounded text and displays redacted results.
- Bound total length, field lengths, nesting and decoded size before allocation. Reject duplicate security-relevant fields, invalid ports, ambiguous hosts and unknown transport modes.
- Preserve the distinction between dial address, TLS server name, HTTP authority and path. Never silently repair one from another.
- Do not accept a link option that weakens certificate verification unless Gateway defines it and the user explicitly approves it.
- Persist atomically. For multi-link imports, return a result per entry and state whether valid entries were saved.
- Keep raw links and credentials out of logs, crash text, screenshots and evidence.

### 4.2 Readiness [R]

Separate these receipts, each bound to the attempt generation and node digest:

1. Physical network captured
2. Socket bound and protected
3. Transport handshake completed and peer identity verified
4. N(W) authentication accepted by the server
5. TUN established with DNS and RTC enforcement active
6. No unjoined pending owner

A TLS handshake, HTTP 200 or WebSocket 101 proves receipt 4 only if Gateway's protocol defines it that way.

**Options, in preferred order**
- **Additive Gateway API:** exposes an existing server acknowledgement without sending user traffic.
- **Reviewed adapter patch:** the same behavior, pinned with its own digest and an upstreaming plan.
- **Versioned protocol addition:** needed if no acknowledgement exists on the wire. Older servers must yield an explicit "authentication unconfirmed" result, not Ready.

A disguised probe to a third-party site is not recommended. It creates undisclosed traffic and conflates destination reachability with authentication.

### 4.3 Socket and completion ownership [R]

**All modes**
- Resolve the node name through the captured physical network, then dial explicit addresses. TLS identity still uses the configured server name.
- Bind and protect inside the pre-connect hook. A false or late result closes the socket.
- Disable environment proxies and automatic redirects, so credentials and sockets cannot take an unreviewed path.
- Check the generation before publishing any result. A late success from a cancelled attempt is closed and joined.

| Mode | Ownership and half-close considerations |
|---|---|
| Direct | One stream owner. Map write closure only as Gateway defines it. |
| WSS | One serialized writer and bounded messages. Use Gateway's in-band end marker if one exists; otherwise report half-close as unsupported. |
| Split HTTP/2 | One session owner joins upload, download, request-body closure and response-body closure. Failure of either half resolves the pair. |
| HTTP/3 | Protected UDP socket → single QUIC transport → HTTP/3 client → streams. Close in reverse and join the read loop before releasing the socket. |

For HTTP/3, replace the managed UDP bridge with the protected socket only after confirming what the bridge provides, such as packet boundaries, address mapping or lifecycle. Do not silently fall back from HTTP/3 to another mode unless the node's policy permits it and the UI shows the effective transport.

### 4.4 Cancellation and partial success [R]

- Stop first revokes permission to publish Ready, then cancels dialing, unblocks I/O by deadline or close, and joins owners on the reserved worker.
- Cancellation requested and cleanup completed are separate states. A timeout must not be reported as completion.
- If a protection callback is stuck, its owner remains pending and TUN remains blocked.
- If one split HTTP/2 half succeeds, the attempt is not Ready. Close both halves and retry only with a new session identity.
- Do not automatically replay application bytes after an ambiguous failure. Keep TLS/QUIC early data disabled unless Gateway has a reviewed replay profile.
- Network loss invalidates receipts from the old network. Reconnection repeats binding, protection and authentication.

### 4.5 Resource bounds [R]

Define reviewed limits for:
- concurrent dials, sessions and streams
- queued packets and bytes per direction
- header, frame and message sizes
- QUIC stream and connection receive windows
- handshake, idle, write and cleanup deadlines
- retry count and backoff

Queues need an explicit full-queue policy: backpressure for streams and documented drops for datagrams. Any keepalive should be protocol-required, visible in configuration and stopped with its owner. Server-class window defaults should not be adopted without memory measurement on Android.

### 4.6 Page turn [R]

- Use stable module IDs as the source of truth, never page positions.
- Drive one progress value from the drag. Rotate a leaf around its spine, with restrained shading and a clipped back face. Read progress in the layer or draw phase.
- Commit once on settlement, using distance and velocity thresholds. Cancelled drags return to the original tab. Vertical scrolling, sliders, text selection and nested horizontal content take priority.
- Leave system back edges alone rather than relying on exclusion zones.
- Keep visible tabs as the non-drag alternative, with equivalent accessibility actions. When animations are disabled, switch directly or with a minimal fade.
- Start no VPN, import or refresh work because a page is partly visible.
- During a turn, apply the stricter window protection of the two pages before the destination is drawn, and hold it until the outgoing page is gone. Use a neutral paper back instead of bitmap captures of sensitive content.
- On fold, rotation or resize, cancel to the last committed tab. Align the spine to a separating vertical fold; otherwise use a single leaf.

### 4.7 Passport Overview [R]

- **Identity page:** profile, selected node alias, effective transport and app version, with no credentials.
- **Visa page:** Ready, connecting, blocked, stopping and failed states. Each uses text and an icon as well as color.
- **Stamps:** recent factual events from the snapshot, visually distinct from current state.
- Use an original LOFT design without national emblems, real passport layouts or machine-readable zones that suggest an official document.
- Put live text over quiet paper texture. Support light/dark themes, en/zh/ja/de, large fonts and Fold panes without shrinking text to preserve the illustration.

### 4.8 Product synchronization and Hub [R]

- Produce a parity table for Gateway, HyrakenX, Hyraken Pro and LOFT mobile covering link fields, transport modes, authentication, closure, limits and defaults. Mark each row identical, intentionally different or missing.
- Reuse shared vectors instead of copying undocumented behavior.
- Publish the APK before switching Hub metadata, so metadata never points to a missing or mismatched file. Keep the previous release as the rollback target.
- If the APK exceeds the Pages limit, the hosting change needs explicit approval because it alters the existing architecture.

## 5. Risks

| ID | Severity | Risk | Triggering condition | Mitigation |
|---|---|---|---|---|
| R1 | Critical | False Ready | Transport handshake is treated as N(W) authentication | Section 4.2 receipts; negative-credential test per mode |
| R2 | Critical | Traffic leak or VPN loop | A library creates its own socket, or protection fails or is late | Mandatory socket factory; fail closed; packet-level evidence |
| R3 | Critical | Unblocked traffic during loss or stop | TUN is released before owners are joined | Hold the block through cleanup; fault injection |
| R4 | High | Use-after-close or stuck Stop | HTTP body, QUIC loop or callback outlives its request | Explicit joins; reserved worker; bounded deadlines |
| R5 | High | Duplicate or truncated data | Ambiguous retry, or incorrect half-close mapping | No replay; per-mode closure tests |
| R6 | High | Credential disclosure | Link appears in logs, page bitmap or unprotected transition | Redaction; no captures; stricter-page protection |
| R7 | High | Products diverge from Gateway | Version label is reused, source is dirty, or Gateway advances mid-task | Frozen commit and digest; parity table |
| R8 | High | APK cannot update existing installs | Wrong certificate or non-increasing version code | Compare against the published APK before release |
| R9 | High | Native library fails to load | 16 KB-page device with incompatible alignment | Inspect every packaged library; run on a 16 KB target |
| R10 | Medium | Memory growth | Large QUIC windows, slow reader or unbounded queue | Bounds, slow-peer tests and soak evidence |
| R11 | Medium | HTTP/3 fails on some networks | UDP blocked or path MTU constrained | Clear error; no silent fallback |
| R12 | Medium | Gesture conflicts | Edge back, nested horizontal scroll or fold during drag | Arbitration rules; cancel to committed tab |
| R13 | Medium | Decoration obscures state | Low contrast, long German text or large font | Text-first layout; theme/locale/font matrix |
| R14 | Medium | Broken download | APK exceeds Pages limit, or metadata is published first | Early size gate; ordered publication and rollback |

## 6. Proposed task wording

```diff
- (1) support Hyraken N(W) link import and reliable native VPN execution for
-     direct, WebSocket, HTTP2 and HTTP3; protocol sources are the local Gateway.
+ (1) Support Hyraken N(W) link import and native VPN execution for direct, WSS,
+     split HTTP2 and HTTP3, using a frozen local Gateway commit and content digest.
+     Ready requires server-confirmed N(W) authentication plus existing TUN,
+     protection and joined-owner receipts. Do not infer it from a transport
+     handshake. Any Gateway hook or patch must be reviewed and pinned. No silent
+     transport fallback, early data or replay after ambiguous failure.

- (2) add left/right reader page-turn gestures to switch tabs, with a realistic
-     skeuomorphic passport effect, and redesign Overview as a passport.
+ (2) Add left/right page-turn gestures between main module tabs [pending user
+     confirmation], with a realistic passport-leaf effect, and redesign Overview
+     as an original LOFT passport. Keep visible tab controls, system back,
+     reduced-motion behavior, sensitive-window protection and Fold-safe layout.
+     No idle page animation.

- (3) synchronize HyrakenX and Hyraken Pro with latest Gateway.
+ (3) Synchronize HyrakenX and Hyraken Pro with the same frozen Gateway revision,
+     recording parity and approved differences per product.

- Deliver signed ARM64 Release APK, update existing Cloudflare Hub, verify and
- push source.
+ Deliver an ARM64 Release APK signed with the existing identity, update the
+ existing Cloudflare Hub, verify the downloaded artifact and push source.
+ Report host, emulator and handset evidence separately, and list untested scope.
```

## 7. Unresolved questions

**Blocking**
1. Does the N(W) server acknowledge authentication before user traffic in every mode? If not, may the protocol be extended?
2. Which exact Gateway commit is authoritative, and is its working tree clean?
3. May Gateway be modified, or must hooks live in an adapter patch?
4. What do "HyrakenX" and "Hyraken Pro" cover here: source, configuration, released binaries or all three?

**Needed before the affected work is finalized**

5. Does "reader" mean main module tabs, a document reader or both?
6. What does the managed UDP bridge do beyond providing a UDP socket?
7. How does each mode represent half-close, UDP packets and terminal errors?
8. Should bulk link import save valid entries when others fail?
9. Is the existing signing key available, and what is the highest published version code?
10. Does the expected APK fit the current Hub hosting path?
11. Which remotes and branches are authorized for source push?
12. Will a physical ARM64 handset, and ideally a foldable, be available?

## 8. Acceptance evidence

No item below has been executed by this unit.

### 8.1 Interoperability with synthetic servers

Run the pinned Gateway server implementation with synthetic credentials and a private test certificate authority. A mock written from the client's assumptions is useful for faults but does not prove interoperability.

| Case | Direct | WSS | Split H2 | H3 |
|---|---:|---:|---:|---:|
| Valid link, authentication, two-way TCP and supported UDP | ✓ | ✓ | ✓ | ✓ |
| Wrong credential never reaches Ready | ✓ | ✓ | ✓ | ✓ |
| Wrong certificate name or untrusted issuer rejected, where TLS applies | ✓ | ✓ | ✓ | ✓ |
| Cancel during DNS, protection, handshake and authentication | ✓ | ✓ | ✓ | ✓ |
| Half-close matches the documented mode | ✓ | ✓ | ✓ | ✓ |
| Slow peer stays within configured bounds | ✓ | ✓ | ✓ | ✓ |
| Server loss keeps TUN blocked | ✓ | ✓ | ✓ | ✓ |

**Mode-specific faults**
- **WSS:** rejected upgrade, oversized message, abrupt close
- **Split HTTP/2:** upload-only success, download-only success, GOAWAY, stalled flow control
- **HTTP/3:** UDP blocked, stream reset, GOAWAY, idle timeout, packet loss, late handshake after Stop

### 8.2 Evidence by scope

| Scope | Can support | Cannot support |
|---|---|---|
| Host tests | Parsing, protocol interoperability, cancellation, race checks and bounds | Android protection, TUN behavior or gesture feel |
| Emulator | VPN lifecycle, UI, accessibility, themes, fold postures and 16 KB image checks | Real radio handover, vendor power policy or handset performance |
| ARM64 handset | Actual APK installation, network changes, leak checks, gestures and frame timing | All devices, networks or long-term production stability |

If the emulator runs a different CPU architecture build, its result does not validate the ARM64 Release APK. Without a handset, that scope must be reported as **not verified**.

### 8.3 Required records

- **Import:** Gateway-derived valid, invalid, boundary and duplicate-field vectors; redaction check.
- **VPN:** ordered receipts with attempt generation; evidence that every node socket was protected; IPv4, IPv6, DNS and RTC leak results during start, loss and stop.
- **Cleanup:** repeated start/stop with no remaining owners, sockets or late Ready event, plus memory trend.
- **UI:** commit/cancel gestures, edge back, nested scrolling, TalkBack, animations disabled, large font, both themes, all four languages and fold changes mid-turn.
- **Performance:** release-build frame timing during turns, and no continuing frames caused by the page effect after settlement.
- **Source identity:** commit and content digest for Gateway, each product and any patch; dependency lock state; toolchain versions.
- **Artifact identity:** APK SHA-256, size, package name, version code, certificate digest, ABI list and native alignment. Upgrade over the prior release must preserve encrypted nodes.
- **Hub:** a fresh public download whose hash matches the signed APK, matching metadata, a private Worker not directly exposed, and a named rollback release.
- **Push:** remote commit IDs match the revisions used for the build, with no secrets included.

### 8.4 Completion rule

Mark each requested item **verified**, **implemented but not verified in a named scope**, or **blocked**. Neither a successful build nor a completed handshake is sufficient evidence for reliable VPN execution.