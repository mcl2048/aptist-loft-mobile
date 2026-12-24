# LOFT Rust framework

This workspace owns client configuration and business state. Core snapshots use schema 3 and node pages use schema 1. The private Android service opens one persistent `AppCore` on its serial command worker. Android supplies system capabilities and Go supplies the engine adapter. Snapshot reads use published memory state.

`loft-core` contains local validation and bounded state. `loft-storage` implements the core repository port using one SQLCipher connection. `loft-ffi` exports the `AppCore` object and records through UniFFI. `loft-bindgen` is the explicit binding generator. Kotlin bindings use `net.aptist.loft.core.generated` and load `loft_ffi`.

Imports accept the Gateway's `socks5://`/`socks://`, `hyrakenx://`, `hyraken-pro://` and `hyraken-nw://` formats. They reject malformed encodings, incomplete credentials, duplicate or unknown query parameters, unsupported options and invalid import materials before committing a node. Deduplication compares normalized configuration without its display label. Rust retains decoded secrets in zeroizing buffers and commits each original validated URI into the encrypted node table. Reopen validates stored rows structurally. Import and VPN admission both check certificate validity against the current clock, while expired stored entries remain visible and removable.

HyrakenX and Hyraken N(W) accept only the literal `multipath=1` to opt in. Omit it otherwise. N(W) requires `elastic_mux=1`, 3–8 connections (default 4) and `udp_transport=tcp` (default). There is no separate `fec` parameter. Pro does not accept either flag. Multipath affects node identity and the private service URI, not the public snapshot. Older readers reject this parameter; remove multipath nodes and confirm the encrypted commit before downgrading.

Hyraken N(W) imports support direct, WebSocket over TLS, HTTP/2, HTTP/3 and explicit dual-edge settings. The selected carrier owns its path, HTTP host and outer TLS name independently of the server address and inner SNI. `edge_http3=1` requires HTTP/2 CDN mode, and dual edge additionally requires `edge_http2_http3=1`. CDN carriers require UDP over TCP. The application UDP range is **0–16,000 bytes** for framed transport or **0–65,507 bytes** for direct native UDP. The service receives all nine normalized base parameters, enabled carrier options and the percent-encoded seed, never a display fragment.

Mobile rejects insecure outer TLS and automatic ECH with `InvalidOption`. Static ECH requires a CDN carrier, DNS outer name and strictly encoded, bounded ECHConfigList (16 KiB decoded). Rust checks list framing and a supported version, not TLS acceptance. An enabled Hydra draft prevents N(W) admission with `UnsupportedNetworkPrivacyPolicy` before ticket creation; the draft remains intact. Import or ticket issuance does not prove carrier readiness, IPv6 connectivity or device acceptance.

Complete-message bodies keep the SHA-256 content revision separate from a nonzero process-monotonic instance ID. Page/account revocation drops data but never recycles IDs, so late chunk reads and clear callbacks cannot access or delete a byte-identical replacement. ID exhaustion fails closed.

Node summaries contain a bounded label, endpoint, protocol and material-presence flag. They omit usernames, passwords, seeds, PEM, keys and original links. Display labels cannot republish the known credentials or a raw link. X's current fixed-target application UDP range is **1–1024 bytes**; Pro's is **0–65,507 bytes**, including empty payloads. SOCKS metadata uses the general UDP ceiling; it does not establish that a particular server supports UDP or encryption.

Server selection stages a strictly parsed HTTPS origin and advances the global configuration generation when the candidate changes. Normalization does not contact the origin or verify TLS, compatibility, identity or enterprise trust. Routing selections remain drafts. Allowlist requires a nonempty effective selection; Exclude accepts an empty set. The two modes use opposite Builder rules and cannot be exchanged in Ready/Blocked receipts. The legacy `connect` validates the target and returns `DataPlaneUnavailable`; the trusted service uses the receipt port below. `stop` is idempotent and retains nodes/preferences. Go/Android own actual data-plane resources.

| Resource | Admission limit |
| --- | --- |
| Raw import and cumulative decoded parsing bytes | 512 KiB each |
| Retained node configuration charge | 8 MiB, plus at most 200 nodes |
| Snapshot node rows | First 50; `node_count` reports the full workset |
| Read-only node page rows | At most 50; fixed offsets 0/50/100/150 within the current workset |
| Label | 64 UTF-8 bytes, no display/control characters |
| Server input | 2048 bytes; ASCII DNS/IP authority only |
| Routing input | 100 names, 255 bytes/name, 4096 aggregate bytes |
| X public server/CA material | 64 KiB per field |
| X client certificate/private key | 16 KiB per field |
| Pro public certificate | 64 KiB |
| PEM certificate blocks | At most 8 per field |
| Private start ticket | At most one current ticket; URI is bounded to 512 KiB and consumed once |

`selectNode` stores a stable explicit choice independently of the active attempt. `selectedNode` can point beyond the first 50 rows. Selection changes advance configuration generation after commit; deleting the chosen node clears it atomically. SQLCipher schema 5 adds singleton tables `local_choice` and `local_exclusions` without extending the strict legacy preferences JSON. Legacy enabled lists remain allowlists until replacement. An exclusion save writes Full/empty for old readers; their subsequent configuration writes invalidate the exclusion generation so it cannot silently return after downgrade. Missing node IDs never select a replacement.

The node charge counts owned configuration capacities and conservative record overhead. It is separate from JVM/Go/allocator overhead, kernel queues and measured process PSS. All mutations validate before updating generation; exhausted counters fail without wrapping. Native callers own their input allocations and must bound their command queue. The service must call synchronous imports on its bounded worker, keep large inputs off Binder, and dispose the core when its owner ends.

`nodePage(offset: UInt, expectedGeneration: ULong): NodePage` exposes every retained node through the existing core owner. Its immutable schema-1 record contains `schemaVersion: UInt`, `generation: ULong`, `offset: UInt`, full-workset `nodeCount: UInt`, at most 50 existing redacted `NodeSummary` rows and `nextOffset: UInt?`. Rows retain import order and stable IDs. The empty directory accepts offset zero and returns no rows or continuation; otherwise an offset must be a 50-row page start smaller than `nodeCount`. Following `nextOffset` visits all four pages of a full 200-node workset.

The query checks the caller's global snapshot generation first, returning `StaleGeneration` after any intervening configuration/lifecycle mutation. Invalid offsets return `InvalidNodePage`, appended to the exported error enum. A poisoned owner returns `StateUnavailable`. Reading a page does not reconcile cancellation, publish a snapshot, advance generation or change VPN state. The read holds the normal mutex only while cloning one page; priority Stop retains its non-waiting `try_lock` path. Android owns bounded page IPC and request/binding ordering; the business snapshot uses schema 3 with its first 50 rows, separate redacted selection and stop/unavailable projections.

Import material checks include strict PEM/DER parsing, validity windows, SAN/SPKI-pin agreement, supplied chain links, X client CA signatures and the client certificate/private-key relationship. They do not implement complete live TLS/PKIX/revocation verification. The actual transport adapter must perform its own full TLS validation and protect/bind actual sockets before it can provide a connection receipt.

The Hub port runs for explicit Account, Mail and Vault actions. A staged origin starts unverified. Successful LOFT compatibility discovery pins the returned Portal issuer for that scope and leaves the enterprise trust field in the framework snapshot unchanged. The app generates a 32-byte proof, sends its SHA-256 challenge to the Hub and hands the Portal authorization URL to the system browser. Manual completion requires the original proof and a matching live Hub receipt. Portal access tokens and client secrets stay with the Hub. The authenticated SQLCipher store restores a durable Hub identity after restart.

The Hub snapshot has its own generation. Candidate changes, a completed sign-in, grant expiry and local logout fence requests across accounts and servers. Durable Hub identity survives the separately scoped Portal mail grant, which remains valid for at most 300 seconds. Local sign-out commits before network logout. The remote revocation outcome is reported separately. Mail access requires explicit consent and exposes bounded read-only inbox and trash pages, native text previews and separately requested content and attachments. Attachment delivery uses the confirmed detail's ID and byte length. The FFI request, raw response and saved-file payload stay in the private service. The existing VPN snapshot schema and input boundaries continue to apply.

The offline vault accepts strict TOTP URIs and Base32 keys, plus password credentials. It lists redacted metadata in 30-entry pages and generates a single code on explicit reveal. Editing, archival and restoration commit locally through the same Keystore-wrapped SQLCipher connection. The transactional schema 1 to 2 migration adds distinct private data records for the vault and durable Hub authorization.

The optional backup uses Argon2id and AES-256-GCM, a 256-bit key, and revision-bound authenticated data. A successful first sync binds unassigned records to the selected origin, issuer and subject. A subsequent three-way merge preserves separate edits and refuses overlapping changes. Crypto computation runs outside the core lock. Result admission rechecks the local vault generation and live Hub scope before any additional request or local commit. [Vault contract](../docs/contracts/vault.md)

Hub `MailBody` requires the admitted message detail. WordPress delivers its available body in the detail response. The private owner retains one zeroizing HTML or text representation, admits at most 2 MiB combined UTF-8 in 5 MiB JSON and returns revision-checked chunks of at most 32 KiB. WordPress source truncation is distinct from preview clipping; omitted source HTML is not recoverable. The body is inert input for Android's isolated renderer, never a browser document. [Service interface](docs/1224-interface.md)

Mail and Ping discoveries come only from authenticated first Inbox or first per-partner conversation reads. A new scope establishes a silent baseline. The bounded session ledger keeps 64 ID hashes per module, 64 Ping partner watermarks and at most 99 pending discoveries per module. Acknowledging an exact displayed revision changes no remote read state. There is no background push subscription or new poll.

The framework also retains the local boundary for software scanning, VPN node QR/file imports and automatic VPN reconnection. Android owns browser and HTTPS capabilities and VPN/TUN handling. See the current task report for live endpoint and device evidence.

The service calls `beginVpn(nodeId, expectedSnapshotGeneration)` after a valid Android permission ticket. Its opaque `VpnStartTicket` freezes node/draft scope, then accepts one `freezeEffectivePackages` and one actual `freezeNetworkScope`. The service obtains bounded `canonicalNetworkPolicy` for Go installation before consuming single-use `takeRawNode`. The canonical credential URI stays service -> Go only, never in a record, Binder reply, UI or log. `markVpnReady` requires the matching attempt/policy/UID scope, consumed configuration, exact effective packages, authenticated/transport/TUN/socket facts, actual DNS/RTC/profile enforcement and platform IPv4/no-bypass/IPv6 confirmations. Only then does Rust publish `Connected`, `appliedRouting` and active privacy protection.

The [network privacy contract](docs/network-privacy-contract.md) adds a Rust-owned DNS/RTC policy draft and independent epoch, one-use actual UID-scope freeze, bounded canonical Go configuration and exact policy/capture/enforcement receipts. Default DNS is explicitly synthetic node-domain/Fake-IP routing, not a verified resolver answer; Hydra is disabled unless explicitly selected. Saved policies do not overwrite an applied attempt. Static capability/configuration flags never establish effective protection, Stop/poison retract it, and actual Go/Android DNS/RTC/UID-scope/device evidence remains separate from Rust reducer tests.

Connection attempt IDs are separate from later configuration generations, so adding guest nodes or staging a Portal server does not replace an existing VPN. A pending/active target cannot be removed; drafts never rewrite confirmed routing. Failed attempts fence readiness. `markVpnBlocked` requires actual original-TUN-held and forwarding-disabled proof and publishes its held scope, including failures before connected readiness. `confirmVpnStopped` clears that scope only after Android closes the original PFD and Go confirms its duplicate/resources were released. Old callbacks are rejected.

Priority `beginVpnStop` sets an atomic cancellation fence and returns without waiting for a held normal Rust mutex. Android cancels Go/FD owners immediately and reconciles a stopped receipt after its start/stop actor quiesces. If preparation was concurrent, it rechecks the captured attempt before confirming; stale receipts never close a newer attempt. Cancellation works at counter exhaustion without admitting a wrapped generation. The infallible query reads immutable published metadata; poison projects `Unavailable` and clears confirmed active/applied state, while pending priority cancellation projects `Stopping`.

Global generation can remain equal during a priority/unavailable projection, particularly at exhaustion. The service's single bounded transport capture sequence is reserved before reading `snapshot()`, so a late earlier `Connected` capture cannot replace a newer `Stopping`/`Unavailable` frame. That sequence is transport ordering, not another business state machine. The consumer regression belongs to Android's boundary tests.

From this directory, using the pinned Rust 1.100.0 toolchain:

```sh
cargo test --workspace --locked --no-fail-fast
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo build -p loft-ffi -p loft-bindgen --locked
target/debug/loft-bindgen generate target/debug/libloft_ffi.so --language kotlin --config bindings/uniffi.toml --out-dir target/generated/kotlin --no-format
```

UniFFI 0.32 uses a global CLI config. `bindings/uniffi.toml` supplies explicit crate roots; `crates/loft-ffi/uniffi.toml` supplies the single Kotlin configuration, including immutable `val` records. Default Cargo metadata discovery is disabled so generation can also run from the repository root with absolute paths. Generated/native artifacts remain build output.

`AppCore.openPersistent(databasePath, key, allowCreate)` opens device-local configuration for the private Android service. The in-memory `AppCore()` supports host callers and tests. `close()`/`destroy()` dispose the native handle and its SQLCipher connection. `stop()` requests VPN cancellation. Numeric fields are `UInt`/`ULong`. Flat `CoreException` subclasses carry empty messages and select localized resources. Rust expected failures carry no attacker-provided text. Poison denies ordinary mutations with `StateUnavailable`, while priority cancellation remains available and queries never recover a possibly partial `Connected` state.

ARM64 Android compilation and 16 KiB ELF alignment are owned by the repository's native build script. Binding generation and native library must use the same UniFFI version. Host tests, generated Kotlin, APK compilation and actual device/72-hour/traffic/battery acceptance are separate evidence; see [validation](docs/validation.md).

