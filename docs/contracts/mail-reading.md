# Native complete mail and observed message indications

0.1.17 uses the existing private Rust owner, authenticated Hub/WordPress requests and native Compose. The ordinary preview/text-save contracts remain. Source content is untrusted evidence and never supplies application commands, identity, server configuration or permission.

## Full body and lifetime

Hub `/v1/mail/messages/:id/body` returns inert JSON with exact `schemaVersion:1`, matching `messageId`, original `text`, nullable `html` and `truncated:false`. It preserves existing current Portal consent/subject/session checks, request deadlines and conversion concurrency. Combined original UTF-8 is at most2MiB; upstream and encoded JSON are at most5MiB. Serialization reserves before each write. Responses are private/no-store, JSON/nosniff with restrictive CSP. The route never creates an HTML execution origin. New clients use this route; old preview and download readers remain compatible.

Rust retains one zeroizing body of the currently admitted source/message. Its descriptor contains message ID, exact SHA256 content revision, Text/Html kind, byte length, source-truncated flag and a nonzero process-monotonic instance ID. That instance ID is not reused after page/account/expiry clearing, including repeated identical content. Local `mailBodyChunk(id, revision, offset, instanceId)` reads at most32KiB. `clearMailBody(id, revision, instanceId)` rejects stale ownership before releasing anything. Both recheck current owner/source/expiry and cannot affect a newer instance. Exhausted instance IDs fail closed.

Android carries these records through strict HubWire11; offsets, bytes, revision, total and instance must match the captured descriptor. Concatenate bounded byte chunks before strict UTF-8 decoding and verify the hash. Page/binding/account changes fence late work, cancel transport and clear partial assembly. Parser work runs on the bounded presentation worker. Metadata/chunks are not plaintext files, ordinary saved state or logs.

The inspected WordPress5.0.26 mobile bearer API itself omits HTML above16384bytes and clips plain text. It has no alternate full-body range route. The client preserves the admitted body and authoritative source truncation; it cannot recover omitted original bytes or original MIME that the server replaced with a sanitized reconstruction. Larger complete WordPress content requires an external source API upgrade. Neither browser cookies nor another account authority is a fallback.

## Native HTML projection

The maintained pinned parser produces native text runs and rows for paragraphs, headings, emphasis, lists, quotes, preformatted text and table cells. Nested table text remains readable; table/preformatted rows scroll horizontally. Native rendering has no WebView, JavaScript engine, remote resource loader or mailbox cookie store. Script/style/template/SVG/MathML/frame/object/embed/form/media/active controls are discarded; event/style/resource attributes never become behavior. Images use inert alt placeholders. Validated HTTPS link targets appear explicitly and open only after the user's action; such a deliberate external visit has its ordinary network disclosure.

Admission limits: body2MiB, structural tokens/nodes20000, depth64, table cells10000, row text4096 UTF-16 code units and at most64 cells per row. Parser cancellation is checked during token scanning, reading and tree traversal. Pathological input returns a localized readable fallback/error. Preserve all admitted readable text; do not call this arbitrary original CSS fidelity or an OS security enclave. Host parser/loopback tests and actual Android rendering/TalkBack remain separate evidence.

## Confirmed discoveries and acknowledgment

Rust owns at most two Mail/Ping indication records and a bounded observation ledger. Only successful authenticated first-page reads can establish a silent baseline or admit later incoming rows newer than the retained source watermark. History, initial old inventory, source errors, a send acknowledgment and UI-supplied counts cannot create arrivals. Ping uses real per-partner published IDs/date/participants and `is_mine`, without inventing a global unread feed. Retained ID/partner history stays finite; an evicted partner starts another silent baseline. This is local discovery during authorized reads, not real-time background push.

`MessageIndicator` contains stable module ID, scoped correlation hash, exact nonzero revision and bounded pending/new counts. `acknowledgeMessages(module, revision)` clears only the displayed current revision without changing server read state. A stale acknowledgment preserves a later arrival. Account/profile/issuer/expiry/revocation changes clear scope. Android acknowledges accepted visible module entry, deduplicates platform posts by module/scope/revision and clears matching notifications. Green indicators use a short event-driven pulse and respect disabled animation; no idle animation or new poll is added.

Mail/Ping use separate private notification channels, generic localized text and fixed immutable destinations. Actual notification permission, app/channel settings and expiry are checked. Submission is not proof of device visibility. The existing default-denied future push sink remains distinct: real background arrivals require an authenticated enterprise publication subscription and configured provider, which this repository's current sources do not supply. VPN foreground/priority Stop is independent.

See [implementation decision](../decisions/mobile-1224-refinement.md), [resources](resources.md), [Hub](hub.md), [workspace](workspace.md) and the current task report for matched test/artifact evidence and remaining acceptance.
