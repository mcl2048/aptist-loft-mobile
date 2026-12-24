# Hyraken N(W) mobile integration

Current0.1.17 input is completed/pushed Gateway TKN-1224-04 at `b376ab0606b74112eb6b6566743b9b8121dd4b8f`,8.0.103-LYNX. Subsequent05 is outside the selected pin. Literal optional `multipath=1` requires elastic mux,3–8 connections and framed UDP; its three protected authenticated carriers use Bond/systematic FEC. Each Bond TCP flow adds1MiB inside the shared dynamic ledger, and reservations remain through actual joins. Cohort failure revokes readiness and preserves blocked-TUN recovery; transparent replay and independent-radio migration are not claimed. Source/host tests and final artifacts are recorded in the current report. The0.1.16 introduction below retains its original source scope.

Task `loftmobile-1223-01` adds Hyraken N(W) to the existing Rust-owned configuration and private Android VPN service. The protocol input is Gateway `c3d18da8127eee2b3cc5ddb9da23e02f4e913fe8`, version `8.0.99-LYNX`. The portable client comes from `pkg/hyrakennw`. Source hashes and mobile changes belong in the Go source lock.

## Import and durable state

Rust appends `HyrakenNw` to the existing protocol enum. Existing variants retain their order. The guest repository retains its current schema, stable IDs, order and allocator. An imported link passes the ordinary preview and confirmation flow, then commits through SQLCipher before publication. Immutable directory snapshots contain redacted metadata. The normalized, label-free link enters the existing single-use service ticket after the routing and privacy freeze.

The link authority is `hyraken-nw://<percent-encoded seed>@<host>:<port>`. The decoded seed has 32–256 UTF-8 bytes with bounded escape decoding, no controls and no surrounding whitespace. The parser rejects duplicate decoded keys, unknown fields and inconsistent carrier options. Bracketed IPv6 imports retain the existing runtime capability boundary.

| Field | Values and default |
| --- | --- |
| `sni` | Inner identity, defaults to the endpoint |
| `obfs` | `none`, `http`, `tls`, default `tls` |
| `mode` | `flash`, `beast`, default `flash` |
| `bandwidth_mbps` | 0–100000, default 0 |
| `connections` | 1–8, default 4 |
| `elastic_mux` | 0 or 1, default 0 |
| `engine` | `ghostx` or `naive`, default `ghostx`, selects the same mobile owner |
| `udp_transport` | `tcp` or `native`, default `tcp` |
| `traffic_profile` | `auto`, `gaming`, `streaming`, `web_browsing`, `wechat_voice`, default `auto` |

The canonical service URI emits these nine base fields and the active carrier fields. WebSocket uses `websocket_cdn_mode=1` with `ws_path`, `ws_host` and `ws_server_name`. HTTP2 uses `http2_cdn_mode=1` with `h2_path`, `h2_host` and `h2_server_name`. HTTP3 additionally sets `edge_http3=1`. Explicit dual mode adds `edge_http2_http3=1`. WebSocket and HTTP2 carriers are mutually exclusive. CDN carriers use framed application UDP.

Paths have at most 256 UTF-8 bytes, start with `/` and exclude controls, spaces, query/fragment delimiters and backslash. Physical endpoint, inner identity, outer TLS name and HTTP authority retain their distinct roles. The default paths are `/hyraken.nw/ws` and `/api/v1/stream`.

Mobile TLS verification is required. `allow_insecure=1` returns the existing typed option error. ECH uses an explicitly supplied standard-base64 `ech_config`, bounded to 16 KiB decoded, with complete list framing and a supported entry. Go validates the actual TLS configuration. Automatic ECH discovery lacks the current Android managed bootstrap capability and returns a typed option error. Enabled Hydra requires a matching applied proof and uses the existing unsupported-policy admission when that proof is unavailable.

## Authenticated transport and ownership

The shared transport layer installs the current privacy policy before starting the selected protocol. All node sockets use the captured physical network, bounded node candidates and protection before use. Business domains are restored from current Fake-IP leases and forwarded as original names. The [shared privacy contract](network-privacy.md) governs DNS and RTC admission.

Preparation completes the existing seed-authenticated handshake and record/mux admission without opening an unrelated business destination. The prepared carrier remains owned until delivery or joined closure. Dedicated nonelastic mode retains its authenticated liveness owner independently of normal business-flow retirement. Current-owner loss revokes readiness and privacy proof before recovery. Temporary candidate failure uses the existing bounded opening deadline and joins the failed candidate before its successor. Authentication, certificate and protection failures are terminal.

HTTP3 owns a protected fixed-peer UDP socket, one QUIC transport and one HTTP3 client for the carrier GET and ordered POSTs. Explicit HTTP3 permits its selected UDP path. Explicit dual mode additionally authorizes the selected HTTP2 path. Each split carrier retains its body, response, transport and receive-window owners through their final completion. Late callbacks cannot publish readiness after cancellation or ownership retirement.

Application UDP is 0–16000 bytes for framed N(W), and 0–65507 bytes for direct native UDP. Empty packets are valid. The existing shared association and byte budget also covers N(W). Physical admission charges pending, active, liveness and retiring owners. Receive windows and transport queues need explicit charges within the [resource contract](resources.md). Actual final values and exercised capacity belong in the release receipt.

Stop ingress fences and cancels immediately. Closure and joins execute on the reserved worker. Go duplicate-TUN closure and Android original-TUN closure retain separate receipts. A timed-out caller retains pending ownership until completion.

## Upgrade and rollback

The new reader opens earlier guest data and existing three-protocol links. Earlier binaries reject persisted N(W) rows during restoration. Remove N(W) nodes with the current application and confirm that removal has committed before an application downgrade. Preserve the original signing identity and encrypted store when applying that procedure. Existing IDs and the allocator remain durable after removal. The task report records the actual reader and artifact verification scope.

## Acceptance

Verification covers browser/PHP-shaped import, encrypted reopen and the actual service ticket, then actual synthetic direct/WSS/H2/H3 peers, original-hostname forwarding, TCP half-close, UDP boundaries, strict/dual carrier selection, trust/protection errors, weak-network candidates, loss, overload and joined Stop. Source tests, Android API execution and physical ARM64/Fold/power/long-run acceptance retain their own identities and scope.
