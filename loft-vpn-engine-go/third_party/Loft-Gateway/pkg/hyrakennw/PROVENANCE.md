# OpenSnell source provenance

Pinned upstream: https://github.com/missuo/opensnell, commit
`49a61f2f6cd94834a0e6256f30ceafa78127219c`, GPL-3.0-or-later.
The original license is retained in `LICENSE.opensnell.md`.

- `obfs/`: copied none/http/tls transport shells, with package/import adaptation,
  full-write wrapping, bounded HTTP headers/bodies and actual Host/SNI checks.
  Bulk TLS headers and payloads share one reusable write; IPv6 HTTP authorities
  are bracketed and invalid request construction returns an error. Hostname and
  IPv4 envelopes keep their copied format. Their emitted transport structure
  remain OpenSnell camouflage; no certificate or real TLS layer is added.
- `upstream/udp.go`, `upstream/protocol.go`, `upstream/socks5/`, `upstream/pool/`:
  copied UDP-over-TCP address/command/reply codecs with only package/import
  adaptation. The outer adapter accepts empty domain datagrams, validates reply
  IPs/ports and retains complete packets on short caller buffers.
- `record.go`: adapted v4 salt16, header7/encrypted23, payload limit `0x3fff`,
  padding interleave and authenticated zero-frame FIN. Fresh hybrid-derived
  ChaCha20-Poly1305 replaces the upstream AES/Argon2 construction completely.
  8.0.72 negotiates padding authentication inside the existing authenticated
  random hello fields. New peers protect all padding as record AAD; old N(W)
  peers retain the original header AAD. The fixed cipher never falls back.
- `native_record.go`: preserves the original native QUIC request header and
  fixed-target/raw-inner forwarding semantics after decryption. Every outer
  datagram in both directions is authenticated/encrypted. Reserved encrypted
  header bytes add bounded fragmentation and target confirmation; no business
  datagram is retried. A lost first packet/ACK cannot strand the destination.

- `websocket.go`, `http_front.go`: optional binary WSS carrier and shared Finance
  cover page. The switch defaults off, and direct none/http/tls uses no real TLS
  or certificate. When enabled, the client verifies the outer edge certificate,
  then uses the same shell, hybrid handshake and records inside WS. Native UDP
  remains a separate encrypted direct entry; CDN UDP uses UDP-over-TCP.
  The outgoing TCP prefix is sliced below TLS/WS. Carrier, key and logical OPEN
  setup each keep an eight-second ceiling within bounded cold establishment;
  direct mode retains its original total ceiling. Atomic opening ownership
  prevents setup cancellation from retiring an already delivered stream.
  8.0.74 lets the client masking buffer hold one complete bounded message;
  batching targets are domain-separated by node and Hydra generation. Flash
  can use a healthy authenticated carrier while the existing bounded standby
  worker establishes keys. Small-process WS stream credit leaves two mux
  frames of receive headroom without increasing the aggregate budget. The
  authenticated wire format, masks, encryption and native entry remain intact.
  Healthy Flash counts the current request toward four-flow expansion; the
  fixed nine-flow cohort retains three ready carriers rather than settling at
  two after asynchronous setup. CUBIC's measured two-flow threshold, Beast,
  pressured selection, admission and cooldown ownership remain unchanged.

- `native.go`, `native_handshake.go`: cached handshake responses are coalesced
  onto one bounded server-entry worker, joined before admission is retired.
  Cancellation uses the same bound-writer mutex as DATA/ACK deadline ownership;
  a late callback cannot alter another session after the shared gate is handed
  off. No business datagram is added to the retransmission queue.

The protocol is independent of OpenSnell and other Hyraken wire versions. It
requires matching N(W) peers; sharing a shell does not imply OpenSnell wire
interoperability. No OpenSnell binary or legacy data cipher is linked.
## 8.0.75-LYNX transport maintenance

The hybrid algorithm and authenticated record format remain unchanged. The
verified WebSocket carrier bounds HTTP response-header plaintext and retires
each completed record's write deadline while preserving caller/control limits.

`mux/` is the complete pinned smux runtime under an N(W)-only import path, with
its original MIT license, source checksums and focused provenance. Its receive
queues account for allocation capacity and metadata, retain short-write tails,
and keep byte-counted v2 windows readable by existing peers. See
[`mux/PROVENANCE.md`](mux/PROVENANCE.md) for the exact resource and lifecycle
bounds. The original external smux dependency used by other GhostX protocols
is unchanged.

## 8.0.100-LYNX · independent multipath and FEC

`bond.go` and `bond_transport.go` implement an opt-in logical connection above
the existing encrypted physical streams. A transcript-bound capability is
required at both endpoints. Three distinct physicals join using a fresh server
secret, and one commit publishes one destination. Closed generations retain
bounded tombstones. Selective endpoint receipts suppress repair; consumption
returns bounded credit. Normal peer closure preserves received DATA/FIN until
the public owner closes the connection and returns admission.

A 32 MiB managed process charges ordinary 1 MiB and opt-in 512 KiB mux
receive windows, plus the existing 512 KiB per-carrier allowance, against the
same 7.5 MiB admission envelope. This lets two independent listeners keep
three carriers each. Larger profiles with room for six ordinary carriers use
their existing receive windows and physical limits. Unused carriers from a
failed bundle are retired. An established client carrier releases its permit
after 90 seconds without active streams; reuse starts a fresh idle interval.

Two systematic symbols and delayed XOR repair use Go's standard constant-time
`crypto/subtle.XORBytes`. Repair has a separate bounded queue, is computed only
when still needed, and never owns TCP/QUIC congestion control. H3 is the actual
QUIC client-to-edge carrier; the origin still uses H2. Direct TCP, WSS, H2 and
H2+H3 retain their original parent-managed endpoint, cipher and shaping owners.
Native UDP is a separate existing transport and is unchanged when disabled.

Tsubasa was consulted as a design reference at commit
`808c8d6b231d4e1fc29f75843717d72ce63227ff` (2026-12-23), with its
PolyForm Noncommercial 1.0.0 restriction recorded. No Tsubasa source, assembly,
binary or dependency is copied or linked. The temporary reference checkout
was removed. Existing OpenSnell/smux notices and compatibility remain applicable.
