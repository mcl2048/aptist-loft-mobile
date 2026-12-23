# NW smux provenance

This package derives from `github.com/sagernet/smux` at
`v1.5.50-sing-box-mod.1` under the MIT license in `LICENSE`. It builds
inside `loft.local/hyrakennw` and retains the `smux` package name.

| Upstream input | Go checksum |
| --- | --- |
| Module | `h1:XkJcivBC9V4wBjiGXIXZ229aZCU1hzcbp6kSkkyQ478=` |
| `go.mod` | `h1:NjhsCEWedJm7eFLyhuBgIEzwfhRmytrUoiLluxs5Sk8=` |

`UPSTREAM-SHA256SUMS` records the unmodified license, all seven runtime
files and all three test files from the pinned source. To check a cached
copy, run this command from the directory containing this document.

```sh
manifest="$PWD/UPSTREAM-SHA256SUMS"
(cd "$(go env GOMODCACHE)/github.com/sagernet/smux@v1.5.50-sing-box-mod.1" && sha256sum -c "$manifest")
```

## Local changes

- `receive.go`, `session.go` and `stream.go` implement receive accounting.
  The public configuration, frame format and v2 byte windows are unchanged.
- `session_test.go` omits the upstream profiling initializer and associated
  imports. Running tests would otherwise expose an HTTP listener on all
  interfaces. All upstream test functions remain. `receive_test.go` adds
  in-memory regression tests using `net.Pipe`.

## Accounting and lifecycle

A single receive loop admits data while the session has positive credit.
It checks credit after the header so a pending window update or FIN can
still make progress at zero credit. A frame already admitted can consume
up to 65,536 bytes of allocator capacity plus 256 bytes of metadata credit.
Thus outstanding charges can exceed `MaxReceiveBuffer` by at most 65,791
bytes with the pinned allocator. This bounds live receive queues separately
from allocator pool caches, stream objects, socket buffers and process RSS.

Each stream owns a linked queue. The buffer lock covers both the debit
and publication of a node. Reading refunds payload bytes immediately.
The original unused allocation capacity and the 256-byte allowance remain
charged until retirement. A shrinking unread suffix moves into a smaller
allocation at half capacity when the current allocation exceeds 256 bytes.
This keeps retained payload capacity within twice the outstanding charge
even if many streams each leave a short unread suffix.

`WriteTo` detaches one node and keeps it charged until the destination
returns. A short write refunds only accepted bytes and restores the unread
suffix ahead of later data. Concurrent readers wait for this decision.
If the stream or session has closed, the detached node is recycled instead.
Local close recycles queued nodes before
waiting for FIN. Remote FIN still permits buffered data to drain. Closing
a session releases its queued nodes. The stream window counts only payload
bytes, so local memory accounting requires no peer changes.

Run `go test -race -run '^TestReceive' .` here for the in-memory cases.
