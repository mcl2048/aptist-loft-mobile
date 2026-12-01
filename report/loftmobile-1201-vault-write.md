# LOFT 0.1.12-LYNX · My Vault readable records and default read-only editing

The user reported unreadable names and fragmented field navigation, then requested an independent default-on “Read-only sync” switch. This release groups each record into credentials, TOTP setup, notes, card/profile and custom-field sections. List/detail titles honor legacy label/title/name aliases and use localized fallback/type/date presentation. Every original field remains reachable through the full-field/raw viewer.

The current WordPress session stores its write authority in the existing encrypted session record. Old records and fresh sign-ins default to false. Switching read-only off enables editing only after the current server grants that bearer permission. Switching on commits local disable and invalidates pending grants/writes before remote revocation. The page lease and account scope fence old UI, Binder work and server responses.

Save is explicit. The editor sends at most64 changed leaves in a32KiB UTF-8 body, with source ciphertext revision, mandatory If-Match and a random operation ID. It never uploads a whole vault and exposes no permanent deletion. Unchanged unknown JSON values remain raw; large notes are never clipped silently. Oversized edits are rejected clearly. A409 retains the draft and blocks resubmitting to positional IDs until explicit discard/review of a fresh source. The last16 operation receipts commit atomically with the encrypted source to resolve lost responses without duplicate creation or appended fields.

The preceding500incident was caused by absent production ctype. The exact matching extension is installed and PHP4.7.1/LOFTOS5.0.14 removes that optional dependency. Original production ciphertext was compared unchanged, and a589-record/43-folder complete backup was exported and verified in a root-only recovery directory. This release builds on that server fix; all write tests use disposable synthetic accounts, never production records.

Final validation and signed artifact identity will be appended after final source checks.


Validation before final packaging:

| Boundary | Executed result |
| --- | --- |
| Rust workspace / fmt / all-target Clippy |154 tests passed, no failures; fmt/Clippy passed |
| APP Release JVM |136 tests passed, including4 presentation,4 editor,5 record mapping,4 document and2 request admission tests |
| Foundation JVM |123 tests passed |
| Python / architecture |44 passed; dependency boundary passed |
| Current local WordPress write/read suite |185 assertions passed, synthetic accounts only |
| WordPress6.0.12 compatibility |90 additional write/core/read assertions passed |
| Final actual PHP HTTP→compiled Rust FFI |10 passed, including exact32KiB body with private lease overhead |

The final HTTP harness used PHP source e61bb1d6b6762a429f0320019e5e5e7cda0fb8016a847c61264eba4769c79af4 and host FFI a9b4478b3741fc03b8365e97ceba1441a2d8ed0a33c77bc3890d4b36386fcf83. Its loopback HTTP mapping is test-only; no Android/TLS/VPN execution is implied. The server was installed through WordPress Plugin_Upgrader and atomically deployed as5.0.15 with a rollback directory, unchanged production ciphertext and an unauthenticated write probe denied401.

This release preserves the earlier0.1.11 signed APK until the final0.1.12 candidate passes signature, version, manifest, native alignment and secret checks. The same development signing identity is used. There is no connected physical Android device, so runtime layout, accessibility, enterprise VPN, Fold, Doze, battery and long-duration acceptance remain unexecuted. Host tests do not substitute for those measurements. The existing TOTP setup value is shown/revealed; this reader does not claim a rotating remote TOTP display.

Source checks caught and fixed owner-frame/receipt scope fences and private lease overhead near the HTTP size limit. Native generation was repeated after the lease-boundary correction; final Android packaging will recheck the settled source after UI review. Kotlin JSON lease injection preserves original number text, and the editor refuses unsupported/oversized changes without clipping. New unsafe numeric precision is rejected by PHP to keep legacy backups writable; unknown untouched values remain exact.


Final artifact: `bin/loft.apk`,0.1.12-LYNX/code13,30915962bytes,SHA256 `627292ef30731274091090b5a8fb557a1a48426a839eac8d03f72401b52bdace`. Canonical file passed ARM64-only native ZIP/ELF16KiB alignment, v2/v3 signatures, matching prior development certificate, minSDK29/target36, backup/capture/manifest checks, packaged-native equality and actual index/artifact private-input scanning. [APK verification](../docs/validation/apk-0.1.12-release.json) · [Source/build receipt](../docs/validation/build-0.1.12.json).

Final Android Release checks completed with136APP/123foundation tests passing and0lint errors (63warnings/1hint, including the existing sensitive clipboard constant and dependency/style advisories). The exact final UI/source was rebuilt after review. Cloudflare Worker8f0cd344-2483-4607-804a-c1bddb39f805 and Pages2c2b02bf were deployed through the existing installer, preserving D1 and secrets; descriptor200/unauthenticated Notes401 checks passed. Local synthetic services were stopped after validation, with fixture data/setup/logs and checksum-verified Redis snapshot preserved.
