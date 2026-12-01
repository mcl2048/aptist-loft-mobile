# LOFT0.1.13-LYNX · My Vault folder workspace

Current task: the new PHP `loftphp-1130-02` input, explicitly clarified by the user as a mobile APP UI improvement. The implementation targets a collapsible left folder selector with real names, automatic incremental record loading and a redesigned My Vault workspace. PHP's web interface remains unchanged; the server only adds scoped read APIs needed to avoid full-vault downloads for filtering and folder-name resolution.

The APP uses actual server folder names and colors, with All/Unfiled and named folder filters. A continuous wide viewport has a228dp collapsible rail; physically separated hinge panes stay bounded, and narrow/tabletop views use a left overlay. Detail sections show resolved folder names. Records and directory rows use stable keys with near-edge append/prepend, explicit retry and a bounded200-row rolling window, allowing traversal back to evicted pages. A complete refresh resets positional folder selection to All before a new source revision can be used.

Rust keeps only ten page descriptors and200 admitted record IDs plus one selected detail pin. Late account/filter/revision responses cannot publish in another scope. Existing default-on read-only mode, protected editor, exact field patching, If-Match and operation receipts remain intact. No production data migration, folder renaming or authenticated production test write is part of this task.

Local validation and final artifact/deployment identities will be recorded after settled-source checks. Physical Android, Fold, TalkBack, VPN, power and long-duration acceptance are not inferred from host tests.


Validated server/Rust boundaries:

- Rust workspace159 tests passed; fmt and all-target Clippy warnings-denied passed. Targeted cases traverse10001records and589folders with bounded page indexes, retain selected detail/edit admission after page eviction, reject malformed/duplicate/cross-filter continuations and preserve write replay admission after source windows clear.
- PHP folder HTTP39 checks on WordPress6.9.12 and39 on6.0.12 passed. Existing write/read/core/no-ctype regressions137 passed. The final PHP key source hash is365fd1c0358dc5dbf51aa775f8a4d5d73f7a7bc3d4bb42840bba4eb6a12507e2.
- Actual PHP→current host Rust FFI8 checks passed, covering real Unicode names,43folder20/20/3 pages,61filtered20/20/20/1records, older visible record detail admission,41detail folder names with backward navigation, unfiled and full-refresh reset. Host library SHA256aa8f13b112fd9f8dd4097a9b742a72e6f1b3ca84b0120fe57cdd7ec1d679f1bf. The harness maps its expected HTTPS origin to loopback HTTP only; it does not certify Android/TLS/VPN runtime.
- The native/UI initial check passed149APP/123foundation JVM tests. Final review added dedicated cases preventing folder clicks from canceling write-authority or directory-continuation replies; the final build runs these too. The source was rebuilt after these fixes, rather than reusing the initial APK's receipts.
- PHP5.0.16 support ZIP installed and activated with WordPress Plugin_Upgrader before production update. The two-file VPS switch preserved ciphertext fingerprints; PHP rendering and existing write handlers remain byte-identical. Recovery backups and rollback copies remain private, with zero authenticated production test writes.

Design references: Android Compose lazy lists/stable keys and Paging documentation plus Material navigation drawers were fetched and reviewed before implementation. A bounded rolling window follows the existing private Rust/IPC architecture; no second database, background sync loop, new plaintext cache or whole-vault download is introduced.


Final signed artifact: `bin/loft.apk`,0.1.13-LYNX/code14,31038898bytes,SHA256 `22a577f5e4616c2d477cb37812abb3c6cfccc6fb9b5bdf51ef1731d7c29fd22c`. The exact canonical ARM64-only file passed final native ZIP/ELF16KiB alignment, v2/v3 signatures, prior development certificate identity, manifest/backup exclusions, packaged-native equality and actual Git-index/artifact credential scanning. [APK receipt](../docs/validation/apk-0.1.13-release.json) · [Source/build receipt](../docs/validation/build-0.1.13.json).

Final Android Release source checks passed151APP and123foundation tests,0lint errors/63warnings/1hint. Python44 tests and architecture verification passed. Rust159tests/fmt/Clippy and real PHPfolder/read/write checks retain the exact frozen source identities above. No handset was connected; physical runtime/visual/Fold/TalkBack/VPN/Doze/battery acceptance is unexecuted. The app retains the same local development signing identity for upgrades.

Cloudflare Worker79315d4c-c066-43e6-8b39-737bb33779fb and Pages7f806dd9 deployed through the existing installer; descriptor200 and unauthenticated Notes401 checks passed. Secret/D1 configuration was preserved. All task fixture services are stopped; databases,setup,logs and checksum-verified Redis snapshot are preserved. Only redundant incremental build output was removed after completion.
