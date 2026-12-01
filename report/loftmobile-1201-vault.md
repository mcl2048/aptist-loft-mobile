# LOFT 0.1.11-LYNX · My Vault and Mail

Task input: PHP `loftphp-1130-01`, reread 2026-12-01. This is a fresh task using a previously used task identifier; older reports are preserved.

Implemented independent WordPress My Vault, source/revision/lease-bound read-only synchronization, lossless JSON record chunks and nested/all-field viewing. Preserved offline TOTP and Hub vault behavior. Mail enters Inbox automatically and checks its first page every60seconds only while foreground and eligible, with adaptive native reading panes and explicit WordPress source actions.

Validation and release receipts will be appended after final source checks. No physical-device acceptance is implied by host compilation. See the exact boundaries in `docs/contracts/wp-vault.md`.

Validation at the final 0.1.11 source:

| Check | Result |
| --- | --- |
| Rust workspace / fmt / all-target Clippy | 145 passed; no failures or warnings promoted by Clippy |
| Python delivery and architecture checks | 44 passed; production dependency architecture check passed |
| Android Release JVM | 120 APP and 123 foundation tests passed, including4 document and4 Mail lifecycle/source tests |
| Go with_gvisor | Normal and race suites, vet and module verification passed; Go source unchanged |
| WordPress→compiled Rust FFI | Seven real HTTP integration checks passed with a synthetic local IDP and120KiB UTF-8 record |

Primary local backend: PHP8.4.28, WordPress6.9.12 and6.0.12, MariaDB11.8.9, PostgreSQL17.12 and Redis8.0.2. Integration covered complete raw HTTP chunk bytes,20+5 owner pages, all unknown/TOTP fields, folder metadata,409 source changes and401 owner revocation. The harness maps an expected HTTPS test origin to loopback HTTP; it does not prove TLS/VPN/Android transport. The host FFI library SHA256 was71d0d47e53f5b338a6226f5d0288f631d4a3f72320d3a88874723f2a78e772d1. SQLCipher/lease/account boundaries have separate Rust/FFI tests.

Cloudflare deployment completed through the existing installer, preserving secrets and D1. Worker version65283c8e-0801-4a95-ab15-630d1fd64f00; Pages deploymentcbc95a97. The public `/.well-known/loft-app` returned200 and unauthenticated Notes returned401 through the configured network proxy. An initial exploratory urllib call used an incorrect descriptor path/default proxy and received403; the installer and corrected explicit-proxy checks passed.

All source changes remain native UI/private Binder/Rust. No offline WordPress vault persistence or mobile write-back is claimed. Original TOTP values are synchronized; generating a fresh TOTP from the remote record is outside this reader. No handset was connected, so physical ARM64, enterprise VPN, Fold, accessibility, Doze, PSS, battery and long-duration acceptance are not claimed. The existing development signing identity is retained for upgrade compatibility.

Build notes: initial0.1.10 native generation was repeated after incrementing owned crate versions to0.1.11. Android Release was repeated after final UI cursor bounding. A Go verification attempt from the Go subdirectory first failed to locate a relative environment script, then ran successfully using its absolute path. The task-reader password regression was observed failing before the redaction fix; all44 Python tests now pass.

Final signed artifact: `bin/loft.apk`, version0.1.11-LYNX/code12, 30690626 bytes, SHA256 `1b6c6a49bbf5686aeb2e606972f4b481995a8069641c57273a47fa59c9cb3705`. Same development certificate as prior releases; v2 and v3 signatures, ARM64-only, minSDK29/target36, backup exclusions, final ZIP/ELF16KiB alignment and packaged-native equality verified. Exact canonical artifact and actual Git index passed the private-input secret scan. Android lint completed with0errors/60warnings, chiefly retained compatibility/style and newer dependency advisories; no claim of a warning-free application.

The final PHP guarded ZIP was installed and activated with WordPress Plugin_Upgrader before production deployment. The final current0.1.11 host FFI HTTP rerun passed7checks with library SHA256 `935942417b25e64d867007a32f6ce14938a3d704ad9a4b0c389aa84903001469`; the earlier71d0 library belongs to the pre-version-bump checkpoint. PHP release5.0.13-LYNX was deployed with unchanged local ciphertext fingerprints and retained rollback directories.

[Canonical APK receipt](../docs/validation/apk-0.1.11-release.json) · [Source/build receipt](../docs/validation/build-0.1.11.json)
