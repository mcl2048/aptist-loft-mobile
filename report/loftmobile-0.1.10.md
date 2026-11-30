# LOFT mobile 0.1.10-LYNX

- WordPress login opens a secure PVS dialog on the IDP challenge. Invalid codes show an inline error and can be retried. The credential exchange accepts UTF-8 PVS codes. A bounded request body lets HTTPS preserve the JSON in 401 replies.
- **Trust unverified certificates** defaults to off. When enabled, it accepts unverified certificates on the selected WordPress HTTPS connection. Existing enrolled sessions with a saved certificate fingerprint preserve that policy until re-enrollment.
- The compiled Android transport was tested against WordPress 6.9.12 over a local HTTPS server with a self-signed certificate. Default certificate checking rejected it. With the switch enabled, the transport received 403 for a missing PVS code, 401 for an incorrect code and 200 with a mobile session for a valid UTF-8 code. A following default connection rejected the certificate again.
- Rust passed 137 tests. Android app and foundation JVM tests passed 111 and 122 tests respectively. Android lint reported 0 errors and 60 warnings, including the explicitly scoped custom TLS trust manager. Physical Android interaction with the dialog remains unverified.
- The signed ARM64 APK uses the existing LOFT development signing certificate and versionCode 11. Signature, 16 KiB alignment, version and secret scans passed. [APK verification](../docs/validation/apk-0.1.10-release.json)
