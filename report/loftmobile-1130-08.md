# LOFT mobile 0.1.9-LYNX

## WordPress

Open **Settings → LOFT WordPress sign-in**, enter the enterprise WordPress HTTPS URL and IDP API Token, then sign in with your WordPress username, password and any required PVS code. A private or self-signed certificate can be authorized by entering its SHA-256 fingerprint. Portal keeps its own sign-in and session.

WordPress traffic uses the active VPN network when the VPN is enabled. With selected-app VPN routing, include LOFT in the selection. The app waits for a usable VPN route before sending a WordPress request covered by that VPN.

Mailbox reads retain the scoped session in encrypted storage across application restarts. Successful reads renew the 30-day inactivity deadline up to the issuer's own expiry. Credential changes, issuer revocation and sign-out invalidate the session. In Mail, select Inbox or Trash to fetch the current page, then select the message to read it. The native HTML viewer handles text formatting and ignores external resources.

## Appearance and recovery

Workspace follows the LOFT PHP default neutral color tokens. Settings offers Workspace (system), Workspace (light) and Workspace (dark) in addition to the existing palettes.

The VPN retains the blocked TUN during a transient disconnect and retries the same authorized node. Rust issues a fresh attempt after the previous transport has closed. The app pauses while no usable physical network is available and cancels recovery when the user stops the VPN.

## Verification

WordPress 6.0.12 and 6.9.12 passed authenticated HTTP tests for PVS, owner-scoped reads, folder pagination, HTML, session renewal, revocation and logout. Loopback Redis verified federated UID binding. The signed-in state was exercised with SQLCipher reopen, expiry renewal and durable logout. The Go VPN test restarted a loopback Pro server at the same endpoint, checked failure and certificate mismatch handling, and reauthenticated after restart with the original certificate.

- ARM64 Release assembled and signed with the existing LOFT development certificate. The exact `bin/loft.apk` passed APK signature, ABI, 16 KiB alignment, version and secret checks. SHA-256 `62a904cf5a58a2b70f764f992893f6c34cac313f98e2b30b8c9ffffcf72971b1`. [Artifact verification](../docs/validation/apk-0.1.9-release.json)
- Python 43, Rust 137, Android app 110 and Android foundation 122 tests passed. The updated Mailbox decoder also passed its focused suite. Go normal, race and vet checks passed. Android lint reported 0 errors and 58 warnings.
- Cloudflare Hub Worker version is `897b301b-c07d-4fb1-b3aa-968b06a48d53`. Pages deployment is `a41ab61b`. The public compatibility descriptor responded successfully. [Cloudflare Hub](https://aptist-loft-hub.pages.dev)
- WordPress LOFTOS deployed to the VPS at version 5.0.12. The WordPress release commit is `96ad677`.
- The isolated Android API 29 emulator booted and installed the HTML fixture. Instrumentation timed out before reporting assertions. Live handset routing and recovery against an enterprise VPN remain to be verified.
