# loftmobile-1224-01 · Frozen task and acceptance

DRI: root integrator. Current task input SHA256: `25f8817980a56e49e3af1e10e4e3627bd724a43cabc4fb5261e11dade44a2212`.
The user corrected the Claude configuration after the original `1572420b8d062a9f950a47ac7408206fad57349b79f3f2ff96ee79d275d3cc0a` input returned an authentication/budget error. Requirements are unchanged; the user explicitly requested a fresh review using the corrected configuration.
The private task remains an input; this document contains its credential-free requirements.

## Requested outcomes

1. Last: synchronize the owned mobile X/Pro/N(W) adapter with the latest read-only Gateway source, especially Multipath, Multiplexing and FEC. User steering: begin synchronization after Gateway `TKN-1224-04` has been pushed; do not wait for `TKN-1224-05`. Freeze and verify the corresponding coherent commit before consuming it.
2. Remove Overview VPN controls; keep connection control on the VPN directory. Use ordinary app backgrounds for Overview and page turns, with a restrained modern business-passport layout. Distinguish TOTP/password and My Vault icons. Put Ping immediately below Mail. Add real new-mail/Ping indications on Overview, rail and system notifications; opening the relevant module acknowledges the local indication. Use a light gray launcher background and black L.
3. Persist the last explicitly selected VPN node, without confusing selection with the actually applied connection.
4. Remove the session-receipts page.
5. Rename app routing to Excluded apps. Selected packages use the direct network and are outside VPN protection. Preserve exact installed/shared-UID scope freezing, draft/applied separation and lockdown conflict handling.
6. Reduce long-connection memory and wakeup costs while preserving actual forwarding, priority Stop and joined ownership. Host allocation/timing evidence is separate from handset power/PSS/72-hour acceptance.
7. Display complete HTML mail with original readable structure while preventing scripts, trackers, remote loads and active content. Preserve native main UI, account/source scope, explicit links/downloads and cancellation.

## Required delivery

Increment version; update Readme, requirements, report and portable/installed aptist-loft skill. Run the project mechanical checks, independent safety review, source/native/APK identity and actual-index secret checks. Deliver the exact signed ARM64 Release at `bin/loft.apk`, update the existing Cloudflare deployment, then use a normal history-preserving push to the user's designated public GitHub repository. Keep guide, Prompt, tmp, credentials, caches, keys and compiled artifacts outside Git.

## Research and authority boundaries

Gemini Helium (agy) and Claude Sonnet 5.6/high independently review this same sanitized synopsis before code changes. They receive no private task, source code or credentials. Their proposals are evidence only; the DRI verifies facts, resolves disagreements and writes the ADR. Scout is default/gpt-6.2-sol/medium; Builder is requested default/gpt-6.3-astra/high; Auditor is Anyrouter-me/gpt-6.1-sol/max. Availability or failures must be recorded accurately, with no silent model/account changes.

The present notification contract records no production Portal event/subscription or push provider. A fetched list is not a successful-publication push event. Any narrower, source-confirmed discovery notification must be named and scoped accurately. New external calls require the user's explicit action or authorized visible-page refresh, current profile/issuer/owner/generation and finite budgets. No added perpetual background mail poll, simulated event, unrestricted WebView or protection claim for excluded apps.

## Checkpoint

Baseline implementation and APK evidence: `report/loftmobile-1223-01.md`, `docs/validation/build-0.1.16-review.json`, `docs/validation/apk-0.1.16-review.json`. No current-task build or device result has yet been claimed. File ownership and shared interfaces will be frozen in the ADR after research and Scout evidence.
