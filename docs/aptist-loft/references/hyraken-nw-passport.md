# Hyraken N(W) and passport release lessons

These are verified source and host lessons from `loftmobile-1223-01`, version0.1.16-LYNX. Current runtime and artifact scope belongs to the task report. Gateway input is `c3d18da8127eee2b3cc5ddb9da23e02f4e913fe8` (8.0.99-LYNX).

## Protocol and rollout

- Append the Rust/UniFFI protocol enum so existing variants retain their wire order. Keep the existing SQLCipher node row and once-only service ticket. Canonical delivery precedes credential consumption; snapshots contain redacted metadata.
- Validate the nine base N(W) fields and carrier combinations at import. Preserve inner SNI, physical endpoint, outer TLS name and HTTP authority separately. Mobile requires verified TLS. `allow_insecure=1`, automatic ECH and enabled Hydra lack current mobile admission; return existing typed errors. Static ECH has bounded list framing and actual Go TLS validation.
- Validate decoded Unicode controls in carrier paths before durable import, matching Go's `unicode.IsControl`. ASCII byte checks missed C1 characters such as percent-encoded U+0085. The continuation regression covers WS/H2/H3, unchanged snapshots and node allocation, and valid multilingual paths. Tightening validation does not migrate an already-invalid encrypted row: remove it with the preserved pre-review reader and confirm the encrypted commit before updating.
- `Prepare` completes the existing seed-authenticated exchange without a business OPEN. Retain its authenticated owner for dedicated carriers and revoke readiness/proof on actual loss. A cached Ready boolean cannot admit another flow after that owner ends.
- Protect and bind every physical socket before use. Strict H3 has no TCP path. Explicit dual permits fallback only after real unanswered UDP transmission and a qualifying timeout, and retains the authenticated H2 choice. Keep QUIC tickets unshared where the client mutates them.
- The eight-owner cap covers warm, pending, live and retiring owners. Reserve768 KiB for direct/WSS,1280 KiB for H2/H3 and1152 KiB for native UDP before construction; each N(W) business flow has a further64 KiB window charge. All share the existing8 MiB ledger including fixed DNS metadata. These charges are separate from whole-process PSS.
- Framed N(W) UDP is0–16000 bytes; direct native UDP is0–65507. Empty packets are valid. Preserve X1–1024 and Pro0–65507, half-close and writer-owned OPEN semantics during source refresh. Refusing an unsafe replay is not a reason to reinstate it.
- Old readers reject persisted N(W) rows. For rollback to the previous schema5-compatible app, stop the tunnel, remove N(W) nodes using the current reader and confirm the encrypted commit before installing the earlier binary. Preserve signing identity and the node allocator.

## Native passport navigation

- Measure the actual scroll/content region before drawing the turn. Intersect it with legal panes so the fixed shield and header stay outside the curl; layout bounds alone did not establish this invariant.
- A neighboring protected page must not be precomposed for a visual preview. Draw its public module identity and route the final request through ordinary navigation and its existing protection/draft admission.
- Recheck focus, lifecycle, IME, consumed/obscured/multiple-pointer input, layout and account/protection epochs. Clear a stale sheet and prevent an old animation completion from navigating a changed owner.
- Keep the rail's native icons, selected semantics, keyboard action and scroll-to-selection behavior. Turning is another way to request the same module route, not another business-state owner.
- Notes editor-local Back handling did not protect global module navigation. Attach a memory-only draft guard to the current page lease and clear it on revocation/disposal. Assistant/Ping also require text, attachment and uncertain-send admission; discard remains an explicit user choice.

## Evidence and tooling

- Pin the actual release compiler through `scripts/env.sh` and `toolchain-lock.json`; a module's compatibility minimum does not select the release compiler. Go1.27.4 had five standard-library findings; the1.27.5 checks reported none. Rust serde_json1.0.145 findings and yanked Serde1.0.229 were removed by the verified1.0.157/1.0.230 graph. Keep host-only maintenance warnings and strict-command failures visible.
- Keep portable source notices as APK assets. N(W) retains OpenSnell's GPL3 text and Mux's MIT notice. Separate the full module/tool graph from the actual engine dependency graph and the host-only Android fixture.
- Bind all checks to their actual sources, generated Kotlin/native inputs and final APK. A test-only API guard change is a different test source; it does not imply a change to ARM64 production bytecode. Do not relabel old receipts.
- A clean worktree and a local release commit do not prove Git delivery. The interrupted handoff still had the baseline on remote `main`; compare the exact authorized remote SHA and complete a normal push only after final source/artifact/index checks. Preserve older receipts when a late validation repair requires new native and APK bytes.
- A filtered Cargo invocation that runs zero tests is not a red regression. Preserve that command as a selection mistake, then require the exact regression to fail for the expected behavior and pass after the repair.
- Software-emulator boot completion and registered services did not guarantee install readiness. Preserve actual install/hash/instrumentation receipts. A failed `adb remount` can already have changed the virtual partition table; inspect partial effects before rebooting or retrying.
- For an explicitly authorized disposable guest, a public synthetic CA can use a bounded tmpfs with the default filesystem label, original certificate file labels and verified init/Zygote visibility. A file-type label used as a filesystem context caused an SELinux association failure. Keep the SDK original and production validator unchanged; mount visibility alone is not a successful TLS test.
- Record OS setup and software limitations separately. API29's observed AppStandby initialization crash predates LOFT installation, and an OS-energy-setting experiment did not establish handset power acceptance. Avoid extending this case into a standing instruction to disable device protections or power policies.

Workspace contracts: `docs/contracts/hyraken-nw.md`, `network-privacy.md`, `resources.md`, `encrypted-storage.md` and `docs/decisions/hyraken-nw-passport.md`.
