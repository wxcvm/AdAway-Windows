# Unified Windows EXE upgrade — design and acceptance

Owner-approved direction: a single user-facing EXE that upgrades ADBlock and offers first-time listener restore setup. No routine UAC prompts. Do not equate a single download with one privilege level or automatic administrator authorization.

## Existing contracts to preserve

- Production AppId, existing installation path and per-user installation; no change to configuration, rules, statistics, CA or trust stores.
- The ordinary updater runs the desktop installer with /VERYSILENT and expects the desktop to restart. It must not launch the service installer, silently authorize a listener, or switch the desktop to an elevated token.
- The service remains separately owned by administrators in its existing fixed Program Files directory and protected HKLM configuration, with no arbitrary command interface.
- Portable installs and existing independent install/uninstall paths remain supported.

## Proposed integration

1. Build the existing native service worker, setup helper and ACL helper. Sign each with an approved publisher identity, build and sign the independent service installer, then verify the exact payload before embedding it. Build and sign the unified outer installer after embedding. Do not include the CI-only silent fixture.
2. The normal installer still performs an ordinary desktop upgrade. A first-time optional interactive service setup must be explicitly selected. A silent update can finish without any service installation; present a clearly identified setup entry after the ordinary desktop returns. The installed desktop stays non-elevated.
3. Before any launch requiring administrator privileges, require a trusted signed payload, verified publisher and protected execution handoff. Do not execute a privileged child automatically from a user-writable application directory or trust an unsigned sidecar, a replaceable temporary path, or a hash alone. Implementation must demonstrate the integrity of the payload actually executed, not merely a build-time signature check.
4. In the elevated service installer, require the administrator to verify the address/port tuple. Do not copy untrusted config directly into privileged registry. A cancelled or failed service setup leaves the successful desktop update intact and reports the service as not installed. Existing matching service is not reinstalled or reauthorized. A mismatching service requires explicit reauthorization; upgrades to privileged binaries use the trusted maintenance path and are not performed by the ordinary updater.
5. Keep stable and preview publication independent of this development branch until all applicable release gates pass.

## First landed prerequisite

`tools/check-unified-installer-signing.ps1` checks Authenticode validity and the SHA-256 of the signer certificate against an explicitly approved pin. It requires the three native service binaries and the independent installer, plus the separate unified candidate outer EXE in FinalBundle mode. This is a read-only build preflight. It assumes the same approved signing certificate for this candidate's components; a future certificate rotation requires an explicit pin transition. The CI negative test exercises missing and untrusted artifacts without modifying trust stores or changing the established unsigned desktop policy.

The isolated `tools/build-unified-installer.ps1` build target now runs this preflight before compiling the ordinary installer with the `UnifiedRestoreBundle` flag and a pinned payload SHA-256. It writes `dist-unified-candidate/adblock-unified-candidate.exe`, not the normal installer output. The optional interactive task only exports the embedded component with hash checks and no overwrites; it does not execute it. Silent upgrades skip the task and existing registered services do not receive the export option. No protected runtime launch or service upgrade handoff has been implemented. Actual Windows compile-only validation and an inert-payload silent upgrade have passed at `9c3636d0929a9acfc6fecd064be5230b487fd7c6` ([CI](https://github.com/wxcvm/AdAway-Windows/actions/runs/48509557979)). Signed input and outer installer, interactive export and privileged runtime acceptance remain unverified. Existing default installer behavior and update feeds remain unchanged.

## Build input evidence

The isolated signed build target records SHA-256 of the installer script and the four service inputs before compilation, compares them after compilation and after publisher revalidation, and writes `dist-unified-candidate/build-inputs.json`. It refuses to reuse an existing candidate directory. `FinalBundle` requires a matching input receipt and reports the signed outer EXE digest. CI tests changed inputs, missing receipt, wrong publisher pin and missing entry using inert files only. A local receipt is not signed provenance and does not by itself establish the embedded native binary identities or link an arbitrary signed outer EXE to the recorded build. The protected signing pipeline and actual payload inspection remain required. No signing keys are stored or generated here.

## Acceptance matrix (partial CI evidence only)

| Case | Required outcome |
| --- | --- |
| Silent desktop update, service absent | Desktop restarts without elevation; explicit setup option remains available |
| Interactive first setup declined | Desktop upgrade succeeds; no SCM/privileged changes |
| Interactive first setup accepted | Trusted service installation via explicit UAC; desktop stays ordinary user |
| Service already installed and matches | Normal update, no additional UAC or service replacement |
| Service mismatches | Clear state and explicit authorization, no automatic override |
| Invalid signature or unexpected publisher | Refuse privileged launch; no fallback to unsigned payload |
| Failed service install or user cancellation | Preserve desktop and data, report actual state, safe independent rollback |
| Two complete Windows 11 reboots | Ordinary desktop, auto restore, no additional UAC, HTTP/HTTPS and real AdGuard verification |

Release blockers remain: trusted publisher/privileged update path, positive signed-package and handoff validation, real Windows 11 reboot and AdGuard evidence, and licensing/distribution review (#37). Do not publish or alter automatic update feeds on the basis of this design or negative preflight tests.

The isolated unified build also validates the complete staged desktop immediately
before compiling and during final preflight: mandatory desktop, updater, resources
and notices, and the recursive ordinary PE imports of the x64 GUI and its local
DLLs. It inspects files instead of relying on the build machine's PATH. Unknown
absent imports and unsupported delay imports are rejected rather than silently
assumed to be provided. The Windows check uses the actual built desktop plus
disposable missing-file and wrong-binary cases. This is a packaging completeness
gate, not an Authenticode, installer, startup, or live listener test.
