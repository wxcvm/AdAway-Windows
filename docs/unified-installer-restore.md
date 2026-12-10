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

`tools/check-unified-installer-signing.ps1` checks Authenticode validity and the SHA-256 of the signer certificate against an explicitly approved pin. It requires the three native service binaries and the independent installer, plus the desktop installer in FinalBundle mode. This is a read-only build preflight. It assumes the same approved signing certificate for this candidate's components; a future certificate rotation requires an explicit pin transition. The CI negative test exercises missing and untrusted artifacts without modifying trust stores or changing the established unsigned desktop policy.

This preflight is not yet invoked by a unified packaging target; no unified package, signed payload, privilege handoff, or runtime launch has been implemented. Positive signed-input tests require an approved signing identity. Existing ordinary installer and update feed remain unchanged.

## Acceptance matrix (not yet executed)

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
