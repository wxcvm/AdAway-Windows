# Windows v1.96 proposed release readiness — 2026-12-08

Status: candidate preparation only; version 1.96 is a proposal, not a version bump. Baseline reviewed: 0d1400a8a85928dd703a28681dac743c8e5f5f18. [Main CI #432](https://github.com/wxcvm/AdAway-Windows/actions/runs/45526519891) passed build, listener tests, strict HTTPS tests, GUI, in-place installation/upgrade and parser sanitizers. Publish steps skipped by design. [November 25 preview](https://github.com/wxcvm/AdAway-Windows/releases/tag/progress-win-20261125.1) is two mainline commits behind. No physical reboot or release was performed.

## Release gates

- [ ] Resolve distribution permissions for the exact GPL-3.0-or-later derived service and Mongoose GPL-2.0-only/commercial combined binary. #37 documents unresolved compatibility and Windows-owned licensing terms; notices are not permission. Verify packaged dependency notices and corresponding source.
- [ ] Review #95 navigation/diagnostics; integrate before #97 if appropriate and verify overlapping gui_win32.c changes. Preserve existing routes, controls and diagnostics.
- [ ] #97: regenerate the expired manual acceptance artifact from the exact current candidate after CI passes. [Existing candidate CI](https://github.com/wxcvm/AdAway-Windows/actions/runs/46576140700) is not physical reboot evidence.
- [ ] Follow #97 reboot acceptance: two distinct complete Windows 11 boots; ordinary interactive user, no additional UAC, service running automatically, correct authorized address/port tuple, fresh HTTP and trusted HTTPS receipts, AdGuard actual requests. Record each boot and explicit human observation. Do not replace these checks with SCM restart.
- [ ] For the privileged worker, confirm trusted install/update channel, protected program and config ACLs, minimum service identity, interruption recovery and rollback. The existing unsigned desktop release policy does not establish a trusted privileged service update channel.
- [ ] Test stable installed and portable upgrade, existing installation path/AppId, preserved rules, configuration and certificates, installer/ZIP selection, failure recovery, stable/preview opt-out. Older updater limitations remain documented in docs/update-staging.md.
- [ ] Review the independently pinned core (4470606366e614abdb308fdfe94734d28167439c) and Mongoose (b885198a34d95a9e30f1534ba11a3a2a01d961b7); compare the generated Windows core and Android behavior, not raw commit counts. Preserve Windows-owned overlays. No blind repin.
- [ ] When version is approved, update gui_win32.h, installer.iss and workflow TAG consistently; verify installer and executable metadata and current release notes. Produce candidate checksums, source identity and CI evidence. Verify stable manifest points to the exact intended assets.
- [ ] Explicit release approval after all in-scope gates; do not dispatch publishing workflows or push publish/win11-webserver-v* or preview/release-* refs during preparation.

## Independent work

#38 libwebsockets is NO-GO until Windows response completeness and lifecycle checks pass. Wintun global capture, durable OS network rollback and AdGuard live log synchronization are not implemented as production features. #51 tracks source comparison limits. Keep these separate and accurately labeled; do not delete existing functionality.

Existing SIGNING.md allows explicitly labeled unsigned desktop distribution, not a claim of publisher trust. Do not disable Windows security controls. Record commit, artifacts, checks, physical acceptance and approval before publishing. An unchecked item is not a pass.

## Version staging

The owner requested release. The candidate branch now stages 1.96 consistently in the desktop header, installer and release workflow, retaining the existing unsigned desktop policy. This is not a publication: #97 listener restoration and #37 licensing work remain separate, and the complete integrated candidate must be verified before release. Do not publish from this partial candidate as if those changes were included.

## Attribution staging

The attribution text from #37 is integrated into this candidate and staged with the portable archive and Inno Setup dist tree. This is an inventory, not a complete SBOM or distribution authorization. The original licensing compatibility gate remains unchecked; do not interpret artifact creation as release clearance.
