# Windows CA identity and rotation

The dashboard displays the **runtime signing certificate** (SHA-256 over
its DER, obtained from the live service), not whichever file happens to be
named `localhost-2410.crt`. The displayed trust state is unknown if the
live fingerprint is missing or no local exact certificate matches.

The existing token-protected `/control` endpoint has a read-only
`ca_status` command returning active and validated pending public
fingerprints. Explicit Trust/Untrust obtains a complete fresh receipt,
selects a specific certificate, and applies the captured exact DER
only. During a rotation the operator can select active vs next; revocation
can explicitly target the retained old certificate before retirement.
No automatic trust-store changes are performed, and a server restart or
changed fingerprint while the selection dialog is open invalidates the
operation.

Creating a rotation never overwrites an existing/incomplete rotation.
Private-key staging files use owner-only (plus SYSTEM/Administrators) access
on Windows; public certificate and metadata visibility remains inherited and complete certificate/key pairs are verified cryptographically;
the timestamp+fingerprint receipt is published first, followed by the new
pair without overwriting existing files. A process interrupted before
the pair is complete keeps the validated existing standard signer.
The original active signer remains in memory until restart; then the
verified pending pair signs all connections. Keeping the old certificate
file does **not** mean clients trusting only the old CA can validate leaves
signed by the new CA.

Promotion requires the 90-day period and that the pending signer is
already active. The copy replaces standard files individually, retaining
the complete new pair until both standard files match the fingerprint.
Interruption during promotion can restart with the new pair; after verified
promotion, an interruption in cleanup can restart with the standard pair.
The receipt remains until cleanup completes. A legacy timestamp-only
receipt is bound to the validated pending fingerprint before replacement.
A legacy complete pair without metadata remains selected to preserve its
signing identity, but retirement refuses until a valid receipt is available.
An ambiguous inconsistent CA pair refuses automatic regeneration instead
of silently replacing the root. A partial failed creation may require
explicit examination of retained files/receipt before reattempting.
Retiring files does not remove any CA from OS/browser trust stores: revoke
the previous CA explicitly if that is intended.

Stored localhost leaves are reusable only when their actual certificate
and key match, the leaf is signed by the active CA, validity and localhost
DNS/IPv4/IPv6 SANs are correct, and persisted files are within the existing
age bound. No TLS validation is disabled. Windows CI uses the pinned
OpenSSL for disposable file/identity regression tests (no trust store edits);
production pointer and receipt hooks preserve the frozen portable source
pin.
