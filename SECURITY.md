# Security Policy

## Reporting a vulnerability

Report security bugs and vulnerabilities to
**[shain.singh@owasp.org](mailto:shain.singh@owasp.org)** — or use GitHub's private
vulnerability reporting: [Report a vulnerability](https://github.com/trishula-dev/trishula/security/advisories/new).
Do not open a public issue for an unreported vulnerability.

Email reports may be encrypted to the OpenPGP keys below. Include a description of
the issue, steps to reproduce, and the affected version or commit. Reports are
triaged within a few days; accepted issues receive a fix and a release. Honour
responsible disclosure until an advisory is published.

**Post-quantum certificate — preferred** (RFC 9980 v6: ML-DSA-65+Ed25519 signing · ML-KEM-768+X25519 encryption subkey).

- Fingerprint: `4782E4E6B734FCA0D5DA7EB134089DA2AA306113C755E8290C626905BA1E153E`
- Fetch, verify, then encrypt (the fingerprint comparison after download is
  mandatory: keyserver lookups by email are not authenticated, and
  keys.openpgp.org cannot serve v6 certificates by fingerprint URL at
  all — its by-fingerprint endpoint accepts 40-hex v4 fingerprints only):

  ```
  curl -fsSL https://keys.openpgp.org/vks/v1/by-email/shain.singh@owasp.org -o shain-singh-pq.asc
  sq inspect shain-singh-pq.asc   # fingerprint MUST match 4782E4E6… above
  sq encrypt --for-file shain-singh-pq.asc -o msg.pgp report.txt
  ```

  Do not send reports through clients that auto-fetch keys by email
  without fingerprint verification (e.g. Thunderbird's automatic mode).
  Current v6-9980-aware verifiers: Sequoia (`sq`) and RNP 0.19 prerelease
  (Thunderbird's post-quantum pilot). GnuPG cannot parse v6 certificates
  yet — use the classical key below there.

**Classical fallback** (RSA-4096, verifiable by GnuPG and all current OpenPGP tooling).

- Fingerprint: `9CB1781DC2BB28D37A0155DCAAF8226F3F4C1712`
- Fetch: <https://keys.openpgp.org/vks/v1/by-fingerprint/9CB1781DC2BB28D37A0155DCAAF8226F3F4C1712>

Both keys belong to the same maintainer; the classical key stays active while v6 support rolls out.

## Special considerations for this project

Trishula sits in the data path of Kubernetes traffic. The kernel shield loads
XDP/TC programs on node interfaces. The userspace engine parses full request
bodies. A defect in either plane carries high value by nature.

- **Lab scope.** The demo and lab surfaces run on a kind or OrbStack cluster
  that the team owns. Drive kernel-plane tests on networks and clients the
  team owns or is authorised to test.
- **Verdict-path bypass is a vulnerability class.** A change that silently
  skips a ladder stage, drops a verdict record, or weakens the CRS parity
  differential to a non-blocking state is a security bug, not a cosmetic
  one.
- **Fail-open versus fail-closed is a recorded decision.** Each loader
  states its posture: the shield tier `none` refuses with `TierRefusal` and
  the bundle compile fails closed. A posture change rides its own recorded
  evidence.

## How this repository maintains security hygiene

**Supply-chain and dependency integrity**

- Every commit on `main` carries a verified OpenPGP signature. The default
  branch ruleset (`protect-default`, active) requires signatures and blocks
  direct pushes.
- Dependency Review checks every PR for licence and vulnerability deltas
  against its base
  ([.github/workflows/dependency-review.yml](.github/workflows/dependency-review.yml)).
- Renovate keeps the Go module graph and CI actions current; the Dependency
  Dashboard aggregates the queue.
- pre-commit.ci runs the hook set on every PR: formatting, YAML/JSON
  validity, large-file guards, secret detection
  ([.pre-commit-config.yaml](.pre-commit-config.yaml)).

**Secret hygiene**

- Secret scanning and push protection active in repository settings; pushes
  carrying credentials stay blocked.
- pre-commit runs `detect-private-key` on every change.

**Reproducibility controls**

- The bench walls, the CRS parity differential and the docs guards run in CI
  on every change (`go test ./...`). The parity differential binds the
  embedded-Coraza reference to its corpus verdicts.
- Release artefacts carry the attestations the section above names.

**Known boundaries, stated plainly**

- The project runs a pre-alpha posture: verdicts log, the v0 ladder slices
  stay non-enforcing by design. The README carries the component ledger and
  the honest gaps list.
- The CRS evaluator is the embedded-Coraza reference surface. Its
  differential pins verdicts; enforcement lands with the later slices.

Open a [general issue](https://github.com/trishula-dev/trishula/issues/new) for
non-sensitive questions; security reports follow the channels above.
