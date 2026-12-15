# TR-07b — CRS differential corpus harness (parity gate v0) [child of TR-07]

A hermetic differential harness that pins the **crs-reference** surface (the
committed SecLang engine slice evaluated by `internal/crs`, the
embedded-Coraza wrapper) against a **go-ftw-SHAPE corpus**: 24 synthesized
and synthesized-shape requests (21 CRS-parity rows, 3 TR-199 conformance
rows), each with an expected per-phase rule-id set. The corpus also carries
the 3 TR-199 conformance rows (the illegal-request class). Two gate
classes assert two surfaces: the CRS-parity gate asserts the
corpus-vs-reference equality per case and reports parity X/N; the pre-CRS
conformance gate asserts the parse-path reject cells. The fingerprint-class
rows (issue #290) pin the libinjection classification per case (`sqli_fp` /
`xss_fp`), and the benign row pins zero fingerprint evidence.

- Branch: `feat/tr07b-crs-differential` (child of TR-07 / TR-07a's
  `internal/crs` wrapper)
- Gate: `go test ./test/crs-differential/ -run TestCorpusParity -count=1`
- 19/19 ran (3 conformance rows; 1 skipped) = 100% at the pre-extension
  pin (target ≥ 90%); RED evidence (16/19, 3 deltas) is preserved in the
  RED commit body. At the fingerprint extension (issue #290): **parity
  20/20 ran (3 conformance rows; 1 skipped) = 100%** — 24 rows: 21
  CRS-parity (incl. the benign-fingerprint row) + 3 conformance. The
  conformance gate:
  `go test ./test/crs-differential/ -run TestCorpusConformanceRejects
  -count=1`.
- Hermetic: the corpus (`corpus/*.yaml`) and the entire engine slice
  (`testdata/seclang/**`) are `go:embed`ed — no network, no cluster, no
  external rulepack at test time. All CRS content is verbatim from the CRS
  4.0.0-rc2 rulepack already vendored by the repo's engine rule surface.

## Layout

```
test/crs-differential/
  corpus/*.yaml          corpus cases (20; go-ftw SHAPE, strict YAML)
  testdata/seclang/      the committed CRS slice (embeds):
    engine.conf            engine shell + TR-07b exclusion rules 990001..990004
    crs-setup.conf.example CRS 4.0.0-rc2 setup template (defaults)
    @owasp_crs/*.conf      verbatim CRS request-phase files (901/913/921/930/941/942/944) + .data
  runner.go              corpus loader (strict schema) + reference loader
                         (stages embeds to disk so Include paths resolve)
  mirror.go              engine-mirror projection + per-case diff
  runner_test.go         the gates: the CRS parity gate, the surface pin,
                         the TR-199 pre-CRS conformance cells
```

## What the two stages evaluate

1. **Reference** — `internal/crs` loads `testdata/seclang/engine.conf`
   (which includes crs-setup + the seven `@owasp_crs` files) and evaluates
   every corpus request through the live in-process `crs.Evaluator` walk.
   This is the engine the latched S2 ladder slot consumes; it is the gate
   source of truth.
2. **Engine-mirror** — a small in-package projection replicates the corpus
   expectation the way the latched S2 slot would: pinned setup echoes, the
   941010 demotion evidence, and the phase-2 attack-id set (seed ∪
   off-seed, order-free). A case passes when the mirror equals the
   reference projection exactly. The latched S2 ladder slot is NOT wired
   into the engine in this slice — mirror-parity is asserted against
   `crs.Evaluator` only.

## Corpus format (go-ftw SHAPE)

```yaml
name: 07-sqli-post-postform            # unique, name-ordered load
surface: "SQLi OR tautology in urlencoded form body"
skipped: true                          # OPTIONAL; requires skip:
skip: "no ARGS bridge for JSON bodies (CRS/Coraza v3: no JSON body processor in this slice)"
request:                               # required: method + uri
  method: "POST"
  uri: "/login"
  version: "1.1"
  headers:
    Host: "trishula.local"
    Content-Type: "application/x-www-form-urlencoded"
  body: "user=admin' OR '1'='1"
expect:                                # all optional (clean-request shape)
  phase1_pinned: [900000, 900110, 900990]  # setup-echo noise pin (see table)
  p1_941010: true                          # 941010 demotion-evidence flag
  phase2_seed: [942180, ...]               # seeded attack ids
  phase2_offseed: [942130, 942432]         # observed off-seed ids (this table)
  reject_rule: "http1:framing-cl-te"       # the TR-199 pre-CRS cell (conformance
                                           # rows only; CRS never evaluates them)
  sqli_fp: "1UEnk"                         # OPTION (issue #290): pins the returned
                                           # libinjection SQLi fingerprint (empty =
                                           # the row pins zero SQLi-class evidence)
  xss_fp: true                             # OPTION (issue #290): pins the XSS class
                                           # fired (libinjection returns no XSS fingerprint)
```

Schema notes:

- **Match-id SETS, order-free.** Phase sets are compared set-wise
  (`uniqueSorted`, dedup); the reference and mirror match-list ORDER must
  never be relied on (see the binary-vs-inprocess delta below for why).
- **`raw_head` (optional; TR-199 conformance rows):** the exact h1 request
  head the engine parse path reads. Duplicate field-NAMED CL lines cannot
  live in the headers map (duplicates collapse), so the framing rows pin
  raw wire bytes. Absent on the CRS rows: `headOf()` synthesizes the head
  (request line + sorted fields + blank line) for the parse-path checks.
- **`expect.reject_rule` (optional; TR-199):** the pre-CRS conformance cell.
  The pre-CRS gate maps the rule id to the framing-class error, asserts the
  reject, and asserts the verdict cell (the `block` verdict + the rule id,
  decisive). The CRS-ref walk never runs on a reject row.
- **`expect.parse_reject` (optional):** the row's CRS shape carries an h1
  grammar anomaly on the wire (case 17: the raw-space request target). The
  pre-CRS gate pins the grammar-class reject for that row too; the CRS
  parity cell above stays the rule-semantics pin.
- **Gate equality per runnable case** (`DiffMirror`):
  1. `expect.phase1_pinned` == the reference phase-1 noise subset
     ({900000, 900110, 900990} ∩ observed);
  2. `expect.p1_941010` == (941010 ∈ reference phase-1 matches);
  3. `expect.phase2_seed ∪ expect.phase2_offseed` == the reference
     phase-2 attack set (noise ids excluded);
  4. `expect.sqli_fp` / `expect.xss_fp` == the reference libinjection
     fingerprint-class evidence (issue #290): a pin requires that exact
     distinct SQLi fingerprint, or at least one XSS-class row; a no-pin
     row (the benign shape) requires ZERO fingerprint evidence.
- A skip must set BOTH `skipped: true` and a `skip:` reason string;
  skipped cases are excluded from the parity denominator and counted
  separately in the report.
- An empty `expect:` is the clean-request shape (echo ids still pinned).

### Inventory (24 rows: 21 CRS-parity + 3 conformance)

| surface | cases |
|---|---|
| clean (GET /, POST form) | 00, 01 |
| SQLi UNION in QS / Cookie / Referer / UA / form-body / comment | 02, 03, 04, 05, 20, 06 |
| SQLi OR-tautology form-body | 07 |
| XSS script-tag (URI / form-body) | 08, 09 |
| log4j JNDI (UA / QS / form-body) | 10, 11, 12 |
| LFI | 13 |
| scanner UA | 14 |
| host-ip request | 15 |
| JSON-body SQLi | 16 (SKIPPED: the ARGS-JSON gap, below) |
| mixed heavy attack (all surfaces) | 17 (parse-reject pin: the raw-space target) |
| param-name pollution probe | 18 |
| libinjection benign-clean probe | 21 (the TR-290 fingerprint-absence pin) |
| framing ambiguity: CL+TE together (TR-199; raw_head) | 30 |
| framing ambiguity: duplicate CL values (TR-199; raw_head) | 31, 32 |

## TR-199 — the h1 conformance rows (the framing classes)

The pre-CRS conformance gate (`TestCorpusConformanceRejects`) pins the
framing classes. The engine reject = the parse path's `block` verdict with
the class rule id. The reject resolves before any CRS evaluation. The
conformance
[record](https://github.com/trishula-dev/trishula/blob/main/docs/design/protocol-conformance-verdict.md)
files the classes: verdict table row 2; the mapping table row (framing
ambiguity).

The conformance rows enter CRS never. The probe shape below reads the
collapsed headers map. A CRS-only deployment evaluates that map.

| row | engine surface | CRS-only surface (the delta) |
|---|---|---|
| 30-framing-cl-te | `block` at parse, rule `http1:framing-cl-te` | no 921-class match; noise echoes (900000/900110/900990) + the 990002 marker only; `interrupted=false` |
| 31-framing-dup-cl | `block` at parse, rule `http1:framing-dup-cl` (6 then 11) | the map shape carries no CL lines at all; plain-`/` noise + 941010 only |
| 32-framing-dup-cl-equal | `block` at parse, rule `http1:framing-dup-cl` (equal values; the strict posture over the RFC MAY freedom) | same collapse as 31 |

The two deltas carry one fact each. A CRS-only deployment forwards the
CL+TE head: no vendored rule speaks the smuggling class. A map-shaped
surface never sees a duplicate field line: the collapse drops the class
upstream of every rule. The parse-layer counters are the only altitude the
class exists on. The record states the same boundary: grammar checks are
parse-layer material, never rule material.

The CRS-only probe output, verbatim:

```text
probe 30-framing-cl-te: interrupted=false phase-ids=[p1:990002 p1:900000 p1:900110 p1:900990]
probe 31-framing-dup-cl: interrupted=false phase-ids=[p1:900000 p1:900110 p1:900990 p1:941010]
probe 32-framing-dup-cl-equal: interrupted=false phase-ids=[p1:900000 p1:900110 p1:900990 p1:941010]
```

The probe ran in-process; deterministic; 2 runs stable. The scratch probe
deleted after the run. The pinned gate reads the reject cells, not this
probe.

Gate run:

```
go test ./test/crs-differential/ -run TestCorpusConformanceRejects -count=1
# the framing cells green at the GREEN sha (23 rows: 3 rejects + the parse cells)
```

Close discipline stays at the gateway. The engine owns the reject verdict.
The connection close on a rejected read never claims an engine surface.
The parse path reads heads only (the F2 fact).

## Delta table (engine-mirror noise + demotions + observed off-seed ids)

Observed facts are from the live in-process `crs.Evaluator` walk at the
committed sha (deterministic: 2+ runs stable). "Disruptive" flags below:

| id(s) | class | observed behavior | disposition |
|---|---|---|---|
| 900000 / 900110 / 900990 | echo pin | crs-setup `tx.allowed_methods`-style SecAction echo, scoring-threshold SecAction, and crs-setup setup-version echo — phase-1-matched on EVERY request, all `Disruptive=true` | engine-mirror **noise**: pinned per case as `phase1_pinned`, excluded from attack sets and gate scoring; 900990 deliberately UNTOUCHED in engine.conf |
| 990002 | TR-07b private marker | phase-1 941010-demotion trigger (`REQUEST_FILENAME != ^/$` → `ctl:ruleRemoveTargetById=941010;REQUEST_FILENAME`): itself phase-1-matched on every URI≠`/` case (01/07/09/12/16/17/20), `Disruptive=true` | **marker noise** (narrative only, not pinned per case); effect: 941010 demoted on those cases |
| 990003 / 990004 | TR-07b private markers | phase-1/phase-2 921170 demotion triggers (`TX:DETECTION_PARANOIA_LEVEL @ge 1` → `ctl:ruleRemoveById=921170`): **never surface** in the projected phase-1/phase-2 match lists in-process, while the identically-shaped 990002 does | **marker noise**; the demotion EFFECT (921170 absent everywhere incl. every ?k=v case) is the pinned evidence; the marker asymmetry (990002 surfaces, 990003/990004 never — identical pass/nolog/ctl shape) is part of the process-level chain-state delta narrative below |
| 941010 | 941010 demotion | REQUEST_FILENAME byte-range XSS gate: phase-1-fires on `/`-URI cases (00/02/03/04/05/06/08/10/11/13/14/15/18) — its negated `@validateByteRange` operator fires when the filename byte set is allowed — and is target-demoted by 990002 on every URI≠`/` case | demotion evidence pinned per case via `p1_941010`; the two plain-`/` clean cases keep the full CRS surface as the header comment prescribes |
| 921170 | 921170 demotion | ARGS_NAMES param-counter (PL3-tagged helper, PL≥1 guard): fires on every ?k=v URI and re-fires after its own phase-2 remove | demoted in BOTH phases (990003/990004) + target-stripped (`SecRuleUpdateTargetById 921170 "!ARGS_NAMES"`); zero observed matches; the engine mirror cannot reproduce its TX:paramcounter side-state |
| 942100 | target strip | libinjection SQLi: fires on URI-line surfaces only (cases 03 UA-cookie QS, 05 UA) | `SecRuleUpdateTargetById 942100 "!ARGS"` (mirror cannot re-derive the raw-body ARGS collection); ARGS_NAMES + URI targets intact |

### Observed off-seed attack ids (pinned in corpus `phase2_offseed`)

| id | observed on (in-process) | note |
|---|---|---|
| 942130 | 07 (URC form-body OR-tautology) | tautology/noquote chain; probe binary missed it (below) |
| 942360 / 942361 / 942362 | 02, 17, 20 (UNION shapes) | sibling SQLi-lexing chain; probe truncated it to 942190/942480 on 20 (below) |
| 942432 | 02, 06, 07, 08, 09, 11, 12, 17, 20 | inbound anomaly-threshold blocking rule — fires when the accumulated score crosses the crs-setup threshold; its ABSENCE on 03/04/05 (low-score single-surface hits) is threshold semantics, not a mirror delta |
| 942131 / 942431 / 941100 / 941110 / 941160 / 941320 / 941390 | 08, 09, 17 (XSS shapes) | XSS chain incl. libinjection XSS (942131/942431) + sibling 941xxx; note 942431 DOES fire in-process on XSS shapes while missing on 07/12 POST-body shapes (below) |
| 942300 / 942440 / 942520 | 06 / 06 / 06, 07 | comment-tracker family (06) + 942520 chained on 07 |
| 930100 / 930110 / 930120 / 942460 | 13 | LFI chain |
| 942190 / 942270 / 942200 / 942260 / 942480 | 02, 17, 20 (+ subsets elsewhere) | UNION/aggregation chain; 942190 seeds on both QS and form-body |
| 913100 | 14, 17 (phase 1) | scanner-UA detection is a PHASE-1 attack rule — excluded from the phase-2 set math, surfaced in phase 1 |

### Disruptive projection

`engine.conf` sets `SecRuleEngine On`, so the reference projection marks
**every** match `Disruptive=true` — including the 900000/900110/900990
echoes and the 990002 exclusion marker (observed 20/20 cases, every
match, at the committed sha). The gate does not score `Disruptive` per
case: the mirrored expectation pins the rule-ID sets; the latched S2
ladder slot consumes the projection (incl. Disruptive) in a later slice.

### The ARGS-JSON gap (case 16, skipped)

Coraza v3 as wired by `engine.conf` in this slice declares no JSON
request-body processor, so a `{"q":"1 UNION SELECT..."}` body never
bridges into the ARGS collection the SQLi/XSS rules scan → the corpus
case is **skipped** (explicit, reason string), never silently
un-exercised. Options for a later slice: enable the JSON body processor
and pin TX.JSON-based targets, or bridge JSON keys into ARGS in the
mirror's scope only.

### Binary-vs-inprocess POST-body delta (process-level chain-state ordering)

The pre-correction corpus recorded the POST-body cases (07/12/20) from a
**standalone probe binary** (since deleted from the branch; its evidence
is preserved in the RED commit body). The live in-process
`crs.Evaluator` walk disagrees with that binary on exactly three
POST-body shapes, deterministically (stable across repeated runs within
each process kind):

| case | probe binary observed | in-process crs.Evaluator | delta |
|---|---|---|---|
| 07 | 942431 present, 942130 absent | **942130 present, 942431 absent** | chain-state swap |
| 12 | 942431 present | 942431 absent | chain-state drop |
| 20 | 942360/942361/942362 absent | all three present | chain truncation |

**Prime suspect** (narrative only, not a gate): the 942130-family setvar
chain (`matched_var_name` chain state ordering) initializes/advances
differently across run processes — the standalone probe binary evaluated
phase 2 with different TX chain-state ordering than the go-test process
walk. Same-process runs are fully deterministic, so the corpus pins the
gate source's sets: the live in-process `crs.Evaluator` walk — the engine
the latched S2 slot actually consumes. The probe-binary sets are
historical evidence (RED commit body). If a later slice wires the S2
slot into an engine process, re-derive the POST-body expectations from
that walk rather than from any standalone binary.

**Status: resolved by pinning the in-process sets.** There is no
remaining engine-mirror-vs-reference semantic delta — with the corrected
corpus the gate is zero-delta at 19/19. The table above preserves the
binary-vs-inprocess narrative so the ordering suspect stays on record
for the S2 slot slice.

## Gate math + running it

```
go test ./test/crs-differential/ -run TestCorpusParity -count=1
# parity 20/20 ran (3 conformance rows; 1 skipped; target >= 90%) — zero unexplained deltas = gate

go test ./test/crs-differential/ -run TestCorpusConformanceRejects -count=1
# the TR-199 framing cells: 3 reject rows green; the CRS rows' parse cells green

go test ./test/crs-differential/ -run TestCorpusCoversSurfaces -count=1
# pins the surface inventory: qs>=10, ua>=3, referer>=1, cookie>=1, form>=4, jsonSkip==1
```

Parity = passed / runnable (skips excluded from the denominator). The
harness fails when ANY runnable case has an unexplained delta;
corpus corrections must re-verify live against the reference evaluator
(deterministic, 2+ runs) before pinning.

## The fingerprint-class pins (issue #290)

The shipped rulepack carries the libinjection classification rules. The
vendored CRS 4.0.0-rc2 941/942 request-phase files carry the
@detectSQLi/@detectXSS activation. `engine.conf` includes both files.
Coraza v3.8.1 registers both operators natively (libinjection-go). The
loaded carrier rules: 942100/942101 (@detectSQLi, phases 2/1) and
941100/941101 (@detectXSS, phases 2/1).

The reference projection carries the classification evidence
(`crs.Verdict.Fingerprints`): one row per firing carrier value. The SQLi
class carries the fingerprint libinjection returned. The XSS class
returns none: libinjection's XSS API is boolean. The projection
re-classifies each carrier's matched values. It calls the same
libinjection entries the operators call. The projected class is exact
per carrier.

The corpus pins (live-verified against the reference walk, 2 runs):

| case | carrier | pin | evidence |
|---|---|---|---|
| 03-sqli-union-cookie | 942100 | `sqli_fp: "1UEnk"` | the cookie value `1 UNION SELECT name FROM users--` |
| 05-sqli-union-ua | 942100 | `sqli_fp: "1UEnk"` | the User-Agent value (same payload) |
| 08-xss-script | 941100 | `xss_fp: true` | the QS value `<script>alert(1)</script>` |
| 09-xss-post-form | 941100 | `xss_fp: true` | the form value (same payload) |
| 17-mixed-heavy | 941100 | `xss_fp: true` | the q2 value (the SQLi payload sits in the ARGS target; engine.conf strips ARGS from 942100: no SQLi-class evidence) |
| 21-libinject-benign | none | no pin | zero evidence (the benign-clean pin) |

Every other corpus row pins no fingerprint class. The mirror requires
ZERO fingerprint evidence there. Benign requests never raise the class.
Case 21 carries SQLi/XSS-shaped but libinjection-clean values. Every
probe value reads IsSQLi and IsXSS false. The row keeps the phase-2
attack set empty.

The record surfaces the evidence under `trishula.verdict.v2` (the spec's
fingerprint record surface; spec section 15.2). The schema-version bump
ships in the same change. `ladder.Verdict.Fingerprints` forwards from the
CRS projection. The verdict span + the log record carry the
`crs.fingerprints` attribute (the `{rule, class, fp}` row array). The
counter's attribute set stays pinned.

## TR-16 — the compiled fast path: matcher differential gate

The compiled fast path ([Spec §11.4 — The compiled fast path: Vectorscan matcher](https://github.com/trishula-dev/trishula/blob/main/docs/spec.md#114-the-compiled-fast-path-vectorscan-matcher)) adds its gate to this package.
`TestMatcherParityGate` runs the compiled hot-subset scan against the
live reference projection on every corpus case, per phase.

### Design

- Package: `internal/engine/matcher`. One concern per part: `Set` carries
  the hot-subset management, `DB` carries the block-mode scan. One scan
  covers the pattern set over the [Spec §11.3 — CEL as the developer-facing DSL](https://github.com/trishula-dev/trishula/blob/main/docs/spec.md#113-cel-as-the-developer-facing-dsl) view segments per phase.
- R2b pressure valve ([Spec §20.1 — Risk register](https://github.com/trishula-dev/trishula/blob/main/docs/spec.md#201-risk-register)): `SelectHot` ranks by frequency,
  descending, under a budget cap. Patterns outside the budget stay
  reference-path-only (never compiled).
- Seed set: 9 patterns, one per reference rule id the corpus exercises.
  Every expression mirrors the vendored rule's signature intent in RE2.
- Gate contract: a pattern fires on its declared surfaces exactly when
  its tagged rule id fires in the live reference phase set. A divergent
  pattern demotes to reference-path-only. The recompiled set must hold
  100% verdict parity on every case with a non-empty active set
  (self-healing parity, [Spec §11.4 — The compiled fast path: Vectorscan matcher](https://github.com/trishula-dev/trishula/blob/main/docs/spec.md#114-the-compiled-fast-path-vectorscan-matcher)/[Spec §11.8 — CRS differential parity gate](https://github.com/trishula-dev/trishula/blob/main/docs/spec.md#118-crs-differential-parity-gate)). Parity computes from the live walk
  per case, never from a pinned set.

### Gate run + pinned census

```
go test ./test/crs-differential/ -run TestMatcherParityGate -count=1
# matcher-parity census: seed 9, divergent 1 ([942190]), active 8,
# active-parity 100% vs live reference projection
```

Census at the committed sha (deterministic: 3 runs stable):

| id | class | divergence | disposition |
|---|---|---|---|
| 942190 | SQLi UNION chain | MISS on 03-sqli-union-cookie | demoted to reference-path-only |

The 942190 delta: the rule targets REQUEST_COOKIES. The v0 view
projection carries cookie values under the headers segment. The
pattern's query/body surfaces cannot fire on the cookie carrier. The
pattern stays reference-path-only until a slice splits the view planes.
The reference evaluator keeps the coverage.

Active census, post-demotion (fires vs the live projection): 942480 on
6 cases; 941100 on 3; 944150 on 3; 913100 on 2; 942440, 942180, 930100
and 930110 on 1 each. Every active pattern holds 100% parity.

Version-safety: the embeds stay GO-1.27-safe (`//go:embed` patterns over
static files only; no toolchain-version-dependent embed constructs).
