# Changelog -- iqa (JavaScript)

All notable changes to this package are documented here.
Format: Keep a Changelog; versioning: SemVer.

---

## [1.4.0] -- 2026-12-28

**draft-04 alignment release -- no wire or vector byte change.** The scheme-text reading and
published vector references are aligned with `draft-li-rttp-iqa-addressing-04` (54 pp.,
2026-12-20, TXT sha256 `c2df169d...`). The wire layout, ROUTE_SHARD derivation, standing closed
set and frozen vector bytes stay identical to the 1.3.x line; the v1.3.x 35-vector package corpus
and draft-04 family conformance (https://iqa.org/conformance/) are distinct and complementary.
AE-128's normative home is draft-04 section 7.2 with AE128-VECTOR-1 in section 7.2.1. IANA status
remains Provisional listing under RFC 7595 (CRI 27 / CRI 28). See the V1.4.0 reading at
https://rttp.com/AICENT-002/ and https://iqa.org/AICENT-009/.

### Independent verification (historical 1.3.x corpus)
Paraphern independently ran `rttp[ed25519]==1.3.1` selftest (83/83) and `@aicent/rttp@1.3.1` CLI (35/35) -- package self-tests only -- and replayed the frozen sealed-verdict fixture `7c561d29a22bf7b155225e3560de09e7e9898cbec3d019d92ca27fbfdff6631c` (22/22 subject-URI recompute, exact +/-120s clock boundaries): https://github.com/Aicent-Stack/interchange/issues/1 . roy-tong produced the field-level `ovo.proof/1` comparison and fixed-clock freshness/lease companion case clarifying `check_freshness` (120s timestamp skew) vs AE-128 `check_lease` (in-band `lease_expiry`): https://github.com/Aicent-Stack/interchange/issues/2 . These are field-level cross-checks of the frozen 1.3.x corpus, not an endorsement of draft-04 or 1.4.0, and imply no joint ownership; 1.4.0 leaves all vector bytes unchanged.


## [1.3.2] -- 2026-11-09

**Vector re-anchoring release -- no code change.** The published conformance
vectors are re-anchored to `draft-li-rttp-iqa-addressing-02` (TXT sha256
`02491c5a...`, 40 pp., 2026-11-01): every `applies_to`, `reason` and `why`
field now cites the I-D sections directly (`§§4.2, 5` set-level; per-row
`§4.2` / `§5.1` / `§5.2` / `§5.3` / `§5.4`; the Ed25519 attestation envelope
stays under `AICENT-009 sec. 10-11`, beyond -02). Vector bytes are unchanged
-- only anchor metadata and citation text moved; every replay is
byte-identical.

* **New vector-set digest:** `sha256 68bf2a9a...` (8,970 bytes, was
  `8529549e...` at 8,964 bytes). The AE-128 vector set is re-anchored too
  (`spec` now cites `draft-02 sec. 7.2`; digest `sha256 87444300...`,
  8,163 bytes). Shipped byte-identically in all three packages; manifests
  regenerated.
* **Documented annotations:** the AE-128 `flags 0x0001` and `organ 0xFF`
  negative vectors carry WEAK notes (supported by the field rows today; both
  join the MUST-reject list in -03).
* **Docs:** specification status updated to revision -02 with the TXT digest;
  the IANA line corrected to **registered** (CRI 28, 2026-10-13); AE-128
  authority moved from the companion draft to I-D sec. 7.2; conformance
  records now point at https://iqa.org/conformance/ and
  https://iqa.org/challenge/ .
* All 32 checks identical to 1.3.1; node --test 19 pass / 0 fail.

---

## [1.3.1] -- 2026-10-04

**AE-128 lands: the answer side gets a wire form.** New subpath export
`@aicent/iqa/envelope`; the URI codec, the conformance vector file and its
replay are unchanged (same bytes, same sha256).

### Added

* **`src/envelope.mjs` -- AE-128**, the fixed 128-byte attestation envelope
  (companion draft v0.3): magic `IQAE`, HMAC-SHA256 over the ENTIRE frame with
  the attestation field zeroed (organ tag, nonce, lease and standing all
  authenticated), the standing closed set at offset 80 (`STANDING_CODES` /
  `STANDING_NAMES`, per AICENT-009 sec. 11.1.1), `deriveIntentShard` -- the
  same SHA-256[0:16] derivation the rttp pulse frame carries at 0x36.
  Constant-time compare via `timingSafeEqual`. `node:crypto` only, no build
  step; field names snake_case, byte-comparable with the Python `iqa.envelope`.
* **`test/envelope.test.mjs`** -- the published vector reproduced byte for
  byte from the documented parameters, the inclusive lease boundary
  ("valid until"), the standing closed set (names and wire codes accepted
  identically), eleven fail-closed structural rejects (wrong length, the
  pulse frame's "RTTP" magic included, unknown version/algorithm, nonzero
  flags, standing outside the closed set, nonzero reserved/extension,
  non-ASCII organ tag), and a full-frame authentication tamper matrix:
  flipping the standing byte, altering the organ tag, nonce, lease or shard
  all fail verification.

### Changed

* Package description and keywords mention the envelope.
* **Series designation: `RFC-009` is now `AICENT-009`** throughout the docs,
  source comments and error messages, aligning with the public specification
  line (`iqa.org/AICENT-009/`). Historical entries below keep the designation
  they were written with. The shipped vector file is byte-frozen (published
  sha256) and still carries the old designation inside its labels; renaming
  those labels is a coordinated vector-set regeneration, not an edit.
* README: specification-status section refreshed (combined I-D name
  `draft-li-rttp-iqa-addressing`, iqa IANA name approved / CRI in expert
  review, standing vocabulary normative since v1.2.9, AE-128 roadmap status).

## [1.2.8] -- 2026-09-21

**Version alignment -- no code change.** The code, the vector file and the
self-test result are identical to `1.2.7`; only the version string moves, so the
npm release carries the stack number alongside PyPI (`iqa-org 1.2.8`) and
crates.io (`1.2.8-alpha`).

### Changed

* The README's specification-status section now also records the IETF
  Internet-Draft (`draft-li-iqa-subject-attestation`, Individual Submission)
  alongside the IANA ticket.
## [1.2.7] -- 2026-09-19

**Metadata correction only -- no code change.** Every module, the conformance
vectors (same `sha256 8529549e...`) and all 32 checks are identical to 1.2.6.

### Fixed

* **The npm page showed the wrong Homepage link.** The manifest carried no
  `homepage` field, and npm derives one from `repository` when it is absent --
  so the package page linked to the umbrella repository rather than to this
  project's own site. An explicit `homepage` is now set, which takes
  precedence over the derived value.
* **`repository` now points at this project's own repository.** It named the
  umbrella repository, while the Rust crate of the same project names
  `Aicent-Stack/iqa-org`. npm derives the package page's Repository link from
  this field, and -- when `homepage` is absent -- its Homepage link too, so the
  wrong destination was visible on the page. Both fields are now explicit and
  consistent.
* Distribution table in the README: the crates.io row still said the name was
  "held by this project"; the crate has been published, so the row now states
  the published version and the pre-release caveat that applies to it.

> **Why a new version number.** Published npm metadata is immutable, and a
> version number that has been used can never be used again -- even after an
> unpublish. A link that ships in the manifest can therefore only be corrected
> by publishing the next version. PyPI and crates.io are unaffected and remain
> on their current versions.

## [1.2.6] -- 2026-09-19

**Version alignment -- no code change.** Identical to 0.1.1 in every module,
in the conformance vectors (same `sha256 8529549e...`) and in all 32 checks.

### Changed

* **The version number now mirrors the stack version.** npm and PyPI carry
  `1.2.6`; crates.io carries the same code as the pre-release `1.2.6-alpha`.

## [0.1.1] -- 2026-09-18

**Documentation only -- no code change.** Every module, the conformance
vectors (same `sha256 8529549e...`), and all 32 checks are identical to 0.1.0.

### Fixed

* **README distribution references now match the published Python package.**
  The 0.1.0 README pointed at `pip install iqa` -- the bare name that both
  registries' typosquatting protection ultimately rejected. The Python package
  is published as **`iqa-org`** (`import iqa` unchanged). The install commands
  and the naming table now say so.

### Distribution status at this release

| Registry | Name | State |
|:---|:---|:---|
| npm | **`@aicent/iqa`** | this package |
| PyPI | **`iqa-org`** | published 0.1.0 -- 2026-09-18 -- `pip install iqa-org` |
| crates.io | `iqa-org` | held by this project |

## [0.1.0] -- 2026-09-18

Initial public release.

### Added

* **`iqa://` URI codec** (RFC-009 sec. 10.2/sec. 10.3): validate, canonicalise and
  classify -- subject hash forms (8/32/64 lowercase hex) and name forms,
  **closed-set** enforcement for `organ` (`forge`/`tss`/`gateway`) and
  `action` (`verify`/`audit`/`attest`/`revoke`), fail-closed rejection of
  uppercase, userinfo, port, query, fragment, foreign schemes and every
  structural violation.
* **`IQA_ROUTE` derivation** (SPEC/IQA-URI-ATTEST-v1.2.6 sec. 3, decision D1):
  `SHA-256(ASCII(authority))[0:4]` -- pure computation, DNS-free, mirroring the
  RTTP `ROUTE_SHARD` rule.
* **Action safety classes** (RFC-009 sec. 11.3) exposed as `action_safe`.
* **Conformance vectors** -- 32 checks in four groups (8 positive / 18 negative
  / 5 safety / 1 deterministic Ed25519 envelope), generated by
  `SPEC/tools/iqa_conformance.py` and shipped inside the package; replayed
  offline by `npx @aicent/iqa` and by the **independent** checker in
  `src/conformance.mjs` (which never imports `src/iqa-uri.mjs`).
* **CLI** (`bin/iqa.mjs`): `npx @aicent/iqa [--vectors ./set.json] [--json]`.
* Zero dependencies, Node 18+, no build step.

### Distribution status at this release

| Registry | Name | State |
|:---|:---|:---|
| npm | **`@aicent/iqa`** | this package -- the bare `iqa` name is unregistered but **blocked by npm's typosquatting protection** (too similar to existing short names), so the JavaScript side is published under this project's organization, as `@aicent/rttp` already is |
| PyPI | **`iqa-org`** | the Python reference implementation -- bare `iqa` blocked by PyPI's typosquatting protection, so the distribution is `iqa-org` (`import iqa`) |
| crates.io | `iqa-org` | held by this project |

### Specification status

The `iqa` URI scheme is submitted to IANA under RFC 7595 (ticket **#1459963**,
Provisional) and is **under review -- not yet registered**. Every artifact in
this package describes it that way.

[0.1.0]: https://www.npmjs.com/package/@aicent/iqa
