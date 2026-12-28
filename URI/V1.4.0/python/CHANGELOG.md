# Changelog -- iqa (Python)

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
  authority moved from the companion draft to I-D sec. 7.2 (the companion
  draft remains the historical parameter sheet); conformance records now
  point at https://iqa.org/conformance/ and https://iqa.org/challenge/ .
* Self-test counts unchanged: **108 passed with 3 skipped** (111 with
  `[ed25519]`); node --test 19 pass / 0 fail.

---

## [1.3.1] -- 2026-10-04

**AE-128 lands: the answer side gets a wire form.** Counts move from 75/78 to
**108 passed with 3 skipped** (core install) and **111** (with `[ed25519]`).
No grammar, closed-set or wire-format rule of the URI codec changed; the
conformance vector file is untouched (same bytes, same sha256).

### Added

* **`iqa.envelope` -- AE-128**, the fixed 128-byte attestation envelope
  (companion draft v0.3): magic `IQAE`, HMAC-SHA256 over the ENTIRE frame with
  the attestation field zeroed (organ tag, nonce, lease and standing are all
  authenticated), the standing closed set at offset 80
  (`STANDING_CODES` / `STANDING_NAMES`, per AICENT-009 sec. 11.1.1),
  `derive_intent_shard` -- the same SHA-256[0:16] derivation the rttp pulse
  frame carries at offset 0x36. Zero-parser verification: a receiver needs
  only hashlib/hmac and fixed offsets. Standard library only.
* **33 AE-128 self-test checks** (new section [5]): the published vector
  reproduced byte for byte from the documented parameters, the lease boundary
  (inclusive "valid until"), the standing closed set (names and wire codes
  accepted identically, everything else rejected), eleven fail-closed
  structural rejects (wrong length, wrong magic -- including the pulse
  frame's "RTTP" --, unknown version/algorithm, nonzero flags, standing
  outside the closed set, nonzero reserved/extension, non-ASCII organ tag),
  a full-frame authentication tamper matrix: flipping the standing byte,
  altering the organ tag, nonce, lease or shard all fail verification -- and
  end-to-end replay of the shipped `ae128-vectors-v1.json` (one sha256
  across the Python, JavaScript and Rust mirrors).

### Changed

* Package description and keywords mention the envelope.
* **Series designation: `RFC-009` is now `AICENT-009`** throughout the docs,
  docstrings and error messages, aligning the package with the public
  specification line (`iqa.org/AICENT-009/`). Historical entries below keep
  the designation they were written with. The shipped conformance vector file
  is byte-frozen (its sha256 is published) and therefore still carries the
  old designation inside its labels; renaming those labels is a coordinated
  vector-set regeneration, not a documentation edit.

## [1.2.8] -- 2026-09-21

**The envelope now runs without the optional primitive, and the vectors are pure
ASCII.** Counts move from 35/59 to **75 passed with 3 skipped** (core install) and
**78** (with `[ed25519]`). No grammar, closed-set or wire-format rule changed.

### Added

* **A backend abstraction for the attestation envelope** (`AttestBackend`,
  `CryptographyBackend`, `_resolve_backend`, `check_envelope`): the rule layer --
  identity, freshness, claim validation and a tamper matrix -- is now 18 checks
  that need no cryptographic primitive, and the self-test injects a clearly
  labelled test signer (`TestSignerBackend`) where the real backend is absent.
* **A runtime network guard** (`_NetworkGuard`) in the self-test: the run proves
  it opened no socket.

### Changed

* **The shipped vectors no longer contain the section character** (now `sec.`), so
  a byte-for-byte replay cannot depend on a non-ASCII character. The file is
  8,964 bytes, `sha256 8529549e...` -- the same bytes in the Python, Rust and
  JavaScript mirrors.
* **Message text was ASCII-ified** in `iqa_uri.py`, and so was the project
  description on the package index (`sec. 10/sec. 11` in place of a section sign).
  The parser logic is unchanged.
* Counts: 34 conformance, 18 envelope rules, 21 envelope flow, 2 RFC 8032,
  3 zero-dependency = 78.

### Fixed

* Carries forward the 1.2.7 fix: `verify_envelope` no longer raises `NameError`
  when the `[ed25519]` extra is missing -- it degrades through the backend
  abstraction instead.

## [1.2.7] -- 2026-09-19

**Bug fix -- the codec, the vectors and the wire format are unchanged.**

### Fixed

* **`verify_envelope` raised `NameError` when the `[ed25519]` extra was not
  installed.** `InvalidSignature` is imported inside a module-level
  `try/except ImportError`; without the extra the name was never bound, so
  evaluating the `except InvalidSignature:` clause itself raised
  `NameError: name 'InvalidSignature' is not defined` instead of returning the
  documented, fail-closed result. Environments that install the extra were
  never affected.
* **`python -m iqa.selftest` crashed in an install without the extra.** It now
  **skips** the one check that needs the backend and says so in the summary,
  matching the `rttp` package's behaviour: a green summary states what it did
  not verify. Exit status remains 0 when nothing failed.

### Notes

* The exception clauses in `verify_envelope` are now ordered `AttestError` ->
  `(ValueError, TypeError, KeyError)` -> `InvalidSignature`, so the placeholder
  used for the missing name can never swallow an unrelated error.
* Found by installing the published 1.2.6 into an empty virtual environment
  with `--no-index` and running the self-test there -- a check the published
  1.2.6 could not pass.

## [1.2.6] -- 2026-09-19

**Version alignment -- no code change.** Identical to 0.1.0 in every module,
byte layout and conformance vector; the self-test still reports the same 59
checks.

### Changed

* **The version number now mirrors the stack version.** PyPI and npm carry
  `1.2.6`; crates.io carries the same code as the pre-release `1.2.6-alpha`.
* Install command note: on crates.io every published version of this crate is
  a pre-release, so Cargo will not select it from a plain `iqa-org`
  requirement. Write `cargo add iqa-org@1.2.6-alpha`.

## [0.1.0] -- 2026-09-18

Initial public release.

### Added

* **`iqa://` URI codec** (RFC-009 sec. 10.2/sec. 10.3): validate, canonicalise and
  classify -- subject hash forms (8/32/64 lowercase hex) and name forms,
  **closed-set** enforcement for `organ` (`forge`/`tss`/`gateway`) and
  `action` (`verify`/`audit`/`attest`/`revoke`), fail-closed rejection of
  uppercase, userinfo, port, query, fragment, foreign schemes and every
  structural violation. Field names are snake_case so this output and the
  JavaScript package's output compare directly against the vectors.
* **`IQA_ROUTE` derivation** (SPEC/IQA-URI-ATTEST-v1.2.6 sec. 3, decision D1):
  `SHA-256(ASCII(authority))[0:4]` -- pure computation, DNS-free, mirroring the
  RTTP `ROUTE_SHARD` rule.
* **Action safety classes** (RFC-009 sec. 11.3) exposed as `action_safe` --
  omitted/verify SAFE, audit/attest/revoke NOT SAFE.
* **Sovereign attestation envelope** (`iqa.attest`, optional `[ed25519]`
  extra): Ed25519, self-certifying `AID = SHA-256(public key)`, domain prefix
  `iqa-attest-v1`, `ts`/`nonce` inside the signature, 120-second freshness
  window, claim validation against both closed sets, and a fail-closed
  verification order -- a check that cannot be performed is a failure, never a
  pass.
* **59-check self-test with the optional Ed25519 backend (35 by default)** (`python -m iqa.selftest`): 31 conformance + 2
  RFC 8032 + 22 envelope + 4 zero-dependency; replays the shipped vectors
  offline.
* **Conformance vectors** -- 32 published checks in four groups (8 positive /
  18 negative / 5 safety / 1 deterministic envelope), generated by
  `SPEC/tools/iqa_conformance.py`, shipped inside the wheel, and mirrored
  byte-identically in the npm package `@aicent/iqa`.

### Distribution status at this release

| Registry | Name | State |
|:---|:---|:---|
| PyPI | **`iqa-org`** | this package -- `pip install iqa-org`, `import iqa`. The bare `iqa` is unregistered but blocked by PyPI's typosquatting protection (upload rejected 400, "too similar to an existing project") |
| npm | **`@aicent/iqa`** | the JavaScript independent implementation -- bare name blocked by npm's typosquatting protection, published under the project organization |
| crates.io | `iqa-org` | held by this project |

### Specification status

The `iqa` URI scheme is submitted to IANA under RFC 7595 (ticket **#1459963**,
Provisional) and is **under review -- not yet registered**. Every artifact in
this package describes it that way.

[0.1.0]: https://pypi.org/project/iqa-org/
