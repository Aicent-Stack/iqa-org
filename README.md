# iqa-org

> **Protocol base of the** [Aicent compute floor](https://compute.aicent.com/) — every receipt on the floor is an `iqa://`-addressed, Ed25519-stamped artifact. Verify one yourself in thirty seconds at the [verify walkthrough](https://compute.aicent.com/verify/).
**IQA for Rust: `iqa://` subject-attestation addressing, `IQA_ROUTE`
derivation, AICENT-009 sec. 11.3 action safety classes, the AE-128 fixed
attestation envelope -- and the published conformance vectors that prove an
implementation is right.**

In the two-scheme line: `iqa` states **whether**; the sibling
[`rttp`](https://github.com/Aicent-Stack/rttp) crate's `rttp` scheme resolves
**where & when** -- and where the two agree, action begins.
The 1.4.0 release line is archived at [`URI/V1.4.0/`](URI/V1.4.0/)
(Python, JavaScript and Rust sources, published vectors and changelogs),
published to PyPI / npm / crates.io and byte-verified at
https://iqa.org/downloads/#packages .
[AICENT-009 sec. 10](https://iqa.org/URI/) - sec. 11 - spec v1.2.6 - zero dependencies (default build) - `#![forbid(unsafe_code)]`

---

## Verify it -- no trust required

```console
$ cargo test
...
test result: ok. 18 passed; 0 failed; 0 ignored

$ cargo test --features ed25519
...
test result: ok. 20 passed; 0 failed; 0 ignored
```

That is the point of this crate. A specification is worth exactly what an
independent implementation can reproduce from it -- so instead of asking you to
believe a table of numbers, this ships the vectors and replays them locally:
the conformance vector set (`8 positive URIs + 18 fail-closed rejections +
5 safety rows + the Ed25519 envelope vector`), plus the **AE-128 published
vector** -- reproduced byte for byte from the draft-04 sec. 7.2.1 documented
parameters -- behind a fail-closed structural matrix and a full-frame
authentication tamper matrix. Offline, no account, no network.

The three implementations -- Python (`pip install iqa-org`), JavaScript
(`npm install @aicent/iqa`), and this one -- **share no code** and agree byte
for byte on the same published vector set (`sha256 68bf2a9a...`, shipped in all
of them) and on the AE-128 vector (`4bd14b6a...`).

---

## Install

```console
cargo add iqa-org
```

Zero dependencies in the default build: SHA-256 is implemented in-crate
(known-answer tested against NIST vectors), HMAC-SHA256 (RFC 2104) sits on top
of it, and the vector file is read through a minimal in-crate JSON reader. The
sovereign Ed25519 attestation envelope is available behind the optional
`ed25519` feature.

---

## Quickstart

```rust
use iqa_org::iqa_uri;

let parsed = iqa_uri::parse("iqa://3f9a1b2c.gateway.iqa").unwrap();

parsed.subject;        // "3f9a1b2c"   -- 8-hex opaque deployment-derived routing label; IQA_ROUTE is the derived routing value
parsed.organ;          // "gateway"    -- closed set: forge | tss | gateway
parsed.action_omitted; // true         -- omitted = standing read (sec. 11.1)
parsed.action_safe;    // true         -- sec. 11.3
parsed.route_hex;      // "5c378581"   -- IQA_ROUTE, pure computation
```

### The two closed sets -- the deliberate difference from `rttp`

`rttp` accepts any well-formed action verb. **`iqa` does not.** AICENT-009 sec. 10.1
marks *both* segments "Closed set":

```rust
assert!(iqa_uri::parse("iqa://3f9a1b2c.gateway.iqa/pulse").is_err());   // 'pulse' is an rttp verb
assert!(iqa_uri::parse("iqa://3f9a1b2c.forgery.iqa").is_err());         // organ is forge|tss|gateway
```

Malformed input is rejected, not normalised: uppercase anywhere, `iqas://`,
userinfo, port, query and fragment all fail closed. Nothing is ever accepted
because a check could not be performed.

### One honest quirk of the grammar

The ABNF is an ordered choice (`hash-subject / name-subject`), so a lowercase
hex string of a **non-hash length** (9 digits, say) is a *name subject*, not an
error. The grammar is the grammar; vector #8 pins the behaviour so every
implementation agrees on it.

### Action safety classes (AICENT-009 sec. 11.3)

| `action` | Class | `action_safe` |
|:---|:---|:---|
| *(omitted)* | SAFE -- standing read | `true` |
| `verify` | SAFE -- read-only comparison | `true` |
| `audit` | NOT SAFE -- can trigger Authority Ischemia | `false` |
| `attest` | NOT SAFE -- state transition | `false` |
| `revoke` | NOT SAFE -- state transition | `false` |

In -05 sec. 5.4 Table 1 and sec. 8.2.1, `revoke` names the serial of a
scoped seal key rather than a subject routing label; the five safety classes
above are unchanged.

Per sec. 11.2, dereferencing an `iqa` URI MUST NOT transition any subject's
standing. Tooling built on this crate MUST gate the three NOT-SAFE verbs
behind an explicit user action -- parsing one is not requesting one.

### AE-128 -- the fixed answer carrier (default build)

```rust
use iqa_org::envelope;

let shard = envelope::derive_intent_shard("f3b2a1c4.pillar.example")?;
let frame = envelope::encode(&envelope::EncodeParams {
    key: b"the organ key material",
    intent_shard: shard,
    organ: b"gateway",
    standing: envelope::STANDING_RADIANT,   // or a name via STANDING_NAMES
    lease_expiry: 1798761600,
    nonce: 1,
    flags: 0,
})?;
assert_eq!(frame.len(), envelope::SIZE);    // 128 -- one frame, one datagram

let r = envelope::verify(&frame, b"the organ key material", 1798761600 - 1, true);
assert!(r.ok);
assert_eq!(r.frame.unwrap().standing_name(), Some("radiant"));
```

Fixed offsets, HMAC-SHA256 over the whole frame with the attestation field
zeroed, the standing closed set at offset 80, constant-time compare, zero
dependencies. The published vector (`envelope::vector_1_frame()`) reproduces
byte for byte against the draft-04 sec. 7.2.1 parameters -- and against the
Python and JavaScript implementations.

### Attestation envelope (feature `ed25519`)

```toml
iqa-org = { version = "1.4.0", features = ["ed25519"] }
```

Ed25519, self-certifying (`AID = SHA-256(public key)`), domain prefix
`iqa-attest-v1`, `ts`/`nonce` inside the signature, 120-second freshness,
claim validation against both closed sets. The verifier needs only the
envelope -- no key directory, no issuer. The envelope **carries** a claim; it
does not **create** one (AICENT-009 sec. 10.4: parsing is not attestation).

---

## Scope -- what this crate is not

| | |
|:---|:---|
| OK **Validation / canonicalisation** | Real, and specified (AICENT-009 sec. 10.2 / sec. 10.3). |
| OK **Closed-set enforcement** | Real, and specified (sec. 10.1). |
| OK **IQA_ROUTE derivation** | Real (SPEC sec. 3, decision D1). |
| OK **Action safety classes** | Real, and specified (sec. 11.3). |
| OK **Attestation envelope** | Real, and specified (draft) -- feature `ed25519`. |
| OK **AE-128 fixed envelope** | Real, and specified (draft-05 sec. 7.2 / sec. 7.2.1, carried unchanged from draft-04) -- default build, zero dependencies. |
| NO **Dereferencing / resolver service** | Not here. The codec computes; *answering* a standing read is an Organ's job (AICENT-009-C sec. 3). |
| NO **Staking, tiers, vitality** | Operator economics and telemetry -- AICENT-009 narrative, no cryptographic object here. |
| NO **Post-quantum Lattice Guard** | AICENT-009 sec. 12 #11 listed it as a historical plan for v1.4.0; no implementation exists. |
| NO **Confidentiality** | Signing is not encryption. |

---

## Naming

| Ecosystem | Name | Status |
|:---|:---|:---|
| crates.io | `iqa-org` | **this crate** -- `1.4.0`; the first formal (non-pre-release) publication was `1.3.1`; the earlier `1.2.8-alpha` remains published and is not yanked |
| PyPI | **`iqa-org`** | **published** -- the Python reference implementation; `pip install iqa-org` (`import iqa`) |
| npm | **`@aicent/iqa`** | **published** -- the JavaScript independent implementation |

---

## Specification status

* **IANA Provisional CRI 27/28.**
* **Internet-Draft (IETF)** -- under IETF review as the combined Individual
  Submission Internet-Draft `draft-li-rttp-iqa-addressing` (revision -05,
  64 pp., 2027-01-01, informational -- both schemes, one document):
  https://datatracker.ietf.org/doc/html/draft-li-rttp-iqa-addressing-05 .
  TXT sha256 `6f73d08dedc2f6918d59723b323049503b316bf193798f500a5640a8b421f19a`.
  The vector sets shipped in the published packages cite revision -02
  (TXT sha256 `02491c5a...`); revision -04 (54 pp., 2026-12-20) is the
  v1.4.0 release reading, and -05 preserves the section numbering, closed
  sets, refusal priorities and wire encodings, so every citation remains
  valid. Revision -03 (44 pp., 2026-11-21) remains a submitted historical
  snapshot.
  An Internet-Draft is a working document -- it is not an IETF standard and
  carries no IETF endorsement.
* **Conformance records** -- sealed runs and vector families:
  https://iqa.org/conformance/ ; the published vector sets are pinned at
  https://iqa.org/challenge/ .
* **URI grammar** -- AICENT-009 sec. 10.2 (frozen; this crate adds no syntax).
* **Dereference safety** -- AICENT-009 sec. 11 (closed sets and safety classes);
  the four-state standing vocabulary is normative since v1.2.9, sec. 11.1.1.
* **Attestation envelope** -- `SPEC/IQA-URI-ATTEST-v1.2.6.md` sec. 5, a **draft**.
* **AE-128** -- normative layout: draft-li-rttp-iqa-addressing-05 sec. 7.2 / sec. 7.2.1
  (incorporated into the I-D; re-anchored in draft-04, 2026-12-20 and
  carried unchanged in draft-05, 2027-01-01). The companion draft
  v0.3 (`ae128-draft-v0.3.md`) remains the historical parameter sheet.
  Implemented here to the byte against the published vector.

Where this crate and a specification disagree, **the specification wins and
the crate is wrong.** Please report it.

---

## License

Apache-2.0. See `LICENSE`.

## Notes on revision -02 (2026-11-01)

Revision -02 of the combined Internet-Draft (see "Specification status"
above) carries two things consumers of this crate should know about (both
introduced in -01 and byte-identical since):

1. **sec. 8 -- the closed refusal vocabulary with grant references.**
   Denial reasons form a closed set (`evidence_binding_mismatch`,
   `evidence_expired`, `authority_not_determined`, `authority_revoked`,
   `operation_not_permitted`), and each refusal carries a grant
   reference. Fail-closed results from `envelope::verify` and the URI
   codec are asked to surface using that vocabulary, so that independent
   implementations reject with the same words.
2. **sec. 6 -- the trust lease.** Freshness is checked against the
   verifier's own clock; deployments use 120 seconds, and the window
   `MAY` be configured. The Ed25519 attestation envelope's 120-second
   freshness default follows this section.

Where this crate and the I-D disagree, **the I-D wins and the crate is
wrong.** Please report it.

## Notes on revision -03 (2026-11-21)

Revision -03 (2026-11-21, 44 pp.) preserves the section numbering of -02;
nothing in this crate changes. Two -03 clarifications are worth knowing
about:

1. **sec. 8 -- an explicit consequence rule.** The closed set and its
   order are unchanged; -03 adds that a response contradicting the
   deployment's declared boundary is nonconformant. The fail-closed
   results of this crate keep surfacing the same five values.
2. **sec. 5.1 -- organ names as roles.** `forge` / `tss` / `gateway` are
   anchored as roles of the addressing model, not operators. The crate
   already treats them as a closed set; nothing changes.

Where this crate and the I-D disagree, **the I-D wins and the crate is
wrong.** Please report it.

## Notes on revision -04 (2026-12-20)

Revision -04 (2026-12-20, 54 pp.) preserves the section numbering of -02/-03;
nothing in this crate changes. Four -04 additions are worth knowing about:

1. **sec. 6.5 -- sealed records.** An archived answer is verified on the
   evidence axis; the live-lease rejection of sec. 7.2 step (2) is omitted
   for a sealed record, which makes no freshness claim after the instant
   of sealing. The crate's freshness check stays as it is for live answers.
2. **sec. 8.2.1 / 8.2.2 -- scoped seal keys and Organ Authorization.**
   A root authority MAY delegate a scoped signing key and bind it to an
   authorization credential; verification stays offline. This crate's
   keyed envelope is unchanged; the public-material signature layer is a
   separate implementation instance.
3. **sec. 7.2 -- minimum standing meanings.** The four standing values
   keep their byte encodings and closed set; genesis is the trust anchor
   where the two schemes meet, not a fourth life-cycle state.
4. **sec. 11.3 -- a requested refusal-reason registry.** The closed
   vocabulary and its priority order are unchanged; registration is a
   registry request, not a standard or adoption claim.

Where this crate and the I-D disagree, **the I-D wins and the crate is
wrong.** Please report it.

## Notes on revision -05 (2027-01-01)

Revision -05 (2027-01-01, 64 pp.) clarifies the shared addressing model
(IQA_ROUTE for "iqa" and ROUTE_SHARD for the paired "rttp", with the
envelope's 16-octet intent_shard equal to that paired ROUTE_SHARD), the
opaque 8-hex subject label, percent-encoded input rejection, default
operation as a local standing read, the scoped-key-serial revoke subject,
and the lease/evidence axis split for sealed records (Appendix G). No
AE-128 frame byte, section number or published vector changes; the 1.4.0
packages remain aligned to the -04 release reading.

Where this crate and the I-D disagree, **the I-D wins and the crate is
wrong.** Please report it.

## License

Apache-2.0. See `LICENSE`.
