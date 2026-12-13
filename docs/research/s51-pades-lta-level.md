# Research — s51-pades-lta-level

[Story](../stories.md)

## Structuring facts
- **Root cause (found, proven by patched copies outside the worktree):** the level walk `covered` (`crates/nacre-validate/src/level.rs:385-400`) needs three signatures verified on the DigiCert timestamp chain, and Nacre verifies only `sha256WithRSAEncryption` and `ecdsa-with-SHA256` (P-256). (1) The `/DSS` OCSP response for the TSA's issuing CA is signed `sha384WithRSAEncryption`, which `check_algorithms` refuses (`crates/nacre-revocation/src/verify.rs:73-80`), so `Revocation::covers` is false (`level.rs:89-97`, `:394`): **this is the first failure on the code as it stands, and it is outside `crates/nacre-validate/`.** (2) The cross-signed "DigiCert Trusted Root G4" is signed `sha384WithRSAEncryption` by Assured ID Root CA, refused by `key_kind` (`crates/nacre-validate/src/chain.rs:594-608`), so no issuer is found (`level.rs:391-393`). (3) "DigiCert Assured ID Root CA" signs itself `sha1WithRSAEncryption`, so `is_self_signed` (`chain.rs:312-314`) is false and the walk cannot end (`level.rs:388`).
- **The story as first written could not be planned:** its `Owns` left out `crates/nacre-revocation/`, which link (1) needs; removing (2) and (3) alone still gives `PAdES-BASELINE-T` (experiment B below). Settled on 2026-12-13: the person widened s51 (`Owns` now holds `crates/nacre-revocation/`, `docs/security/attacks/` and ADR-0032; complexity 4).
- **The hypothesis of the issue is half true:** the G4 cross-certificate is one of the three links, but not the first one the code meets, and the cause is the signature algorithm, not the cross-signing as such.
- **The cause belongs to the s49 family "algorithme de signature non pris en charge"** (`docs/stories.md:856`, s49 owns `crates/nacre-revocation/`), not to the family "niveau lu sur les horodatages" the story rules out. s49 depends on s52, which depends on s51 (`docs/stories.md:851`, `:902`). Settled on 2026-12-13: s51 carries SHA-384 (RSA) for certificates and OCSP responses; SHA-512 stays with s49.
- **Side effect on the proof of time:** the same `key_kind` refusal of link (2) keeps the DigiCert token from proving any time: `best_signature_time` is `None` on this file under `dss()` (experiment A); fixing (1) and (2) gives the token's `genTime` (experiment C). s52's criterion on `best_signature_time` hangs on it.

## Story
Patelle signs a B-LTA PDF with `nacre-pades`; DSS 6.5.1 reads `PAdES-BASELINE-LTA`, Nacre `PAdES-BASELINE-T`, both `TOTAL_PASSED` (nacre#165). Criteria: LTA under `strict()` and `dss()` on `decision-fictive.signed.pdf`, per ADR-0026; the file in `conformance/corpus/foreign/` with a conformance test and an offline test; a forged case whose signature-timestamp chain lacks revocation in `/DSS` keeps DSS's level; campaign at 0 difference under `dss()`, 0 unexplained under `strict()`.

## Diagnostic

### The file
`git show story/s03-verify-decision:tests/fixtures/decision-fictive.signed.pdf` in `../patelle` (commit `8f3c54a`), 78 742 bytes, sha256 `375d57fc72e037c2341abd7aa772444ff32f25fd3e9040f8bd2199e8e3dbb4da`. Patelle's `tests/fixtures/README.md` declares it fictitious, Apache-2.0. Four revisions: base (ends 744), signature (35 996), `/DSS` (45 322), document timestamp (78 742).

| Object | What it is | Signature algorithm |
| --- | --- | --- |
| signer | `CN=Nacre test signer`, self-signed P-256, also an anchor | ecdsa-with-SHA256 |
| signature timestamp token | DigiCert, carries TSA 2026 1, "G4 TimeStamping … 2025 CA1", G4 cross-signed | — |
| TSA "DigiCert SHA256 RSA4096 Timestamp Responder 2026 1" | issued by CA1 | sha256WithRSA |
| CA1 "DigiCert Trusted G4 TimeStamping RSA4096 SHA256 2025 CA1" | issued by G4 | sha256WithRSA |
| "DigiCert Trusted Root G4" (cross) | issued by Assured ID Root CA | **sha384WithRSA** |
| "DigiCert Assured ID Root CA" | self-signed, anchor | **sha1WithRSA** |
| `/DSS` `/Certs` | signer, TSA, CA1, G4 cross, Assured ID (objects 9-13) | — |
| `/DSS` `/OCSPs` obj 14 | TSA, signed by CA1's key | sha256WithRSA |
| `/DSS` `/OCSPs` obj 15 | CA1, signed by G4's key | **sha384WithRSA** |
| `/DSS` `/OCSPs` obj 16 | G4 cross, signed by Assured ID's key | sha256WithRSA |
| document timestamp | SSL.com, TSA EC P-256, chain sha256WithRSA to the SSL.com root | ecdsa-with-SHA256 |

The `/DSS` holds no CRL, against the story's "OCSP et CRL". Every responder ID equals the issuer key hash: each response is signed by the issuer itself, no delegate.

### Reproduction
A scratch crate in `/tmp/s51-repro/probe` (outside the worktree) calls `validate_with_policy` with the three anchors of the story (DER from Patelle's `conformance/dss/anchors/*.pem` and `tests/fixtures/signer-fictif.crt.pem`). Experiment A, worktree code at `7ebe338`:

| Policy | Control date | Level | Indication | `best_signature_time` |
| --- | --- | --- | --- | --- |
| `strict()` | now, 2027-01-01 | `PAdES-BASELINE-T` | `TOTAL_PASSED` | `None` |
| `dss()` | now, 2027-01-01 | `PAdES-BASELINE-T` | `TOTAL_PASSED` | `None` |
| no anchor | — | `PAdES-BASELINE-T` | — | — |

Reproduced. The DSS level `PAdES-BASELINE-LTA` comes from the issue and Patelle's report; the bench was not started here.

### Hypotheses
1. **The `/DSS` written by `nacre-pades` misses data for the TSA chain.** Refuted if every non-self-signed certificate of the chain has issuer-signed data. Read with OpenSSL: obj 14, 15, 16 cover TSA, CA1 and G4 cross, each signed by the issuer's key. **Discarded:** the file carries what ADR-0025's rule asks.
2. **Only the SHA-384 signature of the G4 cross-certificate (`chain.rs:594-608`) breaks the walk.** Refuted if adding SHA-384 to `key_kind` leaves the level at T. Experiment B: copy of the crates with SHA-384 RSA added to `nacre-validate/src/chain.rs` only, plus self-signature read as subject = issuer: level still T; trace "not covered: CA1 by G4" at `level.rs:394`. **Discarded as sole cause.**
3. **The level walk cannot verify three signatures the DigiCert chain uses: SHA-384 OCSP (`nacre-revocation/src/verify.rs:73-80`), SHA-384 cross-certificate (`chain.rs:594-608`), SHA-1 root self-signature (`chain.rs:312-314`).** Refuted if the level stays below LTA with all three verifiable. Experiment C: SHA-384 RSA added to both verifiers and self-signature read as subject = issuer gives `PAdES-BASELINE-LTA` under `strict()`, `dss()` and with no anchor; `best_signature_time` = token `genTime` under `dss()` (`None` under `strict()`: OCSP older than 24 h, `require_fresh_revocation`, expected). With SHA-384 in both verifiers but no self-signature change, the trace stops at "no issuer for Assured ID Root CA" (`level.rs:391-393`): each of the three is necessary. **Kept.**

## Current code
- `Structure::level` (`level.rs:208-282`): T when a token or later document timestamp exists; LT when `long_term(last)` holds (`:270`); LTA when a later document timestamp covers a state where `long_term` holds (`:273-276`). Here both reduce to `long_term` at the last state (index 3): the document timestamp (end 78 742) is after the last `/DSS` change (45 322), so it does not count (`:300`).
- `long_term` (`level.rs:292-340`): leaves are the signer and the signature timestamp's TSA; each chain is walked by `covered` (`:334`), any `None` gives false.
- `covered` (`level.rs:385-400`): stops at a self-signed certificate, else takes the first candidate that names the child and whose key verifies it (`signed_by`), then asks `Revocation::covers`.
- `Revocation::covers` (`level.rs:83-98`): a CRL verified by the issuer, or an OCSP response for which `status_ignoring_critical_extensions` (`nacre-revocation/src/ocsp/response.rs:157`) is `Ok`; that call verifies the response signature through `verify_signed` (`response.rs:192`, `:336`).
- `verify_signed` / `check_algorithms` (`nacre-revocation/src/verify.rs:50-70`, `:73-104`): SHA-256 hard-coded (`:57`, `:119`); any other signature OID → `Error::UnsupportedAlgorithm`. The same function verifies CRLs (`verify.rs:24-45`).
- `signed_by` / `verify_signed` / `key_kind` / `verify_rsa` (`chain.rs:550-628`): SHA-256 hard-coded (`:581`, `:621`). The same `signed_by` serves `is_self_signed`, path building (`chain.rs:440`) and the TSA paths of the proof of time (`validate.rs:418`, `:564`).

## Attachment points
- `crates/nacre-revocation/src/verify.rs:73-80`, `:57`, `:118-126` — SHA-384 for OCSP and CRL signatures (same function).
- `crates/nacre-validate/src/chain.rs:27-32`, `:575-628` — same for certificate signatures.
- `crates/nacre-validate/src/chain.rs:312-314` — a SHA-1 self-signature recognised there only (ADR-0032); `is_self_signed` has one caller, `level.rs:388`.
- `conformance/corpus/foreign/README.md` and `public/` — the file, its source, sha256, licence.
- `crates/nacre-validate/tests/conformance.rs`, `tests/level.rs`, `tests/campaign.rs` — conformance, offline and campaign tests.

## Verified interfaces
- `validate_with_policy(pdf, &TrustAnchors, SystemTime, Option<&dyn RevocationSource>, &ValidationPolicy) -> Result<Vec<SignatureValidation>, Error>` (`validate.rs:155-163`).
- `TrustAnchors::from_certificates(impl IntoIterator<Item = &[u8]>)`, DER only (`chain.rs:100-115`).
- `ValidationReport::level() -> Option<SignatureLevel>` (`crates/nacre-core/src/report.rs:175`).
- `sha2 = "0.11"` and `rsa = "=0.10.0-rc.19"` are already dependencies of both crates (`crates/nacre-validate/Cargo.toml`, `crates/nacre-revocation/Cargo.toml:17`, `:23`); `sha2` provides `Sha384`/`Sha512`, `rsa::pkcs1v15::VerifyingKey<D>` is generic over the digest. `sha1 = "0.11"` is already used by `nacre-revocation` and `nacre-tsp` (`docs/reviews/s10-revocation-ocsp.md:83`).

## Traps
- Link (1) lives in `nacre-revocation`, whose `verify_signed` also judges every revocation datum of the signer's path (`crates/nacre-validate/src/revocation.rs:11`): widening it changes verdicts, not only levels; the attacks file `docs/security/attacks/revocation.md:12` lists `UnsupportedAlgorithm` as a rejection and must be updated with it.
- Widening `chain.rs` changes path building for every signature and TSA (`validate.rs:418`, `:564`): the campaign may move on other files; s49's file list is the place where such moves are expected.
- SHA-1: verifying a SHA-1 signature anywhere is a security choice (`docs/security/attacks/tsp.md:16` already refuses ESS v1's SHA-1). Limiting it to "is this root self-signed" (no trust is derived from it: the anchor list decides trust) is narrower; treating "certificate equal to an anchor" as the end of the walk avoids SHA-1 but is a different rule from ADR-0025's "except self-signed", and no DSS case has shown it yet.
- `best_signature_time` moves on this file once link (2) is fixed: s52's test `best_signature_time == genTime` depends on it.
- The experiment patches are throwaway (`/tmp/s51-repro/`); nothing was written in the worktree but this file.

## Open questions
Questions 1 to 3 of the first run were answered by the person on 2026-12-13 (`docs/stories.md`, s51): SHA-1 only to recognise a self-signature (ADR-0032, accepted); s51 widened, not split; SHA-384 (RSA) only, SHA-512 with s49.
1. DSS's level on this file was not re-run here; the conformance test of criterion 2 will be the first run in Nacre's bench, whose DSS trusts the bench root only (`conformance/dss/README.md`): it compares levels, which are structural (ADR-0025), not indications.
2. Whether DSS 6.5.1 accepts a third-party SHA-1 signature in its level walk is not known; no corpus file shows one (ADR-0032, consequences).

## Complexity
3 → 4, confirmed by the person. The fix touches two crates, follows ADR-0032 on SHA-1, and changes path building and revocation judgment for every file, so the campaign and the attacks files move with it.

## Split
None: the person chose to widen s51 on 2026-12-13.
