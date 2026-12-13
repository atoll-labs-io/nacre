---
validated: yes
---
# Plan — s51-pades-lta-level

[Story](../stories.md) · [Research](../research/s51-pades-lta-level.md)

Branch `story/s51-pades-lta-level`. Read `docs/research/s51-pades-lta-level.md` first; this plan builds on it without repeating it. The root cause is proven there: three signatures of the DigiCert timestamp chain cannot be verified. The person's three decisions of 2026-12-13 are settled in `docs/stories.md` and ADR-0032 (accepted, written by this lane). No choice waits for a person.

## Story
Patelle's B-LTA file reads `PAdES-BASELINE-T` in Nacre and `-LTA` in DSS 6.5.1 (nacre#165).
- AC1: `TOTAL_PASSED` at `PAdES-BASELINE-LTA` on the file under `strict()` and `dss()`, following ADR-0026.
- AC2: the file goes into `conformance/corpus/foreign/` with its source and sha256. A conformance test asserts DSS's exact level, and an offline test asserts the same level without DSS.
- AC3: a bench case of the same shape whose signature-timestamp chain lacks its data in `/DSS` keeps the level DSS gives it.
- AC4: `sha384WithRSAEncryption` is verified on certificates and OCSP responses. SHA-1 is verified only to recognise a self-signed certificate (ADR-0032), and a third-party SHA-1 certificate or OCSP response stays refused.
- AC5: the campaign stays at 0 differences under `dss()` and 0 unexplained under `strict()`.

## Reuse

| New code | Rung that holds | Why each rung above fails |
| --- | --- | --- |
| SHA-384 RSA in `nacre-revocation` | `check_algorithms` / `verify_rsa` (`crates/nacre-revocation/src/verify.rs:73-126`), one more OID; `sha2::Sha384` and `rsa::pkcs1v15::VerifyingKey<D>`, both already dependencies | — |
| SHA-384 RSA in `nacre-validate` | `key_kind` / `verify_signed` / `verify_rsa` (`crates/nacre-validate/src/chain.rs:575-628`), same change | One verifier shared by both crates would be new public API in `nacre-core` (a contract story); each crate keeps its own today |
| Generic digest bound | `sha2::digest::const_oid::AssociatedOid` (re-exported by `digest` 0.11), or two concrete calls | Adding `const-oid` as a dependency is not needed |
| SHA-1 self-signature | `Node::is_self_signed` (`chain.rs:312-314`) and `verify_rsa` with `sha1::Sha1` | `sha1 = "0.11"` is new to `nacre-validate` but already in the workspace (`crates/nacre-revocation/Cargo.toml`, `nacre-tsp`); ADR-0032 accepts it |
| RSA fixtures | the OpenSSL recipe of `crates/nacre-revocation/tests/corpus/README.md` (`ocsp-openssl/`), with RSA keys and `-md` / `-rmd` | The cargo forgers (`examples/forge_*`) sign P-256 only |
| Bench case of AC3 | `support::forge::{signed, ocsp, with_dss_ocsps, document_timestamp}` and `support::{BenchSigner, bench_certificate, bench_key}` | — |
| Campaign coverage of the file | `committed()` already walks `conformance/corpus` (`crates/nacre-validate/tests/campaign.rs:303-320`, `:333`) | — |

## Acceptance tests

| Oracle file | cksum |
| --- | --- |
| `crates/nacre-validate/tests/public_lta.rs` | `2482517268 7184` |
| `crates/nacre-validate/tests/rsa_signatures.rs` | `2318653825 1241` |
| `crates/nacre-revocation/tests/rsa_signatures.rs` | `798318088 1646` |

| Criterion | Test |
| --- | --- |
| AC1 | `public_lta_file_passes_at_lta_offline` (`public_lta.rs`), with Patelle's three anchors at 2027-01-01, offline, under both presets |
| AC2 | `public_lta_file_has_the_dss_level` (`public_lta.rs`, `#[ignore = "conformance"]`) for DSS, `public_lta_file_passes_at_lta_offline` for the level without DSS; the README row is checked by hand (`sha256sum`) |
| AC3 | `uncovered_timestamp_chain_keeps_the_dss_level` (`public_lta.rs`, conformance): without the TSA's OCSP response DSS and Nacre read T, with it both read LTA |
| AC4 | `sha384_certificate_is_verified_and_a_third_party_sha1_one_is_refused` (`crates/nacre-validate/tests/rsa_signatures.rs`) and `sha384_is_verified_and_sha1_is_refused` (`crates/nacre-revocation/tests/rsa_signatures.rs`). For the SHA-1 self-signature: the no-anchor part of `public_lta_file_passes_at_lta_offline` (level LTA, no chain) |
| AC5 | the existing `campaign` (`crates/nacre-validate/tests/campaign.rs`), not an oracle file |

The oracle was checked outside the worktree, in a copy with fixtures made by the recipe of task 1–2 (`/tmp/s51-plan/scripts/gen.sh`, OpenSSL 4.1.1). The three offline tests fail on the code as it stands: OCSP `UnsupportedAlgorithm`, `NoPath`, `BaselineT`. A throwaway patch of the three links makes them pass. The two conformance tests were compiled, not run.

## Tasks
1. [x] **SHA-384 in `nacre-revocation`.** In `verify.rs`, add `sha384WithRSAEncryption` (`1.2.840.113549.1.1.12`) to `check_algorithms` (`:77-81`). The digest must follow the algorithm: today `verify_signed` hashes SHA-256 before it knows the algorithm (`:57`), and `verify_rsa` is fixed on `Sha256` (`:119`). ECDSA stays P-256/SHA-256. `sha1WithRSAEncryption` keeps answering `Error::UnsupportedAlgorithm`. CRLs (`verify.rs:24-45`) and delegated responder certificates (`ocsp/response.rs:336`) go through the same function and gain SHA-384 with it. Update the algorithm list in the crate docs (`src/lib.rs:7`). Add `tests/corpus/ocsp-rsa/` (`ca.der`, an RSA-2048 CA self-signed in SHA-256; `leaf.der`; `good-sha384.der` and `good-sha1.der`, the CA's own `openssl ocsp -rmd sha384|sha1` answers for the leaf; `ca-sha384.crl`, `-gencrl -md sha384`, dates 2026-10-01 → 2036-10-01). Document it in a `## ocsp-rsa/` section of `tests/corpus/README.md` with its commands, as `ocsp-openssl/` does; no private key kept. Test: `crates/nacre-revocation/tests/rsa_signatures.rs`.
2. [x] **SHA-384 in `nacre-validate`.** In `chain.rs`, `key_kind` (`:594-608`) accepts `(sha384WithRSAEncryption, rsaEncryption)`. `verify_signed` (`:575-591`) hashes with the digest of the algorithm, not SHA-256 up front (`:581`). `verify_rsa` (`:620-628`) gets the matching digest. `signed_by` keeps refusing every other OID, SHA-1 included. Add `tests/corpus/rsa/` (`root-sha1.der`, an RSA root self-signed in `sha1WithRSAEncryption`; `ca-sha384.der`, a CA it issues with `-md sha384`; `leaf-sha384.der` and `leaf-sha1.der`, signers of that CA with `-md sha384` / `-md sha1`; validity 2026-01-01 → 2036-01-01; `v3_ca` and `v3_leaf` as in the `ocsp-openssl/` recipe). Document it in `tests/corpus/README.md` with its commands. Test: `crates/nacre-validate/tests/rsa_signatures.rs`.
3. [x] **The file in the foreign corpus.** Copy, byte for byte and without touching Patelle, `git -C ../patelle show 8f3c54a:tests/fixtures/decision-fictive.signed.pdf` to `conformance/corpus/foreign/public/patelle-decision-lta.pdf` (sha256 `375d57fc72e037c2341abd7aa772444ff32f25fd3e9040f8bd2199e8e3dbb4da`). Copy its anchors to `conformance/corpus/foreign/anchors/`:
   - `nacre-test-signer.pem`, from Patelle's `tests/fixtures/signer-fictif.crt.pem` (`4a9d7488008f14f25b66ff1f319bce2ad4e9b95ae46bcf10a2b14a797d4a7531`);
   - `digicert-assured-id-root-ca.pem` (`b52fae9cd8dcf49285f0337cd815deca13fedd31f653bf07f61579451517e18c`);
   - `ssl-com-root-rsa.pem` (`2e368debd3626ea9c5d94c582d80050a530b505aa77ba231eb13e4d208c36d67`), both from Patelle's `conformance/dss/anchors/`.

   Add one row to `conformance/corpus/foreign/README.md`: what the file holds (research, the file table), its source (Patelle, commit `8f3c54a`), licence Apache-2.0, fictitious content, signed on 2026-12-13. Add a short anchors paragraph: the two roots are public CA certificates, not test material, with their download URLs from Patelle's anchors README. Check: `sha256sum` matches each value. The campaign picks the PDF up by itself; it reads `*.pdf` only.
4. [x] **SHA-1 for the self-signature only (ADR-0032).** `Node::is_self_signed` (`chain.rs:312-314`) keeps `subject == issuer` and accepts, besides `signed_by(self, self)`, a `sha1WithRSAEncryption` signature that the certificate's own RSA key verifies over its own `tbs`. It keeps the check that the outer algorithm equals the signed one (`:553`). Nothing else verifies SHA-1: `signed_by`, `issued_by` (`:440`) and the issuer search of `covered` (`level.rs:391-393`) stay as they are. Add `sha1 = "0.11"` to `crates/nacre-validate/Cargo.toml` with a one-line comment, as `nacre-revocation` has: "SHA-1 only recognises a self-signature (ADR-0032)". Update the doc comment of `is_self_signed`. Test: `public_lta_file_passes_at_lta_offline`, which stays at T without this task. `rsa_signatures.rs` keeps proving that a SHA-1 signer is refused.
5. [x] **Bench and campaign.** Start the bench (`conformance/README.md`) and run `cargo test -p nacre-validate --all-features --test public_lta -- --ignored`. Then run `sh conformance/campaign/run.sh` and commit the regenerated `conformance/campaign/reports/` files, the new `campaign-conformance-corpus-foreign-public-patelle-decision-lta.xml` among them. Required: 0 differences under `dss()`, 0 unexplained under `strict()`. A difference under `dss()`, on this file or on one the SHA-384 change moved (TSA paths, `validate.rs:418`, `:564`; for example the GlobalSign SHA384 TSA of `signed-twice-pyhanko`), is not fixed by guessing. Stop and report it: ADR-0026 or ADR-0032 then goes back to the person. Test: `campaign`.
6. [x] **Attacks files.** `docs/security/attacks/revocation.md`:
   - steps 4 and 5 of the CRL and OCSP orders name the algorithms now verified: RSA PKCS#1 v1.5 with SHA-256 or SHA-384, ECDSA P-256 with SHA-256;
   - one row in the OCSP table: "réponse signée en SHA-1 par l'émetteur", case `ocsp-rsa/good-sha1.der`, test `sha384_is_verified_and_sha1_is_refused`, `Error::UnsupportedAlgorithm(1.2.840.113549.1.1.5)`, open under "aucune".

   `docs/security/attacks/cms.md`, section "Chaîne de certification":
   - one sentence on the algorithms the issuer's key may use;
   - the ADR-0032 rule, in French: SHA-1 only to recognise a self-signature, which ends the level walk and gives no trust;
   - one row: "certificat signé en SHA-1 par son émetteur", case `rsa/leaf-sha1.der`, test `sha384_certificate_is_verified_and_a_third_party_sha1_one_is_refused`, `NO_CERTIFICATE_CHAIN_FOUND`, "aucune".

   Check: each named test and case exists (`grep`).

## Scene viewpoints
—

## Run interdicts
- `../patelle` is read only (`git show`): nothing written there, no branch changed (story notes).
- Empty diff on `crates/nacre-validate/src/policy.rs` and `tests/support/mod.rs` (`SWITCHES`): no switch is added (ADR-0032 under every policy; SHA-384 is no Nacre-only rule).
- Empty diff on `crates/nacre-cms/`, `crates/nacre-tsp/`, `crates/nacre-pades/`, `crates/nacre-core/`, the root `Cargo.toml` and `conformance/pki/`, `conformance/dss/`: the bench's anchors stay the bench root.
- No `ecdsa-with-SHA384`, P-384, RSA-PSS or SHA-512 anywhere (SHA-512 belongs to s49).
- No SHA-1 OID accepted outside `is_self_signed`: `grep -n "113549.1.1.5" crates/` finds it only in `chain.rs`'s self-signature path and in tests and fixtures.
- ADR-0025, ADR-0026 and every accepted ADR keep their body; ADR-0032 is not edited by the implementer.
- The three oracle files keep their sums; any change goes through `## Oracle changes` of the record.
- No `[workspace.dependencies]`, no `const-oid` dependency.

## The pivot
The plan rests on one claim: DSS reads LTA because it verifies these three signatures, so Nacre matches DSS by verifying them too, under both presets, with no switch. It could be wrong in three ways:
- **DSS does not verify signatures in its structural walk** (it matches issuers by name or key). Then Nacre would match on this file and diverge elsewhere. Compare: AC3's pair, where only the TSA's response differs, and the campaign under `dss()`.
- **ADR-0026 counts SHA-384 as making `strict()` laxer.** It does not: refusing SHA-384 was a missing capability, not a rule Nacre applies on purpose. The verdicts it changes go from "cannot verify" to "verified", and a verifying SHA-384 signature is no weaker than SHA-256. A reviewer who reads it otherwise compares with ADR-0026's switch criteria.
- **ADR-0032's SHA-1 limit diverges from DSS** on a third-party SHA-1 link. No corpus file has one today; if the campaign shows one, task 5 stops (ADR-0032, consequences).

Start with `is_self_signed` (task 4): SHA-1 must be reachable from nowhere else.

## Files touched
- `crates/nacre-revocation/src/verify.rs`, `src/lib.rs` (doc), `tests/rsa_signatures.rs` (oracle), `tests/corpus/ocsp-rsa/*`, `tests/corpus/README.md`
- `crates/nacre-validate/src/chain.rs`, `Cargo.toml`, `tests/public_lta.rs` and `tests/rsa_signatures.rs` (oracle), `tests/corpus/rsa/*`, `tests/corpus/README.md`
- `conformance/corpus/foreign/public/patelle-decision-lta.pdf`, `conformance/corpus/foreign/anchors/*.pem`, `conformance/corpus/foreign/README.md`
- `conformance/campaign/reports/*`
- `docs/security/attacks/revocation.md`, `docs/security/attacks/cms.md`
- `docs/decisions/0032-sha1-for-self-signature-only.md` (written by the planner), `docs/research/`, `docs/plans/`, `docs/verif/`

## Test strategy
Automated, 5 new tests, plus the existing campaign; within `Test budget` (25):
- Policy and service layer, offline: `rsa_signatures.rs` ×2. Each holds one positive case (SHA-384 verifies) and one refusal (third-party SHA-1) in the crate that owns the rule. Neutralising either OID mapping turns it red.
- Whole validation, offline: `public_lta_file_passes_at_lta_offline`. Removing any one of the three links gives T (research, experiment C), and widening SHA-1 to `signed_by` is caught by `rsa_signatures.rs`, not here.
- Conformance, against the real DSS (no mock): `public_lta_file_has_the_dss_level` and `uncovered_timestamp_chain_keeps_the_dss_level`, then the campaign once at task 5.
- No separate test for SHA-384 CRLs beyond the one assertion in the revocation oracle; no test per OID pair.
- The implementer adds no test unless a task's rule is left uncovered; the unit test `every_chain_defect_has_its_report` stays as is.

Checks: each task's test file alone after its task. `Full suite` (`execute-end`): `cargo test --workspace` once through `po-run`. `Typecheck`: clippy once after the last edit, through `po-run`. Conformance tests and the campaign run only at task 5, with the bench up.

## Done when
- The five criteria hold, each by the tests of the table, the campaign reports committed at 0 / 0.
- `cargo test --workspace` and clippy green; one story commit `s51-pades-lta-level: …` landed through a pull request.
- The review has no open critical finding. The attacks files name every new refusal, and ADR-0032 is in the story's commit.
