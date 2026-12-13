# Review — s51-pades-lta-level

[Story](../stories.md) · [Plan](../plans/s51-pades-lta-level.md) · [Verification](../verif/s51-pades-lta-level.md)

Method version: 0.13.0
Recorded: 2026-12-13T11:39:01+01:00

Diff reviewed: `git diff main...story/s51-pades-lta-level`, in a context that did not write it. Findings rated critical, major or minor.

Review status: complete
Fix loop: 0
Reviewed tree: 0e2b40e8e00a9d8862818ac2ab319b1b8c1a1e90

## When blocked
Not blocked.

## Ownership
Diff listed with `git diff --name-only main...story/s51-pades-lta-level`, each path held against the story's `Owns` by the overlap rule of the `review-antihallu` skill.
- [x] Every path inside `Owns`: `crates/nacre-validate/`, `crates/nacre-revocation/`, `conformance/corpus/foreign/`, `conformance/campaign/` (the reports), `docs/security/attacks/`, `docs/decisions/0032-sha1-for-self-signature-only.md` (named in `Owns`, and added by the plan as well). The rest is this story's own pipeline evidence: research, plan, verif, QA.
- [x] Outside `Owns` → major: none
- [x] Inside another running story's `Owns` → critical: none. `git worktree list` shows only this lane and the main checkout.
- [x] `Owns` line present

## Evidence reused
- [x] `po-gate verif-current s51-pades-lta-level` → passes (exit 0), record reused. `Verification mode: record`: unit suite `cargo test --workspace` and type check `cargo clippy --workspace --all-targets --all-features -- -D warnings` both exit 0 on the recorded code; not rerun. Its "Not proven here" says the conformance tests and the campaign ran by hand, outside `po-run`. See Not verified.
- [x] `po-gate qa-current s51-pades-lta-level` (Surface `endpoint`, `QA stage: surfaces`) → passes (exit 0). The QA report has no findings, so none carry over. Its three `## Not seen` items go to Not verified.

## Plan
- [x] Tasks 1–6 are all present: SHA-384 in `verify.rs` with the digest chosen per algorithm. SHA-384 in `chain.rs` `scheme`/`verify_signed`/`verify_rsa`. The file and its three anchors are in the corpus, sha256 re-checked here, all four match the plan. `is_self_signed` accepts a SHA-1 RSA self-signature through `self_signed_in_sha1`, and the outer/inner algorithm check stays in `signed_parts`. Campaign reports regenerated. Both attacks files updated with the planned rows. Nothing outside the plan.
- [x] Run interdicts, each checked:
  - `../patelle` untouched: nothing in the diff.
  - Empty diff on `policy.rs`, `tests/support/mod.rs`, `nacre-cms`, `nacre-tsp`, `nacre-pades`, `nacre-core`, the root `Cargo.toml`, `conformance/pki/` and `conformance/dss/`: confirmed.
  - No ECDSA-SHA384, P-384, PSS or SHA-512: grep finds none in `src`.
  - The SHA-1 OID appears only in `chain.rs` (`SHA1_WITH_RSA_ENCRYPTION`, used in `self_signed_in_sha1` alone) and in a test.
  - ADR-0032 is added, and no accepted ADR is modified.
  - The oracle sums are intact.
  - No `[workspace.dependencies]` and no `const-oid`: `AssociatedOid` comes through `sha2::digest`.

## References
- [x] Every import, call, API and configuration key confirmed: `sha2::digest::const_oid::AssociatedOid`, `rsa::pkcs1v15::VerifyingKey<D>`, `sha1::Sha1` (`sha1 = "0.11"`, the version `nacre-revocation` already uses). `signed_parts` and `self_signed_in_sha1` are private and called where they are defined. `is_self_signed` has one caller (`level.rs:388`, `covered`).
- [x] Values: OIDs `1.2.840.113549.1.1.12` (sha384WithRSAEncryption) and `1.2.840.113549.1.1.5` (sha1WithRSAEncryption) are correct. The fixtures' algorithms are confirmed by the tests' outcomes and the mutations below.

## Rules
- [x] `AGENTS.md` conventions respected: no unsafe, no panicking calls outside tests, no I/O. Test data is fictitious or public, with a README for each corpus. Neither `cms` nor `x509-tsp` is added. The attacks files carry one case and one test per new refusal.
- [x] No accepted ADR contradicted. ADR-0032 option A is implemented as written: SHA-1 only in the self-signature check, and the issuer search in `covered`, `issued_by` and `nacre-revocation` still refuse it. ADR-0025: the level walk still ends on a self-signed certificate. ADR-0026: no switch is added, and SHA-384 is a capability, not a laxer rule.

## Tests
- Oracle: `po-gate oracle-intact s51-pades-lta-level` → exit 0
- [x] Oracle: `po-gate oracle-intact` → exit 0, oracle intact, no `## Oracle changes` rows
- [x] Floor: `po-gate floor-guard s51-pades-lta-level main` → 0 nothing lowered (only locale warnings on binary report files)
- [x] Assertions pin AC1 (LTA under both presets, offline), AC2 (offline half; the DSS half is ignored as conformance), AC3 (conformance), and AC4 (SHA-384 accepted, third-party SHA-1 refused, in both crates). None of the six empty test shapes: real OpenSSL fixtures, real file, no mocks.
- [x] Five new tests, within `Test budget` 25
- [x] Bite, each mutation undone and `git diff --exit-code` clean afterwards:
  - SHA-1 self-signature disabled in `is_self_signed` → 1 failing test (`public_lta_file_passes_at_lta_offline`, level T).
  - SHA-1 widened to third-party signatures in `chain.rs` `verify_signed` → 1 failing test (`sha384_certificate_is_verified_and_a_third_party_sha1_one_is_refused`).
  - `chain.rs` SHA-384 mapped to the SHA-256 digest → 2 failing tests (`public_lta_file_passes_at_lta_offline`, `sha384_certificate_...`).
  - `verify.rs` SHA-384 mapped to the SHA-256 digest → 1 failing test (`sha384_is_verified_and_sha1_is_refused`).
- [x] No test made useless

## Neighbours
- [x] Callers read. `verify_signed` in `nacre-revocation` serves the CRL verifier (`verify.rs:50`), the OCSP response (`ocsp/response.rs:192`) and the delegated responder certificate (`:336`): each gains SHA-384, as planned and documented in `revocation.md`. `signed_by` in `chain.rs` serves `issued_by` (path building, TSA paths) and `covered`: SHA-384 is gained there, and SHA-1 stays refused there. `is_self_signed` has a single caller, `covered`. Gaining it gives no trust: the no-anchor run stays non-passing with no chain.

## Lenses
Lenses run: dependencies — `crates/nacre-validate/Cargo.toml` adds `sha1 = "0.11"`
- [x] The dependency is named and justified in the plan and ADR-0032, and its use is commented in the manifest. The same crate and version are already in the workspace (`nacre-revocation`, `nacre-tsp`), so no new code enters the build graph. No lockfile is tracked (ADR-0003). No finding.

## Findings
- minor — conformance/campaign/reports/campaign-dss.md:255 — Six bench cases changed verdict in the regenerated reports, and neither the record nor the plan explains it. `bench-c42`…`c45` (KU/EKU), `bench-n13` and `bench-n16` move from `TOTAL_PASSED` to `INDETERMINATE / SIG_CONSTRAINTS_FAILURE`, on the DSS side and the Nacre side alike.
  The diff does not cause it: DSS moved too, and nothing in this diff touches the claimed-time judgement. The likely cause is bench clock drift: the cases carry a fixed signing time of 2026-10-22, while the certificates are made at run time.
  The effect is that these cases no longer exercise the rule they were built for. For example, `c42`…`c45` under `dss()` were meant to show that the signer's key usage is not judged, and `campaign-strict.md` still credits `judge_signer_key_usage` for a difference that now has another cause.
  The 0/0 count still holds. Filing an issue for the bench drift is the lead's job under Law 7.

## Not verified
- AC2, DSS half (`public_lta_file_has_the_dss_level`), AC3 (`uncovered_timestamp_chain_keeps_the_dss_level`) and AC5 (the campaign at 0 differences under `dss()` and 0 unexplained under `strict()`). They need the DSS bench (`conformance/compose.yaml`) and its TSA; neither this review nor QA started it, and the QA report lists all three under `## Not seen` for that reason. The record says they ran by hand outside `po-run`. The committed reports agree: no `≠` row in `campaign-dss.md`, and the Patelle file reads `BaselineLta` on both sides. A person should check that `conformance.yml` is green on the pull request before merging.
- The bite was done on the offline oracle tests only, not on the conformance tests.
- The provenance of the two public root PEMs was checked only by their sha256 against the plan's values, not against the CAs' download URLs.
- An untracked `docs/tokens/` directory sits in the worktree. It is not part of the diff and was not reviewed.

Max severity: minor
Ship allowed: yes
