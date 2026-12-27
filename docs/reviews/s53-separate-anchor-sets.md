# Review — s53-separate-anchor-sets

[Story](../stories.md) · [Plan](../plans/s53-separate-anchor-sets.md) · [Verification](../verif/s53-separate-anchor-sets.md)

Method version: 0.13.0
Recorded: 2026-12-27T00:47:45+01:00

Diff reviewed: `git diff main...story/s53-separate-anchor-sets`, in a context that did not write it. Findings rated critical, major or minor.

Review status: complete
Fix loop: 0
Reviewed tree: c49eae24973bcf963ceb140e5cdb7e1f466a3fdf

## When blocked
- Failure cause: —
- Missing: —
- Required adaptation: —
- Next action: —

## Ownership
Diff listed with `git diff --name-only main...story/s53-separate-anchor-sets`, each path held against the story's `Owns` (`crates/nacre-validate/`, `docs/security/attacks/pades.md`).
- [x] Every path inside `Owns`: five files of `src/`, two new test files and `pades.md`; the plan, research, verification and QA files are the story's own evidence. `docs/tokens/s53-separate-anchor-sets.md` is written by `po record tokens`, as its header says: pipeline bookkeeping, no finding.
- [x] Outside `Owns` → major: none
- [x] Inside another running story's `Owns` → critical: none (`git worktree list` shows `main` and this lane only)
- [x] No `Owns` line on this story → not the case

## Evidence reused
- [x] `po-gate verif-current s53-separate-anchor-sets` → exit 0, record reused (`Verification mode: record`): `cargo test --workspace` and `cargo clippy --workspace --all-targets --all-features -- -D warnings` exited 0 on this code. Its "Not proven here" was read.
- [x] `po-gate qa-current s53-separate-anchor-sets` → exit 0; the QA report has no finding to carry over.

## Plan
- [x] Each task present: types, routing, state, implementer tests, documentation, bench (by hand, per the record). Nothing outside the plan; `## Reuse` matches the diff.
- [x] Run interdicts, one by one: diff limited to the announced paths; `crates/nacre-revocation/`, `conformance/` and every `Cargo.toml` untouched; existing test files and `mod tests` blocks untouched; `level.rs` and `policy.rs` untouched; no public signature changed, both new types `#[non_exhaustive]`; no `SystemTime::now()` in `src/`; `verify_token` called once per timestamp; no private project named, the rule stated without a walkthrough; oracle sum kept.

## References
- [x] Every import, call and API confirmed: `build_path`, `Rules`, `ChainDefect::NoPath`, `RevocationPool::verdict` and `::answer`, `judge_path`, `Structure::read`, and the forge helpers of the tests.
- [x] Each read of the anchors followed: signer's path → `signers`; authority's path, strict and rebuilt → `timestamp_authorities`; level → union; early return → both sets empty. The rebuilt path is never exposed nor read by a verdict.

## Rules
- [x] `AGENTS.md` conventions respected: no clock read, no unwrap or indexing in `src/`, comments in English; `cargo fmt --all --check` clean.
- [x] No accepted ADR contradicted (ADR-0003, ADR-0025, ADR-0026, ADR-0030, ADR-0032).

## Tests
- Oracle: `po-gate oracle-intact s53-separate-anchor-sets` → exit 0
- [x] Floor: `po-gate floor-guard s53-separate-anchor-sets main` → 0, nothing lowered. `po-gate oracle-intact s53-separate-anchor-sets` → 0, intact.
- [x] Assertions pin the acceptance criteria through the public API, with real tokens, CRLs and signatures; none of the six empty test shapes. The `RevocationSource` stub is justified in the plan. One branch is left out, see Findings.
- [x] Within `Test budget`: 12 tests out of 25
- [x] Bite 1: signer's path built from the union → 2 failing tests (`each_path_ends_in_the_set_of_its_role`, `signer_rooted_among_the_authorities_has_no_chain`) → undone, `git diff --exit-code` clean
- [x] Bite 2: authorities' path built from the union → 2 failing tests (`each_path_ends_in_the_set_of_its_role`, `authority_rooted_among_the_signers_dates_nothing`) → undone, `git diff --exit-code` clean
- [x] Bite 3: `declared` counts a hold only, no longer a plain revocation → 3 failing tests (`authority_revocation_is_declared_whatever_the_dates`, `source_is_asked_about_an_expired_authority`, `ocsp_response_declares_the_authority_revoked`) → undone, `git diff --exit-code` clean
- [x] Bite 4: `declared` no longer given `source` for an authority within its validity → 0 failing tests in the whole `cargo test -p nacre-validate` → undone, `git diff --exit-code` clean. See Findings.
- [x] Tests the story made useless: none

## Neighbours
- [x] Callers read: the four existing entry points all end in `validate_with` with one set in three roles, so their early return and paths are those of `main`; `JudgedTimestamp` is built only in `validate.rs`, at both places with the new field. `answers` is cached per pair, so asking the source earlier changes no later verdict on the same signature.

## Lenses
Lenses run: security (paths to trust and signature checks on hostile files, `validate.rs`, `revocation.rs`), performance (`source` called inside the loop of `declared`)
- [x] Each lens finding graded and listed under Findings

## Findings
Security findings: 1 — decision d-0001
- major — crates/nacre-validate/src/validate.rs:719 — No test covers the state read from a `RevocationSource` for an authority within its validity, the ordinary online case of criterion 7. Replacing `self.source` by `None` on this line leaves the whole `nacre-validate` suite green: `source_is_asked_about_an_expired_authority` exercises only the rebuilt path of line 692. The code is right today, and QA saw it work outside the suite, but a regression would silently turn `Revoked` into `NoData`. Add the case at a control date before the authority's `notAfter`.
- minor — crates/nacre-validate/src/validate.rs:719 — Potential impact: through this line and line 692, the existing entry points now ask `source` about certificates they never asked about before (an expired authority, and what follows the first refusal in `judge_path`). Verdicts do not move, but an online caller gets more requests. Only the rustdoc of the new `validate_with_anchor_sets` says so; that of `validate_with_revocation`, where `source` is described, does not.

## Not verified
- The two conformance tests against DSS 6.5.1 (`public_lta_file_has_the_dss_level_with_two_sets` and the campaign) were not run: this review did not start the bench. The record and QA both report them passing (265 cases, 0 different under `dss()`, 0 unexplained under `strict()`). A person should check that `conformance.yml` passes on the pull request.
- No real `RevocationSource` over a network was exercised, only stubs. A person should run one online validation with a live authority.
- QA `## Not seen`: the full existing suite was not rerun by QA; the record holds that run.
- QA `## Not seen`: `TimestampDefect::SignedBytes` and `CaKeyIdentifierMissing` together with the new field were reached by no scenario. Read here only: the first gives `NoData`, the second the state of its path. A forged file for each would cover them.
- QA `## Not seen`: the campaign took five runs. Two stopped when the bench's test timestamp server closed the connection, cause not looked into, and one hit a deadline. If `conformance.yml` is unstable, start there.
- QA `## Not seen`: on the public B-LTA file, DSS reports the document timestamp `PASSED` while Nacre lists it with `Revocation(Missing { depth: 0 })`, under `dss()` too. `main` gives the same defect, so it is outside this story; a person should decide whether to file it.
- QA `## Not seen` also notes the file name replaced in two transcripts, and the uncommitted rows of `docs/tokens/s53-separate-anchor-sets.md`, still present at this review and written by the token accounting.

Max severity: major
Ship allowed: yes

Method version: 0.13.0
Recorded: 2026-12-27T01:13:44+01:00

Diff reviewed: `git diff main...story/s53-separate-anchor-sets`, in a context that did not write it. Findings rated critical, major or minor.

Review status: complete
Fix loop: 1
Reviewed tree: e03631c73ca38348f8e24697a4f6f3658747c033

## When blocked
- Failure cause: —
- Missing: —
- Required adaptation: —
- Next action: —

## Ownership
Diff listed with `git diff --name-only main...story/s53-separate-anchor-sets`, each path held against the story's `Owns` (`crates/nacre-validate/`, `docs/security/attacks/pades.md`).
- [x] Every path inside `Owns`: five files of `src/`, two new test files and `pades.md`. The plan, research, verification, review and QA files are the story's own evidence; `docs/tokens/s53-separate-anchor-sets.md` is written by the token accounting.
- [x] Outside `Owns` → major: none
- [x] Inside another running story's `Owns` → critical: none (`git worktree list` shows `main` and this lane only)
- [x] No `Owns` line on this story → not the case

## Evidence reused
- [x] `po-gate verif-current s53-separate-anchor-sets` → exit 0, record reused (`Verification mode: record`): `cargo test --workspace` and `cargo clippy --workspace --all-targets --all-features -- -D warnings` exited 0 on this code. Its "Not proven here" was read.
- [x] `po-gate qa-current s53-separate-anchor-sets` → exit 0; its one verified finding is carried to Findings.

## Previous findings
- [x] Decision d-0001: lifted. What it asked for is in the code and in the rustdoc.
- [x] Major of loop 0 (state read from a source for an authority within its validity): closed. `source_is_asked_about_an_authority_within_its_validity` covers it, and the mutation that failed no test at loop 0 now fails one (Bite 1).
- [x] Minor of loop 0 (rustdoc of `validate_with_revocation` silent on the added requests to `source`): closed. It now says which certificates `source` is asked about and that no verdict changes; `validate_with_policy` refers to it.

## Plan
- [x] Each task present. The fix run adds only what loop 0 raised: a second revocation pool read by `declared` alone, `document_token` split from `document_time`, two tests and the rustdoc.
- [x] Run interdicts, one by one: diff limited to the announced paths; `crates/nacre-revocation/`, `conformance/` and every `Cargo.toml` untouched; existing test files and `mod tests` blocks untouched; `level.rs` and `policy.rs` untouched; no public signature changed, both new types `#[non_exhaustive]`; no `SystemTime::now()` in `src/`; `verify_token` called once per timestamp; no private project named; oracle sum kept.

## References
- [x] Every import, call and API of the fix run confirmed: `SignedData::from_der`, its `certificates` and `crls`, `RevocationPool::from_der`, `::verdict` and `::answer`, and `document_timestamp` in the test forge.
- [x] Each read of the new pool followed: it reaches `declared` only, on the strict path and on the rebuilt one. `judge_path` receives the first pool for the authorities and for the signer.
- [x] The limits written in the rustdoc hold in the code: the 256-item cap applies to each pool separately, and `Crl::status` does refuse the CRLs it names.

## Rules
- [x] `AGENTS.md` conventions respected: no clock read, no unwrap or indexing in `src/`, comments in English; `cargo fmt --all --check` clean, run here.
- [x] No accepted ADR contradicted (ADR-0003, ADR-0025, ADR-0026, ADR-0030).

## Tests
- Oracle: `po-gate oracle-intact s53-separate-anchor-sets` → exit 0
- [x] Floor: `po-gate floor-guard s53-separate-anchor-sets main` → 0, nothing lowered. `po-gate oracle-intact s53-separate-anchor-sets` → 0, intact.
- [x] Assertions pin the acceptance criteria through the public API, with real tokens, CRLs and signatures; none of the six empty test shapes. The `RevocationSource` stub is justified in the plan.
- [x] Within `Test budget`: 14 tests out of 25. The plan foresaw 12; the two more answer loop 0.
- [x] Bite 1: `declared` no longer given `source` for an authority within its validity → 1 failing test (`source_is_asked_about_an_authority_within_its_validity`) → undone, `git diff --exit-code` clean
- [x] Bite 2: the CRLs of document timestamp tokens merged into the pool every verdict reads → 1 failing test (`crl_of_a_document_timestamp_token_sets_the_state_alone`) → undone, `git diff --exit-code` clean
- [x] Bite 3: the same CRLs merged only into the pool that judges the signer → 0 failing tests in the whole `cargo test -p nacre-validate` → undone, `git diff --exit-code` clean. See Findings.
- [x] The bites of loop 0 on the two anchor sets were not repeated: the fix run does not touch those lines.
- [x] Tests the story made useless: none

## Neighbours
- [x] Callers read: the existing entry points all end in `validate_with` with one set in three roles. `document_time` and `proven_time` have no caller outside `Context::judge`. The order of the checks and the defects of a document timestamp are unchanged by the split.

## Lenses
Lenses run: security (paths to trust and signature checks on hostile files, `validate.rs`, `revocation.rs`), performance (`source` called inside the loop of `declared`, second pool built per signature)
- [x] Each lens finding graded and listed under Findings. Performance: none; the second pool has the same cap as the first and its answers are cached.

## Findings
Security findings: 1 — decision d-0002
- minor — crates/nacre-validate/tests/authority_revocation.rs:223 — The rustdoc says the CRLs of document timestamp tokens never count in a verdict. The test holds this for the authorities only: its token carries a CRL about the authority, none about the signer. Judging the signer's path alone with these CRLs leaves the whole `nacre-validate` suite green. The code is right today, QA saw the signer case work outside the suite, and the likelier regression, one merged pool, is caught. Add to the token a CRL of the house root that revokes the signer.

## Not verified
- The two conformance tests against DSS 6.5.1 (`public_lta_file_has_the_dss_level_with_two_sets` and the campaign) were not run: this review did not start the bench. The record and QA both report them passing on this code (265 cases, 0 different under `dss()`, 0 unexplained under `strict()`). A person should check that `conformance.yml` passes on the pull request.
- The record says two campaign launches of the fix run stopped when the bench's timestamp server closed the connection, cause not looked into. If `conformance.yml` is unstable, start there.
- QA `## Not seen`: the existing suite was not rerun by QA; the record holds that run.
- QA `## Not seen`: the 256-item cap on revocation data was reached by no scenario, and no offline test reaches it for the second pool. Read here only; a forged file with more items would cover it.
- QA `## Not seen`: `TimestampDefect::SignedBytes` and `CaKeyIdentifierMissing` together with the new field were reached by no scenario. Read here only: the first gives `NoData`, the second the state of its path. A forged file for each would cover them.
- QA `## Not seen`: no `RevocationSource` over a real network, only a stub. A person should run one online validation with a live authority.
- QA `## Not seen`: on the public B-LTA file, DSS reports the document timestamp `PASSED` while Nacre lists it with `Revocation(Missing { depth: 0 })`, under `dss()` too. `main` gives the same defect, so it is outside this story; a person should decide whether to file it.
- QA `## Not seen` also notes the file name replaced in two transcripts, and the uncommitted rows of `docs/tokens/s53-separate-anchor-sets.md`, still present at this review.

Max severity: minor
Ship allowed: yes
