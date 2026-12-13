# Review — s52-judged-timestamps

[Story](../stories.md) · [Plan](../plans/s52-judged-timestamps.md) · [Verification](../verif/s52-judged-timestamps.md)

Method version: 0.13.0
Recorded: 2026-12-13T12:08:53+01:00

Diff reviewed: `git diff main...story/s52-judged-timestamps`, in a context that did not write it. Findings rated critical, major or minor.

Review status: complete
Fix loop: 0
Reviewed tree: 8cfbd184511d4cf9ad41a96801956b67ba3caf6e

## When blocked
- Failure cause: —
- Missing: —
- Required adaptation: —
- Next action: —

## Ownership
Diff listed with `git diff --name-only main...story/s52-judged-timestamps`, each path held against the story's `Owns` (`crates/nacre-validate/`) by the overlap rule of the `review-antihallu` skill.
- [x] Every path inside `Owns`: the four code paths lie under `crates/nacre-validate/`; `docs/research/`, `docs/plans/`, `docs/verif/` and `docs/qa/` files of the story are pipeline evidence. `docs/tokens/s52-judged-timestamps.md` is written by `po record tokens` (its header says so), not by the implementer; treated as pipeline bookkeeping, no finding.
- [x] Outside `Owns` → major: none
- [x] Inside another running story's `Owns` → critical: none (`git worktree list` shows only main and this lane)
- [x] No `Owns` line on this story → not the case

## Evidence reused
- [x] `po-gate verif-current s52-judged-timestamps` → exit 0, record reused (`Verification mode: record`): `cargo test --workspace` and `cargo clippy --workspace --all-targets --all-features -- -D warnings` exited 0 on the recorded code. Its "Not proven here" read: the conformance test ran by hand on the bench outside `po-run`.
- [x] `po-gate qa-current s52-judged-timestamps` (story goes to QA: `QA stage: surfaces`, `Surface: endpoint`) → exit 0; the QA report has no findings to carry over.

## Plan
- [x] Each task present (types and field, judging into entries, docs, bench); nothing outside the plan
- [x] Run interdicts checked one by one: diff limited to `crates/nacre-validate/src/{lib,report,validate}.rs`, the new oracle file and story docs; `level.rs`, `policy.rs`, `chain.rs`, `revocation.rs`, `Cargo.toml` and existing tests untouched; no public item renamed or removed; `SignatureValidation` keeps `#[non_exhaustive]` and every field; `proven_time` keeps the order verify, path, CA key identifier, revocation, control date; no `SystemTime::now()` in `src/`; oracle sum intact.

## References
- [x] Every import, call, API and configuration key confirmed: `ca_without_key_identifier -> Option<usize>` (validate.rs:650), `der_prefix`, `signed_bytes`, `nacre_tsp::verify_token`, `nacre_tsp::Error::ImprintMismatch`, `CertificatePath`, `ChainDefect::NoPath`, forge helpers used by the oracle.
- [x] No value that only looks right: `best_signature_time` derivation (earliest `gen_time` among entries with no defect) matches main's `filter_map(...).min()` over the same two sources (`tokens`, `later`); the five exits of `proven_time` match main's one by one.

## Rules
- [x] `AGENTS.md` conventions respected: no clock read in judging code, no unwrap or indexing in `src/`, errors returned not logged; the new `Debug` types carry only public token and certificate data (ADR-0012).
- [x] No accepted ADR contradicted (ADR-0003, ADR-0012, ADR-0025, ADR-0030 checked against the diff).

## Tests
- Oracle: `po-gate oracle-intact s52-judged-timestamps` → exit 0
- [x] Oracle: `po-gate oracle-intact s52-judged-timestamps` → exit 0, intact
- [x] Floor: `po-gate floor-guard s52-judged-timestamps main` → 0, nothing lowered
- [x] Assertions pin AC1 to AC4 on the real s51 file and on forged PKI PDFs through the public API; none of the six empty test shapes (no mock, real validator, real tokens and CRLs)
- [x] Within `Test budget`: 4 tests out of 25
- [x] Bite 1: dropped `.filter(|entry| entry.defect.is_none())` from the `best_signature_time` derivation (validate.rs:414) → 2 failing tests in `judged_timestamps` (`best_signature_time_is_the_entry_that_proves_it`, `public_lta_file_lists_both_timestamps_offline`) → undone, `git diff --exit-code` clean
- [x] Bite 2: disabled the control-date check (`time > self.at` → `false && …`, validate.rs:639) → 0 failing tests in `judged_timestamps` and `revocation`, and 0 in the whole `cargo test -p nacre-validate` → undone, `git diff --exit-code` clean. See Findings.
- [x] Tests the story made useless: none

## Neighbours
- [x] Callers of the changed code read: `SignatureValidation` is built only inside `nacre-validate` (`sound`, `defective`, `after_chain`, `modified`, and the `judge` exits), all now set `timestamps`; no other crate constructs or re-exports it (no facade crate yet). Nothing broken; the recorded workspace suite passes.

## Lenses
Lenses run: none (no path or content trigger: no auth, route, upload or HTTP-from-input code, no migration, no manifest or lockfile change, no server-side code)
- [x] Each lens finding graded and listed under Findings

## Findings
- major — crates/nacre-validate/src/validate.rs:639 — The control-date rule of `proven_time` (a `genTime` after the control date proves nothing, now exposed as the public `TimestampDefect::AfterControlDate`) is covered by no test: disabling it leaves the oracle file and the whole `nacre-validate` suite green. The rule predates the story, but the story turns its outcome into a public verdict and rewrote the line; QA scenario G showed it once, outside the suite. Add one test where a token's `genTime` follows the control date and assert `AfterControlDate` with its path kept and `best_signature_time` unaffected.
- minor — crates/nacre-validate/src/validate.rs:557 — Out-of-range `self.pdf.get(..b)` / `get(c..end)` are reported as `TimestampDefect::SignedBytes(Defect::ContentsNotDer)`, a label that names the wrong cause; the plan mapped only a missing DER prefix to it. Likely unreachable after `signed_bytes` bounds checks, but a distinct or more neutral defect would read truer.
- minor — crates/nacre-validate/src/report.rs:53 — `JudgedTimestamp::kind` is the only public field of the new types without rustdoc.
- minor — crates/nacre-validate/src/validate.rs:40 — Doc rewraps left uneven: line 41 runs past 100 columns and line 590 breaks after "when it verifies," mid-sentence.

## Not verified
- The conformance test `public_lta_timestamps_match_dss` against the DSS 6.5.1 bench: not run here (bench not started by this review); the record says it passed by hand outside `po-run`, and QA compared against a DSS report on disk. A person should check that `conformance.yml` passes on the pull request.
- `TimestampDefect::SignedBytes` and `TimestampDefect::CaKeyIdentifierMissing`: reached by no test and no QA scenario (QA `## Not seen`, no public-API path with the PDFs at hand). A person or a later story should forge a document timestamp with a malformed `/ByteRange` and a TSA chain whose CA lacks `subjectKeyIdentifier`.
- QA `## Not seen` also notes the uncommitted `docs/tokens/s52-judged-timestamps.md` row written by the session's token accounting, not by the story.
- The conformance campaign was not rerun (record: no verdict meant to move); the offline suite asserting `best_signature_time` stays green per the record.

Max severity: major
Ship allowed: yes
