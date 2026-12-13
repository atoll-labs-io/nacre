---
validated: yes
---
# Plan — s52-judged-timestamps

[Story](../stories.md) · [Research](../research/s52-judged-timestamps.md)

Branch `story/s52-judged-timestamps`. Read `docs/research/s52-judged-timestamps.md` first; this plan builds on it without repeating it. No choice waits for a person; no ADR is drafted (the shape follows `Defect` and `CertificatePath`, no dependency is added).

## Story
`SignatureValidation` exposes the timestamps `nacre-validate` judged for each signature, so Patelle prints their dates and the renewal deadline without reading tokens itself (nacre#164).
- AC1: signature timestamps, then each document timestamp after the signature, oldest first. Each has a kind, a `genTime`, the TSA path built (at least the TSA certificate) and a verdict.
- AC2: on the s51 B-LTA file, two entries whose `genTime` and TSA certificate are DSS 6.5.1's (conformance test).
- AC3: a refused token (wrong imprint, path not built) is listed with its defect and no path; no timestamp gives an empty list.
- AC4: `best_signature_time` equals the `genTime` of the entry that proves it, and a test checks it.
- AC5: nothing public renamed or removed; one new field; new public types `#[non_exhaustive]`; the crate docs stop saying document timestamps are left out.

Reading of AC1 (research, first facts): "its `genTime`" means the `genTime` of a token that verifies. A token that does not verify has `gen_time: None`, since only a verified token gives one (`crates/nacre-tsp/src/token.rs:71-111`). "Oldest first" means file order: signature timestamps in CMS attribute order, then document timestamps by revision.

## Reuse

| New code | Rung that holds | Why each rung above fails |
| --- | --- | --- |
| TSA path of an entry | `CertificatePath` (`crates/nacre-validate/src/chain.rs:130-136`), as the story asks | — |
| Verdict on an entry | `ChainDefect`, `RevocationDefect`, `Defect`, `nacre_tsp::Error`, wrapped in one new enum `TimestampDefect` | No existing type names "a token refused at step n of `proven_time`". `Defect` is the signature's verdict, and its sub-indication mapping (`report.rs:347-397`) does not apply to a token |
| Entry and kind | new `JudgedTimestamp`, `TimestampKind` in `report.rs` | Nothing public carries a token's date and kind; `level::DocumentTimestamp` is `pub(crate)` and unverified |
| Judging each token | `Context::proven_time` / `document_time` (`crates/nacre-validate/src/validate.rs:510-588`), made to return what they already compute | — |
| DSS's timestamps in the conformance test | `Dss::validate` keeps the raw JSON (`crates/nacre-conformance/src/client.rs:60-90`); `serde_json` and `sha2` are already available to the tests | Changing `nacre_conformance::Reports` is outside `Owns` (story notes) |

## Acceptance tests

| Oracle file | cksum |
| --- | --- |
| `crates/nacre-validate/tests/judged_timestamps.rs` | `2022267033 13380` |

| Criterion | Test |
| --- | --- |
| AC1 | `public_lta_file_lists_both_timestamps_offline` (kinds, order, `genTime`, TSA certificate, verdict on the real file) and `best_signature_time_is_the_entry_that_proves_it` (forged: signature then document, full path leaf to anchor) |
| AC2 | `public_lta_timestamps_match_dss` (`#[ignore = "conformance"]`, reads `DiagnosticData.Timestamp` of DSS's JSON). The values DSS gave on the same bytes are also pinned offline in `public_lta_file_lists_both_timestamps_offline` |
| AC3 | `refused_tokens_are_listed_and_an_unstamped_signature_has_none`: wrong imprint gives `Token(ImprintMismatch)`, no `genTime`, no path; a TSA no anchor certifies gives `Chain(NoPath)` with its `genTime` and no path; B-B gives an empty list |
| AC4 | `best_signature_time_is_the_entry_that_proves_it`: the earliest `genTime` is refused and the proof comes from the later entry; also asserted on the real file under `dss()` |
| AC5 | not a test: the reviewer checks the diff (no public name removed, the new types `#[non_exhaustive]`) and `grep -n "left out of the result" crates/nacre-validate/src` (empty). The existing suite compiling unchanged is the API check |

The oracle was checked outside the worktree, on a copy with a throwaway patch shaped like tasks 1–2. The three offline tests passed, the whole `cargo test -p nacre-validate` stayed green, clippy `-D warnings` and `rustfmt --check` were clean. The conformance test was compiled, not run. On the code as it stands the oracle does not compile.

## Tasks
1. [x] **Public types and field** (`crates/nacre-validate/src/report.rs`, `src/lib.rs:98`). Add, each with rustdoc:
   - `#[non_exhaustive] #[derive(Debug, Clone, Copy, PartialEq, Eq)] pub enum TimestampKind { Signature, Document }`;
   - `#[non_exhaustive] #[derive(Debug)] pub enum TimestampDefect`, one variant per step of `proven_time`:
     - `SignedBytes(Defect)`: a document timestamp whose `/ByteRange` or `/Contents` fails the checks of `signed_bytes`, or holds no DER, given as `Defect::ContentsNotDer`. Box it only if clippy's `large_enum_variant` asks;
     - `Token(nacre_tsp::Error)`;
     - `Chain(ChainDefect)`;
     - `CaKeyIdentifierMissing { depth: usize }`;
     - `Revocation(RevocationDefect)`;
     - `AfterControlDate`;
   - `#[non_exhaustive] #[derive(Debug)] pub struct JudgedTimestamp { pub kind: TimestampKind, pub gen_time: Option<SystemTime>, pub path: Option<CertificatePath>, pub defect: Option<TimestampDefect> }`. `gen_time` is `Some` once the token verifies. `path` is `Some` once the TSA path was built, kept when a later step refuses it, as `after_chain` keeps the signer's. `defect: None` means the entry proves its `genTime`.
   - `pub timestamps: Vec<JudgedTimestamp>` on `SignatureValidation`, after `best_signature_time`. Its doc says: oldest first in file order, empty when no timestamp, when no anchor was given, or when the signature failed before its chain was judged. `sound` and `defective` set it to `Vec::new()`.
   - Re-export the three types from `lib.rs`.

   Test: the oracle compiles.
2. [x] **Judge each token into an entry** (`crates/nacre-validate/src/validate.rs`). Make `proven_time` (`:556-588`) return a `JudgedTimestamp` for a given kind, keeping its order of checks exactly:
   - `verify_token` error → `Token`;
   - `build_path` error → `Chain`, no path;
   - `ca_without_key_identifier` → `CaKeyIdentifierMissing`;
   - `judge_path` error → `Revocation`;
   - `genTime > at` → `AfterControlDate`.
   Make `document_time` (`:510-539`) return an entry of kind `Document`: a `signed_bytes` error or a missing `der_prefix` gives `SignedBytes`, with no `genTime` and no path. In `judge` (`:390-403`), turn `filter_map` into `map`, collect `stamped` then `archived` into `timestamps`, and derive `best_signature_time` as the earliest `gen_time` of the entries whose `defect` is `None`. That is the same value as today. Set `timestamps` in the three exits (`:441-461`). Keep the early return with no anchors (`:359-361`). Read no clock and add no `unwrap`/indexing. Tests: `refused_tokens_are_listed_and_an_unstamped_signature_has_none`, `best_signature_time_is_the_entry_that_proves_it`, `public_lta_file_lists_both_timestamps_offline`; then the whole crate's suite, unchanged, proves no verdict moved.
3. [x] **Docs** (`src/lib.rs:57-58`, `src/validate.rs:40-41`, `:70-78`). Replace "Document timestamps … are left out of the result" with: document timestamps are not listed as signatures, and each one after a signature is judged into that signature's `SignatureValidation::timestamps`, with its signature timestamps. In `validate_with_revocation`'s doc, say the judged timestamps are returned in `SignatureValidation::timestamps`. Check: `grep -n "left out of the result" crates/nacre-validate/src` is empty; `cargo doc -p nacre-validate --no-deps` prints no warning.
4. [x] **Bench.** Start the bench (`conformance/README.md`), then run `cargo test -p nacre-validate --all-features --test judged_timestamps -- --ignored`. Test: `public_lta_timestamps_match_dss`. If the bench cannot start in this environment, say so in the verification record. Never assert DSS's values by hand in place of the run.

## Scene viewpoints
—

## Run interdicts
- Empty diff outside `crates/nacre-validate/` and the story's docs (`docs/research/`, `docs/plans/`, `docs/verif/`, `docs/reviews/`). Notably `crates/nacre-tsp/`, `crates/nacre-conformance/`, `crates/nacre-core/` and the root `Cargo.toml` stay untouched (story notes, ADR-0003).
- Empty diff on `crates/nacre-validate/src/level.rs`, `policy.rs`, `chain.rs`, `revocation.rs` and `Cargo.toml`: the level stays structural (ADR-0025), no switch is added, no dependency is added.
- Empty diff on every existing file of `crates/nacre-validate/tests/` (support included) and on `conformance/campaign/reports/`: no verdict moves, so no report is regenerated.
- No public item of `nacre-validate` renamed or removed; `SignatureValidation` keeps `#[non_exhaustive]` and every field.
- `proven_time`'s order of checks unchanged: verify, path, CA key identifier, revocation, control date.
- No `SystemTime::now()` in `src/` (conventions).
- The oracle file keeps its sum; any change goes through `## Oracle changes` of the record.

## The pivot
`best_signature_time` becomes a value derived from the list instead of a separate `min()` over `filter_map`. Everything rests on that derivation giving exactly today's value. Three ways it could be wrong:
- an entry whose `defect` is `None` but which today returned `None`, for example the control-date check dropped or moved before `judge_path`. Compare `proven_time`'s five exits one by one with `validate.rs:563-587` on the `main` side;
- a token that today was skipped is now counted. Before, `stamped` read `tokens`, every attribute value capped at 16 (`:720-727`), and `archived` read `later`. The list must cover the same two sources, no more, so check that nothing reads `structure.timestamps` unfiltered;
- an entry whose path is kept although it was never built, or whose path was dropped after a later step refused it. AC3 and `after_chain` decide: `Chain` alone has no path.

The existing tests that assert `best_signature_time` (35 lines in `crates/nacre-validate/tests/`) and the attack corpus are the comparison; the reviewer's bite check is to make the derivation take the earliest `gen_time` regardless of `defect` and watch `best_signature_time_is_the_entry_that_proves_it` turn red.

## Files touched
- `crates/nacre-validate/src/report.rs`, `src/lib.rs`, `src/validate.rs`
- `crates/nacre-validate/tests/judged_timestamps.rs` (oracle, already written)
- `docs/research/s52-judged-timestamps.md`, `docs/plans/s52-judged-timestamps.md`, `docs/verif/s52-judged-timestamps.md`

## Test strategy
Automated, 4 tests out of a budget of 25, all in the oracle file:
- three offline integration tests through the public `validate_with_policy`. They use the real s51 file with Patelle's anchors, plus PDFs forged under a fictitious PKI by `support::forge` (no mock: the real validator, real tokens and CRLs);
- one conformance test against DSS 6.5.1 on the bench, `#[ignore = "conformance"]` as the conventions ask.

That is one test per criterion a test can check; AC5 is a diff and grep check. No implementer test is required. A test on a document timestamp with an unreadable `/ByteRange` (`SignedBytes`) may be added in a separate file if the implementer wants it, within the budget. The existing suite is the non-regression proof that no verdict and no `best_signature_time` moved. The full suite runs once at the end (`Full suite: execute-end`) through `po-run`, then clippy once after the last edit.

Visual checks: none (no screen).

## Done when
- The four tasks are ticked. The offline oracle tests and `cargo test --workspace` pass, and `cargo clippy --workspace --all-targets --all-features -- -D warnings` is clean, both recorded through `po-run` in `docs/verif/s52-judged-timestamps.md`. The conformance test passed on the bench, or the record says why it could not run.
- A review with no open critical finding; one commit `s52-judged-timestamps: Exposer dans SignatureValidation les horodatages que le validateur a jugés` landed through a pull request, which closes nacre#164.
