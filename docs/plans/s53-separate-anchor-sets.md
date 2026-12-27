---
validated: yes
---
# Plan — s53-separate-anchor-sets

[Story](../stories.md) · [Research](../research/s53-separate-anchor-sets.md)

Branch `story/s53-separate-anchor-sets`. Read `docs/research/s53-separate-anchor-sets.md` first; this plan builds on it without repeating it. No choice waits for a person and no ADR is drafted: the API follows the pattern of `ReadOptions` and `ValidationPolicy` (default, then named fields), adds no dependency and no switch (ADR-0026 does not apply), and leaves the level structural (ADR-0025). Validated by the planner (`Plan validation: autonomous`); no human reviewed it.

## Story
An application gives one set of anchors for signers and one for timestamp authorities, and learns whether an authority is declared revoked. The eight criteria are in the research; each has its row under `## Acceptance tests`.

### Public API, additive only
```rust
#[non_exhaustive]
#[derive(Debug, Clone, Default)]
pub struct AnchorSets {
    pub signers: TrustAnchors,
    pub timestamp_authorities: TrustAnchors,
}

pub fn validate_with_anchor_sets(
    pdf: &[u8],
    anchors: &AnchorSets,
    at: SystemTime,
    source: Option<&dyn RevocationSource>,
    policy: &ValidationPolicy,
) -> Result<Vec<SignatureValidation>, Error>;

#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthorityRevocation { Revoked, NotRevoked, NoData }

// JudgedTimestamp gains:
pub authority_revocation: AuthorityRevocation,
```
A caller writes `let mut sets = AnchorSets::default(); sets.signers = …; sets.timestamp_authorities = …;`. Turned down: a function with two `&TrustAnchors` parameters, which a caller can swap with no compile error; a constructor with two arguments, same defect; a date or a depth on `Revoked`, which no criterion asks for.

## Reuse

| New code | Rung that holds | Why each rung above fails |
| --- | --- | --- |
| `AnchorSets` | new type around the existing `TrustAnchors` (`chain.rs:98`) | `TrustAnchors` has no notion of role |
| Private `Roles`, `From<&TrustAnchors>` | new, references only | routing three sets needs a carrier; `From` keeps the existing calls and the unit test of `validate_with` as they are, with no copy |
| Path of an expired authority | `build_path` with `Rules { validity: false, .. }` (`chain.rs:82`, `:216`) | — |
| Revocation state | `RevocationPool::verdict` and `::answer` (`revocation.rs:226-262`), folded by one new function | `judge_path` applies the date rules the criterion excludes |
| `AuthorityRevocation` | new enum | `RevocationDefect` names refusals, with no "not revoked" |

## Acceptance tests

| Oracle file | cksum |
| --- | --- |
| `crates/nacre-validate/tests/anchor_sets.rs` | `917546661 23049` |

| Criterion | Test |
| --- | --- |
| 1 | `each_path_ends_in_the_set_of_its_role` |
| 2 | `signer_rooted_among_the_authorities_has_no_chain` |
| 3 | `authority_rooted_among_the_signers_dates_nothing` |
| 4 | `expired_signer_is_judged_at_the_proven_time` |
| 5 | `revocation_data_of_the_other_set_does_not_count` |
| 6 | `level_is_read_with_both_sets` offline; `public_lta_file_has_the_dss_level_with_two_sets` (`#[ignore = "conformance"]`). The bench DSS holds its own root, not the union: its level is structural (research, first facts) |
| 7 | `authority_revocation_is_declared_whatever_the_dates` |
| 8 | `one_set_given_twice_answers_as_before`; the existing tests with an empty diff; the campaign (task 6) |

On the code as it stands the oracle does not compile.

## Tasks
Paths without a folder are in `crates/nacre-validate/src/`.

1. [x] **Types.** `chain.rs`: `AnchorSets` as above, and `pub(crate) fn union(&self) -> TrustAnchors`, the signers then each authority anchor whose DER is not there yet. `report.rs`: `AuthorityRevocation` and the field on `JudgedTimestamp`. `lib.rs`: export both types and the function. Rustdoc:
   - `AnchorSets`: neither set ever serves the other role; the default trusts none;
   - `Revoked`: some authentic data, issued by who may, declares a certificate of the path below the anchor revoked or on hold, whatever its dates, even if later data lifted the hold; `NotRevoked`: each of these certificates has such data and none says revoked, true also of an authority that is itself an anchor; `NoData`: anything else, a token that does not verify or an authority no anchor certifies included;
   - the field: it changes no verdict, `defect` is judged apart; it may be `Revoked` with `path: None`, for an authority out of its validity.
   Test: the oracle compiles (after task 3).
2. [x] **Routing** (`validate.rs`). Private `Copy` struct `Roles<'a> { signers, timestamp_authorities, all }` of `&'a TrustAnchors`, with `impl<'a> From<&'a TrustAnchors>` giving the same set three times. `validate_with<'a>` takes `impl Into<Roles<'a>>` in place of `&TrustAnchors`, so `validate_with_policy` and the unit test `signatures_over_the_cap_are_refused` keep their text. `validate_with_anchor_sets` passes both sets and `&anchors.union()`. Then, one by one:
   - `Structure::read` (`:247`) gets `all`;
   - `Context.anchors` becomes `roles`;
   - the early return (`:361`) needs **both** sets empty;
   - the signer's `build_path` (`:434`) gets `signers`;
   - `proven_time`'s (`:619`) gets `timestamp_authorities`.
   Tests: `each_path_ends_in_the_set_of_its_role`, `signer_rooted_among_the_authorities_has_no_chain`, `authority_rooted_among_the_signers_dates_nothing`, `expired_signer_is_judged_at_the_proven_time`, `level_is_read_with_both_sets`.
3. [x] **State.** `revocation.rs`: `pub(crate) fn declared(path, pool, source) -> AuthorityRevocation`. For each pair of `path.certificates.windows(2)`, take every verdict of the pool and the answer of `source`, with no filter on dates; any `revoked.is_some()` returns `Revoked` even when an earlier certificate had no data; a pair with no verdict makes the result `NoData`; else `NotRevoked`. `validate.rs`, `proven_time`: compute it last for a built path. When `build_path` fails with anything but `ChainDefect::NoPath`, build again with `Rules { validity: false, ..Rules::STRICT }`, same set, and use that path for the state only: the entry keeps `path: None` and its defect. `NoData` for a refused token, for `NoPath` and in `document_time`'s refusals. Order of checks and defects unchanged. Tests: `authority_revocation_is_declared_whatever_the_dates`, `revocation_data_of_the_other_set_does_not_count`, `one_set_given_twice_answers_as_before`.
4. [x] **Implementer tests**, new file `crates/nacre-validate/tests/authority_revocation.rs`, three at most, for what the oracle leaves out:
   - the state reads the answer of a `RevocationSource`: an expired authority the document has no data on, a source answering "revoked" gives `Revoked`, a failing one `NoData`;
   - an OCSP response saying revoked, signed by the authority's issuer, gives `Revoked`;
   - an authority that is itself an anchor of the second set gives `NotRevoked` with no data.
5. [x] **Documentation.**
   - `lib.rs`: a paragraph on when one set is not enough (as soon as an anchor trusted for one role is not trusted for the other), pointing at `validate_with_anchor_sets`; that the level alone reads both sets; and that the state changes no verdict.
   - `validate_with_policy`: `anchors` serves both roles. `validate_with_anchor_sets`: which set ends which path, both empty behaving as `validate_with_policy` with no anchor (no timestamp listed), and `source` also being asked about an authority out of its validity.
   - `SignatureValidation::timestamps` (`report.rs:42`): "no trust anchor was given" for either role.
   - `docs/security/attacks/pades.md`, in French, under `## Hors de ce fichier`: a bullet **Ancres par rôle** stating the rule and naming the rejecting tests of criteria 1, 2, 3 and 5. State the rule only, with no attack walkthrough; a bullet, never a table row (`catalog` reads rows). Correct line 100, false since s52: each document timestamp after a signature is judged into its `timestamps`.
   Check: `RUSTDOCFLAGS="-D warnings" cargo doc -p nacre-validate --no-deps` is clean; `policy` passes.
6. [x] **Bench.** Start it (`conformance/README.md`; the DSS image takes about ten minutes to build when missing), then `cargo test -p nacre-validate --all-features --test anchor_sets -- --ignored` and `cargo test -p nacre-validate --all-features --test campaign -- --ignored`. Expect 0 difference under `dss()` and 0 unexplained under `strict()`. Do not use `run.sh`, which rewrites the committed reports. If the bench cannot start, say so in the verification record: the pull request's `conformance.yml` runs both.

### Fast runs
The oracle alone: `cargo test -p nacre-validate --test anchor_sets` (about 2 s). The crate without `hostile`, files in parallel (13 s measured):

```sh
cargo test -q -p nacre-validate --no-run && printf '%s\n' --lib '--test anchor_sets' '--test authority_revocation' '--test attacks' '--test chain' '--test judged_timestamps' '--test level' '--test policy' '--test public_lta' '--test revocation' '--test rsa_signatures' '--test validate' | xargs -P 12 -I{} sh -c 'cargo test -q -p nacre-validate {}'
```
`hostile` (43 s, one test) runs once, in the full suite at the end.

## Scene viewpoints
—

## Run interdicts
- Empty diff outside `crates/nacre-validate/src/`, the two new test files, `docs/security/attacks/pades.md` and this story's files under `docs/`. Notably `crates/nacre-revocation/`, every `Cargo.toml` and `conformance/` stay untouched.
- Empty diff on every existing file of `crates/nacre-validate/tests/` and on the `mod tests` blocks of `src/` (criterion 8).
- Empty diff on `level.rs` and `policy.rs`: the level receives another set, its rule does not move; no switch is added.
- No signature of an existing public function changes; no public item is renamed or removed; both new public types are `#[non_exhaustive]`.
- No `SystemTime::now()` in `src/`; no second call to `verify_token` for the state.
- Nothing written names a private project or explains how a single set can be abused beyond the rule and its rejecting tests.
- The oracle file keeps its sum; a change goes through `## Oracle changes` of the record.

## The pivot
Each role's path is built from its own set and nothing after that reads the anchors again; the union reaches the level and nothing else. How it could be wrong:
- `all` leaks into a trust decision. Compare each use of `roles` with the table of the research; replacing either role's set by `all` must turn `each_path_ends_in_the_set_of_its_role` red.
- The state leaks into the verdict: the second path exposed as `path`, or `declared` read by `defect` or `best_signature_time`. `authority_revocation_is_declared_whatever_the_dates` holds the defect and `path: None` beside the state.
- An existing function moves. Its three roles are one reference, so only the early return and the new field can differ: compare `:361` with `main`, then `one_set_given_twice_answers_as_before` and the unmodified suite.

## Files touched
- `crates/nacre-validate/src/chain.rs`, `report.rs`, `revocation.rs`, `validate.rs`, `lib.rs`
- `crates/nacre-validate/tests/anchor_sets.rs` (oracle, already written), `crates/nacre-validate/tests/authority_revocation.rs`
- `docs/security/attacks/pades.md`, `docs/research/`, `docs/plans/`, `docs/verif/` of this story

## Test strategy
Automated, 12 tests at most for a budget of 25:
- 8 offline oracle tests through the public API, on PDFs signed under a fictitious PKI and on the committed corpus, with real tokens, CRLs and signatures;
- 1 conformance oracle test against DSS 6.5.1;
- 3 implementer tests. Their `RevocationSource` is a stub, as in `tests/revocation.rs`: the trait stands for a third party's server, and the test needs its failure.

The existing suite proves that no result moved. No new parser, so no new fuzz target. The full suite runs once at the end through `po-run`, then clippy after the last edit.

Visual checks: none.

## Done when
- The six tasks are ticked; `cargo test --workspace` and `cargo clippy --workspace --all-targets --all-features -- -D warnings` pass, recorded through `po-run` in `docs/verif/s53-separate-anchor-sets.md`; `cargo fmt --all --check` is clean; the bench tests passed or the record says why they could not run.
- A review with no open critical finding; one commit `s53-separate-anchor-sets: Juger le signataire et les autorités d'horodatage contre deux jeux d'ancres` landed through a pull request.
