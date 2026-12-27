# Research — s53-separate-anchor-sets

[Story](../stories.md)

Read at d207aee. Paths without a folder are in `crates/nacre-validate/src/`.

## Structuring facts
- **Wrong name in criterion 8:** no test is called `corpus_differential`. The campaign against DSS is `campaign` (`crates/nacre-validate/tests/campaign.rs:322`), launched by `conformance/campaign/run.sh`. The criterion is read as that test.
- **Criterion 6 cannot be run to the letter on the bench:** DSS takes no anchor per request and its store holds the bench root only (`conformance/dss/README.md:21-30`), so it is never "configured with the union". The level it gives is structural: on the s51 file it reads LTA without those anchors (`crates/nacre-validate/tests/public_lta.rs:111-131`), and so does Nacre with none (`:92-108`). The conformance test compares that level with the one two sets give.
- **Criterion 7 fits in `crates/nacre-validate`; `Owns` has no gap.** `Item::verdict` (`revocation.rs:94-149`) already gives, for a (certificate, issuer) pair, what authentic data from an entitled issuer says, judged at the data's own date. Every date rule comes later, in `judge_path` (`revocation.rs:313-331`).
- **An expired authority has no path today** (`path: None`, `validate.rs:616-626`), while criterion 7 wants its state "without condition of expiry". The path must be built a second time with validity off (`Rules { validity: false, .. }`, `chain.rs:80-95`), for the state alone; the exposed `path` stays `None` (criterion 8).
- `validate.rs` holds a unit test that calls the private `validate_with` with a `&TrustAnchors` (`validate.rs:915-940`). It must pass unmodified (criterion 8), so that call must keep compiling.

## Story
One public function judges a PDF with two anchor sets and a policy: the signer's path ends in the first, each timestamp authority's in the second, neither serves the other role. Each judged timestamp also says what revocation data declares of its authority. Criteria, in short:
1. two sets, no crossing, under `strict()` and `dss()`;
2. signer rooted only in the second set, or empty first set: `INDETERMINATE` / `NO_CERTIFICATE_CHAIN_FOUND`;
3. authority rooted only in the first set, or empty second set: listed with the missing path as defect, proves no date, signer judged as unstamped;
4. signer expired since, stamped by the second set: same verdict as with one set holding both roots;
5. revocation data of one role's path is not accepted on the strength of the other set;
6. level: that of the union, and DSS's;
7. revocation state on every judged timestamp, changing no verdict;
8. existing functions unchanged, existing tests unmodified, campaign with no new difference.

## Current code
Every place that reads the anchors, and the set it must receive:

| Read | Where | Set |
| --- | --- | --- |
| Early return when nothing is trusted | `Context::judge`, `validate.rs:361-363` | both empty, not one |
| Signer's path | `build_path`, `validate.rs:431-442` | signers |
| Authority's path, signature and document timestamps alike | `proven_time`, `validate.rs:616-626`, reached from `:390-411` and `document_time` `:530-579` | authorities |
| Issuers the level walk may use | `Structure::read`, `validate.rs:247`; `level.rs:109`, `:193`, `:321` | union |
| Leaf that is itself an anchor, candidates, certification | `chain.rs:225-260`, `:344-420` | the set passed by the caller, nothing to change |
| Revocation | `judge_path`, `revocation.rs:290-377` | none: it reads the built path, whose last certificate is the anchor |

- What the two roles share is not trust: the pool of certificates (`validate.rs:389-399`, `:424-430`) and the revocation pool (`:379-388`) are hints. A CRL or an OCSP response counts for a pair only if the next certificate of the built path, or a responder it delegated, signed it (`crates/nacre-revocation/src/crl.rs:93-143`, `crates/nacre-revocation/src/ocsp/response.rs:166-214`). Criterion 5 therefore holds once each path is built from its own set. Both caches are keyed by (certificate, issuer) (`revocation.rs:183-193`), so they mix nothing.
- The proven date crosses the roles on purpose: `best_signature_time` (`validate.rs:412-417`) comes from the authorities and dates the signer's path. That is why two calls to the current API cannot replace one.
- `proven_time` (`validate.rs:597-645`): token, path, CA key identifier, revocation, control date, in that order; one entry per timestamp (`report.rs:50-62`).
- `validate`, `validate_with_anchors`, `validate_with_revocation` end in `validate_with_policy` (`validate.rs:157-165`), then `validate_with` (`:167`).

## Attachment points
- `chain.rs:98-128`: the type holding the two sets, beside `TrustAnchors`.
- `validate.rs:157-175`, `:247`, `:318`, `:342-350`, `:361`, `:434`, `:597-645`: entry point and routing.
- `revocation.rs`, after `judge_path`: the state, read through `RevocationPool::verdict` and `::answer` (`:226-262`).
- `report.rs:50-62`: field on `JudgedTimestamp`; `lib.rs:98-107`: exports.
- `docs/security/attacks/pades.md:95`: `## Hors de ce fichier`.

## Verified interfaces
- `TrustAnchors { anchors: Vec<Node> }`, private field, `Debug + Clone + Default` (`chain.rs:98-101`); `Node.der` is `pub(crate)` (`chain.rs:280`).
- `build_path(signer, pool, anchors, at, purpose, rules) -> Result<CertificatePath, ChainDefect>` (`chain.rs:216-223`). `ChainDefect` is `PartialEq`; `NoPath` means that no path reached an anchor, any other defect that one did.
- `Verdict { date, revoked: Option<SystemTime>, hold, .. }` (`revocation.rs:165-179`). `revoked` is `Some` for `certificateHold` too. A CRL without `nextUpdate`, a CRL with an unknown critical extension and an OCSP `unknown` give no verdict.
- `ReadOptions::default()` then field assignment is the pattern of the repository for a `#[non_exhaustive]` input (`validate.rs:175-176`).
- `JudgedTimestamp` is `#[non_exhaustive]` (`report.rs:51`): a new field breaks no caller.
- Test PKI: `support::forge::{issue, issue_valid, crl, crl_with_reasons, ocsp, with_dss, document_timestamp, ForgedTsa, ChainSigner}` (`crates/nacre-validate/tests/support/forge.rs`) and `support::Stub` (`tests/support/mod.rs`) cover every case.

## Traps
- **Two arguments of the same type swap silently.** Two bare `&TrustAnchors` parameters would let a caller invert the roles with no compile error; named fields do not.
- With both sets empty the current early return must stay: `validate` lists no timestamp then (`report.rs:42`). With one empty it must not fire (criteria 2 and 3).
- The rebuild with validity off must not run after `NoPath`: a hostile file would double the search for nothing. After any other defect it is needed, since `first_defect` names the first path tried (`chain.rs:418-420`), not the expired one.
- The state asks `source` for each certificate of the path. `judge_path` already does (`revocation.rs:322`) but stops at the first refusal, and is not called at all for an expired authority. So the state may send requests today's code does not. They stay limited to certificates of a path an anchor certifies, once per pair (`answers` cache), and change no verdict.
- The union must drop repeated certificates: the level walk keeps 256 candidates (`level.rs:322`).
- `docs/security/attacks/*.md`: `catalog` (`crates/nacre-validate/tests/policy.rs:335`) reads each table row naming a corpus file. New text is a list, not a table row.
- `docs/security/attacks/pades.md:100` still says that document timestamps are absent from the result, false since s52.
- **Slow tests**, debug, 16 threads: `hostile` 43 s (a single test, so a single thread), `policy` 12 s, `chain` 2 s; every other file under 3.5 s. `cargo test` runs files one after the other, about 63 s for the crate. Without `hostile`, launched together: 13 s. `cargo nextest` is not installed.
- No migration, no dependency, no `Cargo.toml` change.

## Spike
A throwaway copy outside the repository, with the shape the plan describes. The 8 offline oracle tests pass, every existing test of the crate passes unmodified, clippy `-D warnings` and `cargo fmt --check` are clean. Six mutations of the routing (authorities → union, signers → union, level → signers alone, early return on either set alone, no rebuild for an expired authority) each turn at least one oracle test red. The conformance test was compiled, not run: the bench was stopped and its DSS image is not on this machine.

## Open questions
- Authority that is itself an anchor of the second set: no certificate is left to cover. Read to the letter, criterion 7 gives "not revoked" (each of zero certificates is covered). The plan keeps the letter and documents it.
- Whether the state may ask `source`: settled yes, see Traps; the state then rests on the same data as the verdict.

## Complexity
4 → **3**: the routing is six reads in one file and the state reuses the existing reading. The care goes to the proven date and to the unchanged results.

## Split
—
