# QA — s53-separate-anchor-sets

[Story](../../stories.md) · [Plan](../../plans/s53-separate-anchor-sets.md)

Method version: 0.13.0

Scope: the story's surface, what `git diff main...story/s53-separate-anchor-sets` touches on it, and the acceptance criteria its user can observe through it; nothing else was checked.
Driver: scenarios.md — surface endpoint, platform lib (the `cli` value of `Platform` matches only the `command` surface, so no other row applies)
Evidence: transcripts
Tool: Bash. Everything ran on a copy of the worktree's tracked files in the lane's `mktemp -d` directory, after `cargo fetch` and `cargo build --workspace --all-features`. The scenario program is a downstream crate that judges only through the public API of `nacre-validate`. Its fictitious PKI, CRLs and signed PDFs come from the crate's own test forge (`tests/support`). The program is quoted in `ac1.txt`, and the other transcripts refer to it. This walk replaces the one made before the fix run: every scenario was run again on the current tree, and `ac7-tokens` and `ac7-limits` are new.
Origin: — (the library serves nothing). The only service called was the conformance bench of `conformance/compose.yaml` on 127.0.0.1:18080 and 18081. It was started from the copy for this QA, then stopped and removed.

## Coverage
| Criterion or item | Reached | Result |
| --- | --- | --- |
| AC1: two anchor sets and a policy, each path ending in the set of its role | yes | as expected. The signer path ends in House root, and the signature and document timestamp paths end in TSP root. With the sets swapped, neither role finds a path. `strict()` and `dss()` agree (`ac1.txt`) |
| AC1, invalid inputs | yes | as expected. An empty file, a text file, a truncated PDF, a PEM anchor and a garbage anchor each give an `InvalidInput` error that says what is wrong. Two empty sets give `INDETERMINATE` / `NO_CERTIFICATE_CHAIN_FOUND` with no timestamp listed, as documented (`ac1-error.txt`) |
| AC2: signer root only in the second set, or first set empty | yes | as expected. All four cases give `INDETERMINATE` / `NO_CERTIFICATE_CHAIN_FOUND`, and the timestamps are still judged (`ac2.txt`) |
| AC3: authority certified only by the first set, or second set empty | yes | as expected. The timestamp is listed with `Chain(NoPath)` and proves no date. The signer gets the same verdict as with no timestamp, under each preset (`ac3.txt`) |
| AC4: signer expired since, stamped by an authority of the second set | yes | as expected. `TOTAL_PASSED` at the proven time, and the whole result is identical to that of one set holding both roots, under both presets (`ac4.txt`) |
| AC5: revocation data of one role not accepted through the other set's anchor | yes | as expected. With two roots of the same name and different keys, a CRL from one has no effect on the other's path, in both directions. An OCSP "good" for the signer signed by the other root is not counted (`ac5.txt`) |
| AC6: level equal to that of the union | yes | as expected. All 49 pairings of seven sets give the level of their union, under both presets. The public B-LTA file of s51 gives LTA with two sets and with their union (`ac6.txt`) |
| AC6: level equal to that of DSS 6.5.1 configured with this union | yes | as expected. With a bench keystore holding exactly the file's three anchors, DSS answers `PAdES-BASELINE-LTA`, as Nacre does. The branch's conformance test also passes against the bench's own root (`ac6.txt`) |
| AC7: revocation state of the authority, data in the `/DSS` | yes | finding 1. The 15 cases of `ac7.txt` are as expected: hold in an out-of-date CRL, intermediate alone, expired authority, partial cover, wrong key, no path, refused token, anchor listed on its own CRL. The three cases of authentic but unusable data in `ac7-limits.txt` are not |
| AC7: state from CRLs carried by timestamp tokens (added by the fix run) | yes | as expected. A revoking CRL in the document timestamp's token gives `Revoked` for the signature timestamp's authority, within its validity and after it. Clean CRLs there give `NotRevoked`. A CRL signed with the wrong key, an authority with no path and bytes that are no CRL change nothing. In all 8 cases, under both presets, verdict, level, defects, paths and dates equal those of the same file whose token carries no CRL. That holds even when the CRL revokes the signer, which matches the documentation (`ac7-tokens.txt`) |
| AC7: state from a `RevocationSource` | yes | as expected, under `strict()`. A clean, a revoking and a failing source give `NotRevoked`, `Revoked` and `NoData`, before and after the authority expired (`ac7-source.txt`) |
| AC8: existing functions keep their signature and results; one set given twice is equivalent | yes | as expected. The same calling code was compiled against `nacre-validate` as on `main` and as on the branch. On 127 PDFs at two control dates, 2032 comparisons gave 0 difference once the new field is set aside. That count includes the "same set given twice" checks. Under `crates/nacre-validate/tests/` the branch only adds two files (`ac8.txt`) |
| AC8: `corpus_differential` campaign | yes | as expected, at the first launch, in 35 s. 265 cases, 0 differ from DSS under `dss()`; under `strict()`, 94 are explained by switches and 0 are unexplained (`ac8.txt`) |
| New public types `#[non_exhaustive]` | yes | as expected. A downstream crate is refused a struct literal of `AnchorSets` (E0639) and an exhaustive match on `AuthorityRevocation` (E0004) (`ac8.txt`) |
| Documentation: when one set is not enough | yes | as expected, read in the diff. The crate documentation and `docs/security/attacks/pades.md` both state the rule and point to `validate_with_anchor_sets`. `cargo doc` with warnings denied is clean (no transcript kept) |

## Findings
Status rule: **verified** means the steps were replayed and reproduced the defect, and an evidence file holds it; **probable** means it was seen once, or no evidence file could be kept; **unverified** means it is suspected from what the surface showed, not seen happening.

### Finding 1 — "Not revoked" beside authentic data that says revoked, when the validator cannot use that data
Severity: minor
Status: verified
Steps to reproduce:
1. Take a PDF stamped by an authority under the second set, with a clean CRL in the `/DSS` for each certificate of both paths.
2. Add a CRL signed by the authority's own issuer that lists the authority as revoked, but either has no `nextUpdate` or carries a critical `issuingDistributionPoint` (a partitioned CRL). Or add an OCSP response from the same issuer saying "revoked", with a critical extension.
3. Call `validate_with_anchor_sets` and read `authority_revocation`.
Capture: docs/qa/s53-separate-anchor-sets/ac7-limits.txt: transcript
Expected: criterion 7 read literally: `Revoked` as soon as authentic data, issued by who may, declares a certificate of the path revoked.
Observed: `NotRevoked`, under both presets for the two CRLs and under `strict()` only for the OCSP response. The two controls, the same CRL signed again unchanged and the same OCSP response without the extension, give `Revoked`. The rustdoc of `AuthorityRevocation` states this limit since the fix run, and the story asks to reuse the existing revocation reading, which refuses this data. So the open point is whether the criterion or the documented limit prevails, and whether `NoData` would mislead a caller less than `NotRevoked`.

## Not seen
- The existing test suite as a whole was not run again. The verification record holds that run. Here, AC8 was checked by the before/after comparison, the list of changed files and the campaign.
- The documented cap of 256 items on revocation data — no scenario built that many.
- `TimestampDefect::SignedBytes` and `CaKeyIdentifierMissing` together with the new field — no scenario reached these states, and the story does not name them.
- A `RevocationSource` over a real network — the driver sends requests only to services it started; a stub was used.
- Note outside this story: on the public B-LTA file, DSS 6.5.1 reports the document timestamp as `PASSED`, while Nacre lists it with `Revocation(Missing { depth: 0 })`, under `dss()` too. The before/after comparison shows that `main` gives the same defect. The signature's verdict and level match those of DSS under `dss()`.
- Note on the evidence: in `ac1.txt` and `ac6.txt`, the name of the public B-LTA file is replaced by `<public B-LTA file of s51>.pdf`. Nothing else in the quoted program was altered.
- Note on the worktree: `docs/tokens/s53-separate-anchor-sets.md` was already modified before the walk. The walk changed only `docs/qa/s53-separate-anchor-sets/`. The temporary directory was removed and no process or container of this QA was left running.

Tree: 6917504b2eba3e9347b203748f5efb7a30f838bd
QA status: complete
