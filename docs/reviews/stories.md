# Stories review — Nacre

Stories reviewed: `docs/stories.md` (s01–s53), against `docs/brief.md` (Entry mode: new, Platform: lib, cli), in a context that did not write them. Also read: `AGENTS.local.md`, the project rules, `docs/decisions-log.md`, the previous review, and the ADRs that bear on s53 (0025, 0026, 0031, 0032). Findings rated critical, major or minor.

This round concentrates on `s53-separate-anchor-sets`. Order, ids and `Owns` were compared across the whole file. The text of s01–s52 was not judged again in depth.

Review status: complete

## Coverage
| Scope item | Source section | Covered by | Covered |
| --- | --- | --- | --- |
| First milestone: features `cms`, `pades`, `tsp`, `validate`, `pkcs11` | the wedge | s03, s04–s06, s08, s11, s12, s07, s14–s18, s13, s20 | yes |
| Sign a PDF from B-B to B-LTA with a YubiKey, RFC 3161 timestamp and `/DSS`, then validate it with Nacre, which returns the exact level | the wedge | s06, s08, s11, s12, s13, s16–s18, s20, s51, s52; s53 (who may vouch for a signer, who for a date) | yes |
| P1: the need is ATOLL LABS's, Patelle first | ## Premises | s06–s20, s51, s52 | yes |
| P2: no Rust library gives conformant, permissive PAdES usable with a hardware key | ## Premises | s06, s12, s13, s20 | yes |
| P3: formats from scratch; primitives, ASN.1/DER, X.509 stay with RustCrypto | ## Premises | s01, s03, s04, s09, s21–s34 | yes |
| P4: local pinned DSS judges the exact level | ## Premises | s02, s06, s08, s11–s13, s17, s18, s21–s30, s43, s45, s46, s51, s52 | yes |
| P5: validation ships in the first milestone | ## Premises | s14–s18, s40–s43, s45, s46, s48 | yes |
| P6: each family is an independent cargo feature | ## Premises | s20, s37, s44 | yes |
| P7: the conformance corpus is a published deliverable | ## Premises | s02, s14, s15, s18, s19, s48–s51 | yes |
| P8: Patelle's s01 work is reused | ## Premises | s01, s02, s13 | yes |

s53 is in scope. It serves the validation half of the wedge and the accepted pre-mortem finding that the caller supplies the trust anchor explicitly.

## Exclusions
| Excluded item | Source section | Revived by | Revived |
| --- | --- | --- | --- |
| Rewriting primitives, ASN.1/DER or X.509 | ## Wedge & non-goals | none | no |
| QES and any certification | ## Wedge & non-goals | none | no |
| Being a service (server, HTTP API, TSA, CA) | ## Wedge & non-goals | none; s53 judges authorities and is not one | no |
| Uses built on these formats | ## Wedge & non-goals | none | no |
| Bindings for other languages and the CLI tool (V2) | ## Wedge & non-goals | none | no |
| Repairing a malformed PDF | ## Wedge & non-goals | s47, and s45 criterion 1 more narrowly | yes (pre-existing) |

## Checks
- [ ] Exclusions: s47 (pre-existing). s53 revives nothing.
- [x] No technical layer dressed as a story. s53 is a public library call that a test exercises.
- [ ] Every criterion can be checked by one test: s53 criterion 6 cannot, as written.
- [ ] Dependency order: s53 → s52 is correct. Eight older dependencies point to later ids (pre-existing).
- [ ] Complexity: s53 is a 4 and names its risk. s49 is an unsplit 5 (pre-existing).
- [x] Ids: s53 is well formed, unique and last.
- [ ] Owns: s53 overlaps stories it is not ordered with.
- [x] Surface: `endpoint`, admitted by `lib`.
- [x] Owned records: s53 has no `Corrige` line and names no ADR it supersedes.

## Findings

### New: s53
- **critical — s53 against s49 and s47 — Overlap with no dependency either way.** All three own `crates/nacre-validate/`; s49 also owns `docs/security/attacks/`. s47 and s49 depend on s52, as s53 does, which orders none of them. Neither is recorded as shipped, and s49 is parked. To build s53 next, both would need `Depends on: s53-separate-anchor-sets`. That is a later id, so check 5 would flag it and the owner must accept it as on 2026-12-13. Making s53 depend on them respects file order but delays it.
- **critical — s53 against s44 — `crates/*/Cargo.toml` matches `crates/nacre-validate/Cargo.toml`, with no dependency either way.** The log held s44 back only until s52 shipped, so the two could now be launched together. Narrowing s53 to `crates/nacre-validate/src/` and `crates/nacre-validate/tests/` removes the overlap, provided s53 adds no dependency to the crate.
- **critical — s53 against s21, s23, s24, s28, s31, s32, s33, s34 — s53 owns all of `docs/security/attacks/`, and each of these owns one file in it.** None reaches s53. Criterion 8 names only `pades.md`, so owning that file alone removes all eight overlaps.
- **critical — s53 against s42 — Both own `crates/nacre-validate/` and `docs/security/attacks/revocation.md`, with no dependency.** This is formal only: the previous review records s42 as shipped. s42 is an earlier id, so adding it to s53's `Depends on` closes it at no cost.
- **major — s53 — Criterion 6 does not fix the expected result, so a test would have to invent it.** Three answers are promised for a whole path, but these cases are open:
  - one certificate "not revoked" and another with no data;
  - data whose signature does not verify, or whose issuer is not entitled to it;
  - data that `strict()` drops as older than 24 h, or that was issued after the certificate's `notAfter` (s42, s43);
  - `certificateHold`;
  - a timestamp with no path, which criterion 3 creates.
  
  The criterion should say which data counts and which answer wins.
- **minor — s53 — It has eight criteria, and criterion 6 looks like a second story.** Reporting the revocation state of an authority's path appears in neither the title, the "I want" nor the "so that". It extends s52 and could ship without the two anchor sets.
- **minor — s53 — The policy is never mentioned.** No criterion says whether the new function takes a `ValidationPolicy`, or whether the results hold under both `strict()` and `dss()`. DSS has a single anchor store, and ADR-0026 makes each rule only Nacre applies a switch, added by an ADR. The notes should say why two sets are caller input and not a switch. If the plan needs an ADR, `Owns` covers no file under `docs/decisions/`.
- **minor — s53 — The notes and criterion 5 pull apart on the level.** The notes say the level reads the anchors and that each reading must get "le bon jeu". Criterion 5 requires the level given by the union, and ADR-0025 and ADR-0032 keep the level independent of trust. The notes should state that the level gets the union.
- **minor — s53 — Criterion 5 is loose on empty sets.** "n'empêche ni la validation" names no result. For an empty signer set, state the expected one, presumably `INDETERMINATE` / `NO_CERTIFICATE_CHAIN_FOUND` as in criterion 2; for an empty authority set, state that no date is proven.
- **minor — s53 — Criterion 3 ends on "reste alors refusé" without a verdict.** s17 gives `INDETERMINATE` / `REVOKED_NO_POE` for that case. Name it, or say what differs.
- **minor — s53 — A risk named in the notes has no criterion.** The notes ask which set the issuer of a CRL or OCSP response is checked against. No criterion shows that revocation data for the signer's path is not accepted through the authorities' set, or the reverse.
- **minor — s53 — DSS appears only in the notes.** Premise 4 asks for a test of the exact level DSS reports. s48, s49 and s51 each carry a criterion keeping the campaign at 0 differences; s53 has none.
- **minor — s53 — Criterion 8 does not list the rejections it wants tested.** "un cas de test par rejet attendu" depends on a list that is not on the page.
- **minor — s53 — The reach of criterion 6 is not established.** The notes say a throwaway trial fits in `validate.rs`, but not whether it included criterion 6. If the existing revocation reading has to change in `crates/nacre-revocation/`, s53 does not own that crate; s51 had to be widened for that reason.
- **minor — s53 — Public wording.** The last sentence of the notes is an instruction about the repository, not about the story, and should leave the file. The owner should review the rest of the text before it is published.
- **minor — s36 — It does not mention the two sets.** Its criterion 2 turns both certificate authorities and TSAs from the trust lists into anchors, which is the distinction s53 introduces. Its notes should send each type to its own set.

### Pre-existing: later-id dependencies
- **critical — s44, s47, s49 → s52.** Accepted by the owner on 2026-12-13.
- **critical — s16 → s40, s18 → s46, s48 → s50.** The previous review records s16, s18 and s48 as shipped.
- **critical — s19 → s49, s20 → s44.** Recorded in the previous review as earlier choices of the owner.

### Pre-existing: other
- **critical — s44, s47, s49 — They overlap one another with no order between them, and this is still live.** All three touch `crates/nacre-validate/`; s47 and s49 also share `crates/nacre-pdf/`. The previous review treats this as settled because s44 and s47 "precede" s49 through s52. A shared dependency on s52 does not order them.
- **critical — s47, and s45 criterion 1 — Revives the non-goal "réparer un PDF mal formé".** The owner accepted on 2026-12-13 that it stays open until an ADR settles it before s47 starts.
- **critical — s38, s39, s42, s50 — Overlaps with older stories.** The previous review lists the pairs and records these four as shipped.
- **major — s18, s49 — Both are 5 and unsplit.** s18 shipped; s49 is still to build.
- **major — s45, s46 — Both are 4 with no main risk named.** Both have shipped.
- **minor — s43 has eight criteria; s50 declares `endpoint` although it changes only corpus files and tests.**

The previous round's findings on the wording of s51 and s52 are resolved in the current text.

## Not verified
- **"Only s53 changed since the last review."** The text shows more. s51 now has complexity 4, a wider `Owns` and reworded criteria; s52's criteria were reworded; s44 and s47 gained a dependency. The git history is out of scope, so a person should confirm nothing else moved.
- **What has shipped.** The file holds no status. I relied on the decisions log and the previous review. If s44, s47 or s49 has shipped, its overlap with s53 is formal only.
- **Code facts in s53's notes.** The files that read the anchors, the throwaway trial and the claim that existing tests pass were taken as written, because the code is out of scope.
- **DSS having a single anchor store.** Taken from the notes.
- **The current content of `docs/security/attacks/pades.md`.** Not read, so I cannot say whether it already covers part of criterion 8.
- **The other ADRs.** ADR-0001 to 0024 and 0027 to 0030 were only searched for statuses, links and mentions of anchors, not read in full.
- **s21–s35 criteria.** Only their headers were read this round; their coverage rows rely on the previous review.

Max severity: critical
Stories ready: no
