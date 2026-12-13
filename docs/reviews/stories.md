# Stories review — Nacre

Stories reviewed: `docs/stories.md` (s01–s52), against `docs/brief.md` (Entry mode: new, Platform: lib, cli). Also read: `AGENTS.md` and the accepted ADRs under `docs/decisions/`. These stories were written in another context. Findings are rated critical, major or minor.

This round adds s51 and s52, and adds `s52-judged-timestamps` to the `Depends on` of s49. The last committed review (`docs/reviews/stories.md`) covers only s01–s37. So the checks below that compare stories (5, 7, 8) were run across the whole file. Findings that predate this round are marked **(pre-existing)**.

Review status: complete

## Coverage
| Scope item | Source section | Covered by | Covered |
| --- | --- | --- | --- |
| First milestone: features `cms`, `pades`, `tsp`, `validate`, `pkcs11` | the wedge (opening capability) | s03, s04–s06, s08, s11, s12, s07, s14–s19, s13, s20 | yes |
| Sign a PDF in PAdES B-B to B-LTA with a YubiKey over PKCS#11, RFC 3161 timestamp, revocation data in `/DSS`, then validate it with Nacre, which returns the exact level; Patelle uses it | the wedge | s06, s08, s11, s12, s13, s18, s20; s51 (exact LTA level on a real Patelle B-LTA file); s52 (the judged timestamps Patelle needs to decide when to extend, brief Domain model) | yes |
| P1: the need is ATOLL LABS's, Patelle first | ## Premises | s06–s20, s51, s52 (both raised by Patelle's s03) | yes |
| P2: no Rust library gives conformant, permissive PAdES baseline usable with a hardware key | ## Premises | s06, s12, s13, s20 | yes |
| P3: formats written from scratch; primitives, ASN.1/DER, X.509 stay with RustCrypto | ## Premises | s01, s03, s04, s09, s16, s21–s34 | yes |
| P4: local pinned DSS judges; every feature tests the exact level, never the indication alone | ## Premises | s02, s06, s08, s11, s12, s13, s17, s18, s21–s30, s35, s43, s45, s46; s51 criterion 3 (exact level DSS reports), s52 criterion 2 | yes |
| P5: validation ships in the first milestone | ## Premises | s14–s19, s41, s43, s45–s48 | yes |
| P6: each family is an independent cargo feature | ## Premises | s20, s37, s44 | yes |
| P7: the conformance corpus, valid and invalid, is a published deliverable | ## Premises | s02, s14, s15, s18, s19, s48, s49, s50, s51 (adds the file to `conformance/corpus/foreign/`) | yes |
| P8: Patelle's s01 work is reused | ## Premises | s01, s02, s13 | yes |

Every story traces to the scope. s51 traces to the wedge ("le niveau exact atteint") and P4. s52 traces to the wedge and P1, through the brief's Domain model ("l'appelant décide quand la lancer"). s38–s50 trace to the wedge, P4, P5 and P7, and to the brief's security rules.

## Exclusions
| Excluded item | Source section | Revived by | Revived |
| --- | --- | --- | --- |
| Rewriting primitives, ASN.1/DER or X.509 | ## Wedge & non-goals | none (the s10/s16 borderline from the last review is still open; ADR-0018 records the OCSP choice) | no |
| QES and any certification | ## Wedge & non-goals | none | no |
| Being a service (server, HTTP API, TSA, CA) | ## Wedge & non-goals | none; s51 and s52 only read public TSA tokens | no |
| Uses built on these formats | ## Wedge & non-goals | none | no |
| Bindings for other languages and the CLI tool (V2) | ## Wedge & non-goals | none (no `command` surface) | no |
| Repairing a malformed PDF | ## Wedge & non-goals | s47 (and s45 criterion 1, more narrowly) | yes (pre-existing, see the findings) |

## Checks
- [ ] Exclusions: no story revives an excluded item. s47 does (pre-existing). s51 and s52 revive nothing.
- [x] No technical layer is dressed as a story. s51 is a user-visible level correction. s52 extends a public API that Patelle consumes, and a test checks it.
- [ ] Every criterion can be checked by one test. s51 criterion 1 cannot, see the majors.
- [ ] Dependency order. **s49 → s52 is new this round and points to a later id.** Five more later dependencies are pre-existing. No cycle exists: s49 → s52 → s51 → s48 → s18/s50 never comes back to s49.
- [ ] Complexity. s51 and s52 are 3. s18 and s49 are 5 and unsplit (pre-existing). s45 and s46 are 4s that name no risk (pre-existing).
- [x] Ids: `s<number>-<slug>`, unique, s01–s52 in file order.
- [ ] Owns: s51 and s52 overlap with s42, s44 and s47, and no dependency links them. Many older pairs overlap too (pre-existing).
- [x] Surface: every story has a line. s51 and s52 are `endpoint`, which `lib` admits.
- [x] Owned records: s51's `Corrige` names nacre#165 in `Issue tracker`. That record is a GitHub issue, not a file, so no `Owns` entry is needed. No story text says its ADR supersedes another.

## Findings

### This round
- **critical — s49 — Its new dependency, `s52-judged-timestamps`, sits later in the file (line 899 against line 847).** Check 5 rejects any dependency on a later id. Ids never change once written, so the fix is structural. One option is to retire s49 and write its scope again as a new story after s52. The other is for the person to accept that the file order rule is broken here. The authors have to choose. The order is buildable, since there is no cycle. — owner: Accept the risk (2026-12-13: the person chose to park s49 behind s52 so that Patelle gets a fixed rev first)
- **critical — s51, s52 against s42 — Both own `crates/nacre-validate/`, and so does s42 (`s42-tsa-freshness`).** s42 depends only on s41. s51 reaches s41 through s48 → s18 → s46 → s45 → s43 → s41, but never reaches s42, and s42 does not reach s51 or s52. Nothing orders them. — owner: not asked, s42 shipped on `main` before this round (lead's check of `git log origin/main`), so the two can never run together
- **critical — s51, s52 against s47 — `crates/nacre-validate/` overlaps in both stories; for s51, `conformance/campaign/` overlaps as well.** s47 (`s47-pdf-xref-recovery`) depends only on s18. Neither side reaches the other. — owner: Fix (2026-12-13: s47 gains `Depends on: s52-judged-timestamps`, a later id, accepted as for s49)
- **critical — s51, s52 against s44 — `crates/*/Cargo.toml` (s44) matches `crates/nacre-validate/Cargo.toml`.** s44 depends only on s18. Neither side reaches the other. If s42, s44 and s47 have already shipped, these three overlaps cannot happen. The file does not say, so see Not verified. The fix is to add the missing ids to `Depends on`: all three are earlier than s51. — owner: Fix (2026-12-13: s44 gains `Depends on: s52-judged-timestamps`, a later id, accepted as for s49)
- **major — s51 — Criterion 1 is a research outcome, not a test.** "La recherche reproduit l'écart … prouve la cause dans Nacre et nomme la règle de DSS" names no input, action and observed result that one test can check. Criteria 2 and 3 already state the observable result. s47 criterion 1, s48 criterion 1 and s49 criterion 1 have the same shape (pre-existing).
- **minor — s51 — A possible ADR falls outside its Owns.** Criterion 2 allows a new switch "si `strict()` deviendrait plus laxiste". Each earlier switch came with an ADR that supersedes the previous table (0026 → 0027 → 0029 → 0030 → 0031). s51 owns neither `docs/decisions/` nor `0031-anchor-responder-and-critical-ocsp-extension-switches.md`, whose `superseded-by` would change. The same gap exists in s49 (pre-existing). It is minor because the switch is conditional.
- **minor — s51 — Criterion 4 leaves its input open.** It does not say which timestamp chain lacks revocation data (signature or document timestamp), or where the file comes from (forged on the bench, or derived from the Patelle file). Name the case so that one test checks it.
- **minor — s52 — Criterion 2 may need code outside its Owns.** It compares `genTime` and the TSA certificate with DSS's report. Per s02 criterion 3, `nacre-conformance` (owned by s02) reads only the indication, sub-indication and level from the simple report. If the test needs the timestamp details from the detailed report through `crates/nacre-conformance/`, s52 does not own that crate. The notes should say whether the test parses the kept XML itself.
- **minor — s52 — Criterion 5 may not match "ne casse pas".** Adding a field to a public struct breaks callers that build it by literal, unless the struct is `#[non_exhaustive]` or has private fields. The criterion forbids only renames and removals. Say which of the two the criterion means.

### Pre-existing (outside this round, not in the last committed review)
- **critical — s47 (and s45 criterion 1) — It revives the "réparer un PDF mal formé" non-goal.** s47 makes `nacre-pdf` "retrouver" an xref that `startxref` or `/Prev` points to wrongly, instead of refusing the file. That holds only under `dss()` and only for validation. The brief and ADR-0001 ("refuses a PDF it cannot read cleanly instead of repairing it") still say refuse. ADR-0029 records the person's choice for the one-whitespace case but does not supersede ADR-0001. The brief or an ADR should take up s47's wider recovery. — owner: Accept the risk (2026-12-13: stays open, filed in `Issue tracker` to be settled by an ADR before s47 starts)
- **critical — s16, s18, s19, s20, s48 — Each depends on a later id:** — owner: not asked, s16, s18 and s48 shipped; s19 → s49 and s20 → s44 are earlier choices of the person (2026-10-25)
  - s16 → s40
  - s18 → s46
  - s19 → s49
  - s20 → s44
  - s48 → s50
- **critical — s42, s44, s47 — Each overlaps stories that it is not ordered with:** — owner: not asked, every other story named here shipped except s49, which s44 and s47 now precede through s52
  - s42 (`crates/nacre-validate/`) against s18, s43, s45, s46, s47, s48, s49, s50 and s44.
  - s47 against s44, s48, s49 and s50.
  - s44 (`crates/*/Cargo.toml`) against s38 (`crates/nacre-pdf/Cargo.toml`), s39 (`crates/nacre-core/`), s48 and s49.
- **critical — s38, s39 — Both own sub-paths of crates that older stories own whole, with no dependency between them:** — owner: not asked, s38 and s39 shipped
  - s38 (`crates/nacre-pdf/src/error.rs`, `crates/nacre-pdf/Cargo.toml`) against s05, s15, s18, s41, s43, s45, s47, s48 and s49 (`crates/nacre-pdf/`).
  - s39 (`crates/nacre-pades/…`) against s06, s08, s11 and s12.
  - s39 (`crates/nacre-revocation/src/`) against s10, s46, s18 and s49.
- **critical — s50 — It has no dependency, yet overlaps many stories.** It owns `crates/nacre-pdf/tests/`, `crates/nacre-validate/tests/` and `conformance/campaign/reports/`. So it overlaps every story that owns those folders and does not reach s48: s02, s04, s05, s14–s18, s40–s43, s45–s47. — owner: not asked, s50 shipped
- **major — s18, s49 — Both are 5 and unsplit.** s49's notes defer the split ("si la complexité dépasse le budget, découper par famille").
- **major — s45, s46 — Both are 4 and their notes name no main risk.**
- **minor — s43 — It has eight criteria, more than about seven.**
- **minor — s50 — Its surface is `endpoint`, but it changes only corpus files and tests.** `—` fits better, the same remark as s19 in the last review.

## Not verified
- **Which stories have shipped.** The file holds no ship status: every checkbox is unchecked, and the git history is out of scope. If s42, s44 and s47 have shipped, the new overlaps with s51 and s52 cannot happen in practice. The same holds for most pre-existing overlaps and later dependencies. A person should confirm, or the file should record status, so the rule can be applied to the remaining work only.
- **The Patelle file and issues.** `decision-fictive.signed.pdf` (Patelle branch `story/s03-verify-decision`, commit 8f3c54a), Patelle's ADR-0011, and nacre#164 and nacre#165 are outside this repository and outside scope. It is unchecked that the file exists, that it is fictitious, and that its public TSA certificates (DigiCert, SSL.com) carry no personal data. That last point matters for the corpus rule in s51 criterion 3. It is also unchecked that the issues say what the stories quote.
- **Rev 3793451 and the code facts in s51 and s52's notes.** The notes cite `level.rs` (`Structure::long_term` / `covered`), `report.rs`, `pub(crate)` timestamp data, and the crate doc saying document timestamps are absent. The code is out of scope, and these were taken as written.
- **Whether s51's cause sits inside `crates/nacre-validate/`.** Its notes stop the story otherwise. If the cause is in `nacre-pades`, s51's Owns and the fix both change.
- **Whether ADR-0026 has been superseded on the switch rule that s51 and s49 cite.** ADR-0026 is `superseded-by: [0027]`, down the chain to 0031. The rule as s51 quotes it was not compared with ADR-0031's body.
- **Items carried over from the last review**: the s10/s16 reading of the X.509 non-goal, the state of outside crates and DSS, and what "published" means in P7.

Max severity: critical
Stories ready: no
