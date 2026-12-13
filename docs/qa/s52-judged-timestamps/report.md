# QA — s52-judged-timestamps

[Story](../../stories.md) · [Plan](../../plans/s52-judged-timestamps.md)

Method version: 0.13.0

Scope: the story's surface, what `git diff main...story/s52-judged-timestamps` touches on it, and the acceptance criteria its user can observe through it; nothing else was checked.
Driver: scenarios.md — surface endpoint, platform lib (the `cli` value of `Platform` matches only the `command` surface, so no other row applies)
Evidence: transcripts
Tool: Bash. The scenarios ran on a copy of the worktree's tracked files in the lane's `mktemp -d` directory, after `cargo fetch` and `cargo build --workspace --all-features`. Two scenario programs were used. The first is a downstream crate calling the public API of `nacre-validate`, as Patelle would. The second is a scratch test using the crate's own forge (`tests/support`), placed in the copy only. Both are quoted whole in the transcripts.
Origin: —

## Coverage
| Criterion or item | Reached | Result |
| --- | --- | --- |
| AC1: the list on `SignatureValidation`, in order, each entry with its kind, `genTime`, TSA path and verdict | yes | as expected. The s51 file gives a Signature entry, then a Document entry. Each carries its `genTime` and its full TSA path, leaf first, so every `notAfter` can be read. The verdict under `dss()` is `None` / `Revocation(Missing { depth: 0 })`, and both entries have a defect under `strict()`. The forged case E keeps the same order (`ac1.txt`, `ac3.txt`) |
| AC1, invalid inputs | yes | as expected. An empty file gives `Err: the PDF cannot be read: the input does not start with %PDF-` (kind `InvalidInput`). A truncated file gives `no startxref statement in the last 1024 bytes`. A signature that fails before its chain gives an empty list. There was no panic and no silent success (`ac1-error.txt`) |
| AC2: on the s51 file, two entries whose `genTime` and TSA certificate match DSS 6.5.1 | yes, partly | as expected against a DSS 6.5.1 report already on disk for the same bytes (same `/ByteRange [0 919 35419 577]`). DSS gives `09:12:48Z`, `C-2DA09DA7…`, then `09:12:49Z`, `C-574FEA17…`, and Nacre gives the same `genTime` values and TSA leaf SHA-256 values (`ac2.txt`). The live run against the bench is under Not seen |
| AC3: a refused token is listed with its defect and no path; no timestamp gives an empty list | yes | as expected. A wrong imprint gives `Token(ImprintMismatch)` with `gen_time` None and path None, for a signature timestamp (C) and for a document timestamp (F). A TSA that no anchor certifies gives `Chain(NoPath)` with its `genTime` and path None (D). B-B gives 0 entries (A). A `genTime` after the control date gives `AfterControlDate`, with its path kept (G) (`ac3.txt`) |
| AC4: `best_signature_time` equals the `genTime` of the entry that proves it | yes | as expected. In E, the refused entry is at 08:00, the proving one at 09:00, and `best_signature_time` is 09:00. In F it is 08:00. On the s51 file it is 09:12:48Z under `dss()`, and None under `strict()`, where every entry is refused (`ac4.txt`) |
| AC5: nothing public removed; new types `#[non_exhaustive]`; the crate docs no longer say document timestamps are left out | yes | as expected. A downstream crate is refused a struct literal of `JudgedTimestamp` (E0639) and exhaustive matches on `TimestampKind` and `TimestampDefect` (E0004). No `pub` item was removed. The crate doc now says document timestamps are judged into `SignatureValidation::timestamps`, and the two remaining "left out of the result" lines concern unusable signature fields (`ac5.txt`) |

## Findings
None.

## Not seen
- AC2, the live conformance test `public_lta_timestamps_match_dss` against the DSS 6.5.1 bench. That bench is a dependency this QA did not start (scenarios.md, "Cannot show"). The comparison was made against a DSS 6.5.1 report already on disk for the same bytes, at `/home/lecrabe/dev/atoll/patelle/.worktrees/s03-verify-decision/target/conformance/decision-fictive.signed.pdf.json`. The verification record says the test passed on the bench, run by hand outside `po-run`.
- `TimestampDefect::SignedBytes` and `CaKeyIdentifierMissing`. No scenario reached these states through the public API with the PDFs at hand. The story does not ask for them by name.
- Note on the worktree's state: `docs/tokens/s52-judged-timestamps.md` shows as modified, with a row `execute | 95135 | 2026-12-13T12:01:36+01:00`. That row was added by the session's token accounting between the first checks and the start of the walk, not by this QA. The pre-walk snapshot of the driver already lists it, and it lies under `docs/`. Besides that file, the walk added only `docs/qa/s52-judged-timestamps/`. The lane directory was removed, and no process was left running.

Evidence files:
- /home/lecrabe/dev/atoll/nacre/.worktrees/s52-judged-timestamps/docs/qa/s52-judged-timestamps/ac1.txt
- /home/lecrabe/dev/atoll/nacre/.worktrees/s52-judged-timestamps/docs/qa/s52-judged-timestamps/ac1-error.txt
- /home/lecrabe/dev/atoll/nacre/.worktrees/s52-judged-timestamps/docs/qa/s52-judged-timestamps/ac2.txt
- /home/lecrabe/dev/atoll/nacre/.worktrees/s52-judged-timestamps/docs/qa/s52-judged-timestamps/ac3.txt
- /home/lecrabe/dev/atoll/nacre/.worktrees/s52-judged-timestamps/docs/qa/s52-judged-timestamps/ac4.txt
- /home/lecrabe/dev/atoll/nacre/.worktrees/s52-judged-timestamps/docs/qa/s52-judged-timestamps/ac5.txt

Tree: 20d6fc5c1fd4bc3827b0727d12a2fbbc197ceef1
QA status: complete
