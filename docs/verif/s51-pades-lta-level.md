# Verification — s51-pades-lta-level

[Story](../stories.md) · [Plan](../plans/s51-pades-lta-level.md)

The link line under the title is part of this template: it is copied with it, never edited after the copy, and is not one of the implementer's lines.

The implementer writes this file before its final runs, then edits only `Tree:`, the `## Checks` table, `## Oracle changes`, "Not proven here" and the status line. `po-run` writes the `## Runs` section, one row per launch; no one else touches it. The gate compares the tree of each run with `Tree:` outside `docs/`: a declared check counts only through its runs on that code, and the last of them must have exited 0. Commands are copied exactly from `AGENTS.local.md`.

Order that produces `Tree:` — `git add -A`, then `git write-tree`. The hash therefore names the exact code the checks ran on. This file and the plan's ticks live inside `docs/`, which the comparison leaves out.

Tree: d33d61d65f729417e1ec2d661f1544541aea7a15

## Checks
| Check | Command | Note |
| --- | --- | --- |
| Unit suite | `cargo test --workspace` | |
| Type check | `cargo clippy --workspace --all-targets --all-features -- -D warnings` | |
| End to end | — | no such command in this project |
| Build | — | deferred to ship (`Build stage: ship-if-route`) |

A row with a command is a check you launch through `po-run`. A check not run at this stage, or one the project does not have, gets `—` as its command and says why in Note ("no such command in this project", "deferred to ship").

## Oracle changes
| Oracle file | What changes | Why |
| --- | --- | --- |

Each change the implementer makes to a file that `## Acceptance tests` of the plan names gets one row here, and the reviewer judges it. No row means no oracle file changed.

## Not proven here
- The conformance tests (`#[ignore = "conformance"]`) are not part of `cargo test --workspace`. They were run by hand at task 5 against the local bench (DSS 6.5.1), outside `po-run`: `cargo test -p nacre-validate --all-features --test public_lta -- --ignored` passed both `public_lta_file_has_the_dss_level` and `uncovered_timestamp_chain_keeps_the_dss_level`; `sh conformance/campaign/run.sh` passed, "265 cases, 0 differ from DSS under `dss()`" and "265 cases, 94 explained by switches under `strict()`, 0 unexplained" (`conformance/campaign/reports/`). CI's `conformance.yml` replays them on the pull request.
- No new fuzz target: no new parser; the two verifiers gained one digest each.
- Formatting is checked at commit; the production build at ship.
- The `sha256sum` of the corpus file and its three anchors was checked by hand against the plan's values (task 3).

Verification status: complete

## Runs
Written by `po-run`, one row per launch. Never edit, reorder or delete a row.

| Check | Command | Exit | Tree | Time (UTC) |
| --- | --- | --- | --- | --- |
| Unit suite | `cargo test --workspace` | 0 | 05a9fafb74035e440c6b81eb5ebe557839702586 | 2026-12-13T10:30:52Z (161s) |
| Type check | `cargo clippy --workspace --all-targets --all-features -- -D warnings` | 0 | 61afb0f38e78d307dd9837e2453299622f3c7987 | 2026-12-13T10:31:04Z (9s) |
| ship: build | `cargo build --workspace --all-features` | 0 | 68c29240c356939b5abfa292a1660279b538f8e1 | 2026-12-13T10:39:36Z (1s) |
