# Verification — s52-judged-timestamps

[Story](../stories.md) · [Plan](../plans/s52-judged-timestamps.md)

The link line under the title is part of this template: it is copied with it, never edited after the copy, and is not one of the implementer's lines.

The implementer writes this file before its final runs, then edits only `Tree:`, the `## Checks` table, `## Oracle changes`, "Not proven here" and the status line. `po-run` writes the `## Runs` section, one row per launch; no one else touches it. The gate compares the tree of each run with `Tree:` outside `docs/`: a declared check counts only through its runs on that code, and the last of them must have exited 0. Commands are copied exactly from `AGENTS.local.md`.

Order that produces `Tree:` — `git add -A`, then `git write-tree`. The hash therefore names the exact code the checks ran on. This file and the plan's ticks live inside `docs/`, which the comparison leaves out.

Tree: 0a5523de762ed6bc0cf849ec48be5314e363dafb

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
- The conformance test `public_lta_timestamps_match_dss` (`#[ignore = "conformance"]`) is not part of `cargo test --workspace`. It was run by hand at task 4 against the local bench (DSS 6.5.1, started per `conformance/README.md`, `bench ready`), outside `po-run`: `cargo test -p nacre-validate --all-features --test judged_timestamps -- --ignored` passed. CI's `conformance.yml` replays it on the pull request. The conformance campaign was not rerun: no verdict is meant to move, and the offline suite asserting `best_signature_time` stayed green.
- No new fuzz target: no new parser.
- AC5 is a diff check for the reviewer. `grep -n "left out of the result" crates/nacre-validate/src` still prints two lines (`policy.rs:43`, `validate.rs:132`); both are about unusable signature fields under `list_unusable_signatures`, not document timestamps, and `policy.rs` is under a run interdict. `cargo doc -p nacre-validate --no-deps` printed no warning.
- Formatting is checked at commit; the production build at ship.

Verification status: complete

## Runs
Written by `po-run`, one row per launch. Never edit, reorder or delete a row.

| Check | Command | Exit | Tree | Time (UTC) |
| --- | --- | --- | --- | --- |
| Unit suite | `cargo test --workspace` | 0 | 2abc53ca8b7d0d4fa29daaa9a37485738bddf1e5 | 2026-12-13T11:00:24Z (77s) |
| Type check | `cargo clippy --workspace --all-targets --all-features -- -D warnings` | 0 | 90205be9e48c3f07305deccb5c6f78e8446c019a | 2026-12-13T11:00:35Z (8s) |
