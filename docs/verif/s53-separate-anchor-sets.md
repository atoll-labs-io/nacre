# Verification — s53-separate-anchor-sets

[Story](../stories.md) · [Plan](../plans/s53-separate-anchor-sets.md)

The link line under the title is part of this template: it is copied with it, never edited after the copy, and is not one of the implementer's lines.

The implementer writes this file before its final runs, then edits only `Tree:`, the `## Checks` table, `## Oracle changes`, "Not proven here" and the status line. `po-run` writes the `## Runs` section, one row per launch; no one else touches it. The gate compares the tree of each run with `Tree:` outside `docs/`: a declared check counts only through its runs on that code, and the last of them must have exited 0. Commands are copied exactly from `AGENTS.local.md`.

Order that produces `Tree:` — `git add -A`, then `git write-tree`. The hash therefore names the exact code the checks ran on. This file and the plan's ticks live inside `docs/`, which the comparison leaves out.

Tree: 640ae6a4b0893bfb7a539bd1f8322a077b37f487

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
- The conformance tests (`#[ignore = "conformance"]`) are not part of `cargo test --workspace`. Both were run by hand on the final code against the local bench (DSS 6.5.1, `bench ready`), outside `po-run`: `cargo test -p nacre-validate --all-features --test anchor_sets -- --ignored` passed (LTA for DSS and for the two sets, under both presets); `cargo test -p nacre-validate --all-features --test campaign -- --ignored` passed: 265 cases, 0 differ from DSS under `dss()`, 94 explained by switches and 0 unexplained under `strict()`. Both were run again on the code of the fix run, the campaign with `CARGO_PROFILE_DEV_OPT_LEVEL=1`: same results. Two launches of that campaign had stopped first, before any comparison, when the bench's timestamp server closed the connection while a case was being built (cause not looked into); the third went to the end. `conformance.yml` replays both on the pull request.
- The bench DSS trusts its own root only, never the union of the two sets: its LTA is a structural reading, not a judgement with the same anchors (research, first facts).
- Fix run: each rule its two new tests hold was undone once and turned its test red: the source no longer given for an authority within its validity; the CRLs of document timestamp tokens not read, not read for an expired authority, or read by a verdict.
- No offline test reaches the 256-item cap on the CRLs of document timestamp tokens: it is the one `RevocationPool::from_der` already applies to the rest.
- No new fuzz target: no new parser.
- `cargo doc -p nacre-validate --no-deps` under `RUSTDOCFLAGS="-D warnings"` and `cargo fmt --all --check` were clean, run by hand. The production build is checked at ship.

Verification status: complete

## Runs
Written by `po-run`, one row per launch. Never edit, reorder or delete a row.

| Check | Command | Exit | Tree | Time (UTC) |
| --- | --- | --- | --- | --- |
| Unit suite | `cargo test --workspace` | 0 | 800556f85dbc3677707a0efcab9aea5353a6717c | 2026-12-26T19:52:53Z (84s) |
| Type check | `cargo clippy --workspace --all-targets --all-features -- -D warnings` | 0 | 7044fe0abf151c2a75d516a0d9e6e1d8dfdc37a3 | 2026-12-26T19:53:00Z (7s) |
| Unit suite | `cargo test --workspace` | 0 | 7113eaf74b1e3704a600ef7b0e93eb3f2454104d | 2026-12-27T00:00:40Z (62s) |
| Type check | `cargo clippy --workspace --all-targets --all-features -- -D warnings` | 0 | 9ddea7d72e928a5be2b865a84894352001e2d738 | 2026-12-27T00:00:43Z (3s) |
