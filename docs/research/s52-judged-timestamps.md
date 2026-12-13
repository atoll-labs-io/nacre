# Research — s52-judged-timestamps

[Story](../stories.md)

## Structuring facts
- **Wrong assumption (harmless):** `SignatureValidation` is already `#[non_exhaustive]` (`crates/nacre-validate/src/report.rs:111`), and it exposes `field`, `digest_verified`, `signature_verified`, `defect` and `later_revisions` on top of `report`, `chain` and `best_signature_time` (`report.rs:113-142`). Criterion 5 holds once the field is added.
- **Wrong assumption (needs a word in the story):** a token that does not verify has no `genTime` to give. `nacre_tsp::verify_token` decodes `TSTInfo` but returns it only on success (`crates/nacre-tsp/src/token.rs:71-111`), so a wrong imprint gives `Error::ImprintMismatch` and no date. Criterion 1 can only hold as "its `genTime` when the token verifies". Reading the date of an unverified token would be the second reading criterion 4 forbids. The plan exposes `gen_time: Option<SystemTime>`.
- Every timestamp is judged in one place, `Context::judge` (`crates/nacre-validate/src/validate.rs:352-462`), by `proven_time` (`:556-588`). That function returns `Option<SystemTime>` and drops the reason, the path and the `genTime` of every token it refuses (`:563`, `:572`, `:573-575`, `:585`, `:587`). Each `?` of it becomes one defect variant.
- Only a signature that reaches `Context::judge` has its timestamps judged. That needs sound integrity, no refused revision and no modification (`validate.rs:296-325`), and anchors (`:359-361` returns before any token when there are none). Any other signature's list stays empty, and so does its `best_signature_time` today.
- On the s51 file with Patelle's three anchors, both tokens verify and both TSA paths reach their anchor. Under `dss()` the signature timestamp proves 09:12:48Z and the document timestamp is refused with `Revocation(Missing { depth: 0 })`: the `/DSS` holds no data for the SSL.com chain. Under `strict()` both are refused, `Missing { depth: 0 }`: the freshness window (checked with a throwaway patch in a copy, see Traps).

## Story
Expose in `SignatureValidation` the timestamps the validator judged for that signature: its signature timestamps, then every document timestamp after it, oldest first. Each entry carries its kind, its `genTime`, the TSA path the validator built and the verdict on the token. Patelle prints both dates and the renewal deadline from them (nacre#164).
- AC1: the list, its order, and kind, `genTime`, TSA path (at least the TSA certificate) and verdict on each entry.
- AC2: on the s51 B-LTA file, two entries whose `genTime` and TSA certificate match DSS 6.5.1's report (conformance test).
- AC3: a refused token (wrong imprint, TSA path not built) is listed with its defect and no path; a signature with no timestamp has an empty list.
- AC4: `best_signature_time` equals the `genTime` of the entry that proves it, and a test checks it.
- AC5: nothing public renamed or removed; one new field; every new public type `#[non_exhaustive]`; the crate docs no longer say document timestamps are left out of the result.

## Current code
- `validate_with` (`validate.rs:165-330`) lists the signatures and skips document timestamps (`:197-199`). `Structure::read` (`crates/nacre-validate/src/level.rs:116-195`) collects the file's document timestamps whose `/ByteRange` reads, sorted by `end` and capped at 16 (`level.rs:122-144`). Each signature gets those after it as `later` (`validate.rs:310-314`).
- `Context::judge` (`validate.rs:352`) decodes each signature-timestamp token (`:362-375`, an undecodable one keeps empty certificate and CRL lists), builds the shared revocation pool (`:378-388`), then:
  - `stamped` maps each token to `proven_time` over `signed.imprint` (`:390-399`);
  - `archived` maps each later document timestamp to `document_time` (`:400-402`);
  - `best_signature_time = stamped.chain(archived).min()` (`:403`).
  The signer's path follows at that time (`:404-461`), with three exits: `sound` (`:443`, `:455`), `after_chain` (`:445`), and a struct update over `defective` that sets `best_signature_time` (`:457-460`).
- `document_time` (`validate.rs:510-539`) re-runs `signed_bytes` with `ETSI.RFC3161` allowed (`:516-523`, `.ok()?`), takes `der_prefix` (`:524`), hashes the two ranges (`:525-528`), then calls `proven_time`.
- `proven_time` (`validate.rs:556-588`), in order:
  1. `verify_token(token, Sha256, imprint)` (`:563`);
  2. `build_path(tsa, certs, anchors, self.at, Purpose::Timestamping, Rules::STRICT)` (`:564-572`);
  3. `ca_without_key_identifier` (`:573-575`);
  4. `judge_path(.., self.at, self.fresh_from(), None, policy)` (`:576-585`);
  5. `genTime <= at` (`:586-587`).
  Steps 1–3 do not depend on the policy; only step 4 does.
- Signature timestamps are capped at 16, in attribute order (`validate.rs:35`, `:720-727`).
- The crate docs say "Document timestamps (`/SubFilter /ETSI.RFC3161`) are left out of the result" (`crates/nacre-validate/src/lib.rs:57-58`). `validate`'s doc says a document timestamp is "left out" (`validate.rs:40-41`).

## Attachment points
- `crates/nacre-validate/src/report.rs`: the new field after `best_signature_time` (`:141`), set in `sound` (`:284-293`) and `defective` (`:387-396`); the new public types next to `LaterRevision` (`:144-180`).
- `crates/nacre-validate/src/lib.rs:98`: re-export the new types beside `SignatureValidation`.
- `crates/nacre-validate/src/validate.rs`: `proven_time` and `document_time` return one entry each, and `judge` collects them in order, derives `best_signature_time` from them and sets them in its three exits (`:441-461`).

## Verified interfaces
- `nacre_tsp::verify_token(token: &[u8], algorithm: DigestAlgorithm, imprint: &[u8]) -> Result<VerifiedToken, nacre_tsp::Error>` (`crates/nacre-tsp/src/token.rs:71`). `VerifiedToken::tsa_certificate() -> &[u8]` (`:40`), `gen_time() -> der::DateTime` (`:45`). `nacre_tsp::Error` is `#[non_exhaustive]`, `Debug` and not `Clone`, and carries no token, imprint or nonce (`crates/nacre-tsp/src/error.rs:3-8`). `ImprintMismatch` is at `:31`.
- `CertificatePath { pub certificates: Vec<Vec<u8>> }`, leaf first, anchor last, `#[non_exhaustive]`, `Debug, Clone, PartialEq, Eq` (`crates/nacre-validate/src/chain.rs:130-136`). The story asks to reuse it.
- `ChainDefect` (`chain.rs:139-167`, `NoPath` at `:143`), `Clone + PartialEq`. `RevocationDefect` (`crates/nacre-validate/src/revocation.rs:36-55`), `Clone + PartialEq`.
- `Defect` (`report.rs:190-268`) is `Debug` only: it holds `nacre_cms::Error`.
- `judge_path(..) -> Result<(), RevocationDefect>` (`revocation.rs:290-298`). `build_path(..) -> Result<CertificatePath, ChainDefect>` (`chain.rs:216-223`).
- `nacre_conformance::Dss::validate(name, pdf)` keeps DSS's raw JSON as `reports_dir()/<name>.json` (`crates/nacre-conformance/src/client.rs:60-90`, `crates/nacre-conformance/src/lib.rs:66-75`). Its `Reports` skips timestamps (`crates/nacre-conformance/src/report.rs:23-25`), so the test reads the JSON itself, as the story asks.
- DSS 6.5.1 JSON, seen in a report of the same bytes (`../patelle/.worktrees/s03-verify-decision/target/conformance/decision-fictive.signed.pdf.json`, sha256 of the PDF equal to the corpus file, `375d57fc…`), lists `DiagnosticData.Timestamp[]` with:
  - `Type`: `SIGNATURE_TIMESTAMP` / `DOCUMENT_TIMESTAMP`;
  - `ProductionTime`: `2026-12-13T09:12:48Z` / `…:49Z`;
  - `SigningCertificate.Certificate`: `C-` followed by the upper-case hex SHA-256 of the certificate, `C-2DA09DA7…` (DigiCert SHA256 RSA4096 Timestamp Responder 2026 1) / `C-574FEA17…` (SSL.com Timestamping Unit 2026 E1, matching `openssl x509 -fingerprint -sha256`).
- `serde_json`, `sha2` and `nacre-tsp` are available to the tests (`crates/nacre-validate/Cargo.toml`). `support::forge::{ForgedTsa, document_timestamp, with_dss, crl, issue, signed}` forge every offline case (`crates/nacre-validate/tests/support/forge.rs:462-480`, `:739`, `:913`). With `imprint: Some`, `ForgedTsa` stamps another digest.

## Traps
- **Behaviour must not move.** `best_signature_time` decides every verdict, so it must stay the earliest `genTime` of the accepted entries, nothing else. That covers the 35 lines asserting it in `tests/*.rs`, the attack corpus and the campaign. The level stays structural (ADR-0025); `level.rs` is not touched.
- `proven_time`'s order (verify, path, CA key identifier, revocation, control date) is the order of the defects. A token refused at step 3, 4 or 5 had its path built, and keeping it matches `SignatureValidation::after_chain` (`report.rs:321-333`). The story's "no path" covers a path that was not built (AC3).
- `document_time` can fail before any token: `signed_bytes` (`validate.rs:516-523`, a `Defect`) or `der_prefix` (`:524`). Those entries need a defect too, or they would vanish (AC3).
- `Defect` and `nacre_tsp::Error` are not `Clone`, so the entry type derives `Debug` only, like `SignatureValidation`.
- `validate.rs:526-527` uses `?` on `pdf.get`, unreachable after `signed_bytes` checked `end <= pdf.len()` (`:682-685`). Do not turn it into a panic (`indexing_slicing` is denied).
- `Context::judge` returns early with no anchors (`:359-361`). Keeping that early return keeps `validate()` from hashing every document timestamp a second time.
- Throwaway check, made in a copy outside the worktree (`~/.cache/s52-plan/copy`) and deleted since: a quick patch to the interface the plan fixes. It passed the three offline oracle tests and the whole `cargo test -p nacre-validate`, and clippy `-D warnings` was clean. On the s51 file it gave `Revocation(Missing { depth: 0 })` for the document timestamp under both presets, and for the signature timestamp under `strict()` only.
- The oracle cannot compile on the code as it stands: the field and the types do not exist yet.

## Open questions
- Order inside one signature: signature timestamps in CMS attribute order, then document timestamps by revision. "Oldest first" is read as file order: a refused token may have no date to sort by. The plan settles it this way.
- With no anchors, the list stays empty: nothing is judged (`validate.rs:359`). The doc says so.

## Complexity
3 → 3: one crate, one function made to report what it already computes, one new field and three small public types. No ADR: the shape follows `Defect` / `CertificatePath` and adds no dependency.

## Split
—
