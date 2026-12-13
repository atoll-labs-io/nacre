# QA — s51-pades-lta-level

[Story](../../stories.md) · [Plan](../../plans/s51-pades-lta-level.md)

Method version: 0.13.0

Scope: the story's surface, what `git diff <Target branch>...story/<id>` touches on it, and the acceptance criteria its user can observe through it; nothing else was checked.
Driver: `scenarios.md` — surface `endpoint`, platform `lib, cli` (only the `endpoint` / `lib` row matches; the `command` / `cli` row is for another surface)
Evidence: transcripts
Tool: Bash. A Rust scratch program called the public interface (`validate_with_policy`, `TrustAnchors`, `build_chain`, `OcspResponse`, `Crl`). It was built against a copy of the worktree's tracked files in the lane's `mktemp -d` directory, after `Install` (`cargo fetch`) and `Build` (`cargo build --workspace --all-features`), both exit 0. The program is quoted whole in `docs/qa/s51-pades-lta-level/scenario-program.txt`.
Origin: —

## Coverage
| Criterion or item | Reached | Result |
| --- | --- | --- |
| AC1: `TOTAL_PASSED` at `PAdES-BASELINE-LTA` on `decision-fictive.signed.pdf` under `strict()` and `dss()`, where the code before the fix gave `-T` | yes | as expected. Story code at 2027-01-01 and at today's date: `TotalPassed` / `BaselineLta` under both presets, with a chain built (`ac1-2027.txt`, `ac1-now.txt`). For comparison, the same program on a copy with the four changed source files put back to `main` (521ae2b): `TotalPassed` / `BaselineT` under both presets (`ac1-before-main-521ae2b.txt`). With no anchors: level LTA, `Indeterminate`, no chain, so the SHA-1 self-signature gives no trust (`ac1-noanchor.txt`). |
| AC1, invalid input | yes | as expected (`ac1-error.txt`). Truncated PDF → `Pdf(MissingStartxref)`, kind `InvalidInput`. A file that is not a PDF → `Pdf(MissingHeader)`, kind `InvalidInput`. One byte flipped inside the signed range → `TotalFailed`, `Cms(MessageDigestMismatch)`. A garbage PEM anchor → `TrustAnchors` refuses it with a DER error. No panic, no success on bad input. |
| AC2: the file is in `conformance/corpus/foreign/` with its source and sha256; an offline test gives the same level without DSS | yes, offline part | as expected. The sha256 of the PDF and of the three anchors match the README rows and the plan (`ac2-corpus-sha256.txt`); the README names the source (Patelle, commit `8f3c54a`) and the licence. The offline level is LTA (AC1 row). The DSS half: see Not seen. |
| AC2, invalid input | yes | as expected, but it proves little: a missing corpus path is refused by the QA program itself, not by the library (`ac2-corpus-sha256-error.txt`). |
| AC4: `sha384WithRSAEncryption` is verified on certificates and on OCSP responses; SHA-1 only for a self-signature; a third-party SHA-1 certificate or OCSP response stays refused | yes | as expected (`ac4-sha384-sha1.txt`). Certificates: SHA-384 leaf → CA (SHA-384) → root (self-signed SHA-1, anchor) gives a 3-certificate chain; the SHA-1 leaf of the same CA → `NoPath`. Revocation: SHA-384 OCSP response → `Good`; the same response in SHA-1 → `UnsupportedAlgorithm(1.2.840.113549.1.1.5)`; SHA-384 CRL → `NotRevoked`. |
| AC4, invalid and tampered input | yes | as expected (`ac4-sha384-sha1-error.txt`, `ac4-ocsp-tampered.txt`). Truncated OCSP → DER `Incomplete` error. One byte flipped in the response's RSA-SHA384 signature → `SignatureInvalid`. One byte flipped in `producedAt` → DER error. A CA certificate with its signature altered → `NoPath`. Wrong issuer given → `CertificateNotInResponse`. One more case returned `Good`, and that is correct: the byte flipped at end − 5 lies in the unsigned `certs` field of the response, which is not needed when the issuer signs the response itself. |

## Findings
None.

## Not seen
- AC2, the conformance test asserting the level DSS 6.5.1 reports (`public_lta_file_has_the_dss_level`): this shows only through the DSS bench (`conformance/compose.yaml`), a dependency this driver did not start.
- AC3, a bench case of the same shape whose signature-timestamp chain lacks its revocation data in `/DSS` (`uncovered_timestamp_chain_keeps_the_dss_level`): it needs the bench TSA and DSS, which this driver did not start. Its two PDFs are forged on the bench at run time, so no committed file could be walked offline.
- AC5, the campaign at 0 differences under `dss()` and 0 unexplained under `strict()`: running it needs DSS and the bench, which this driver did not start. For reference only, not a run: the committed `conformance/campaign/reports/campaign-dss.md` holds no `≠` row, every `≠` row of `campaign-strict.md` names its reason, and the Patelle file appears in both with DSS and Nacre equal on the bench anchor (`INDETERMINATE / NO_CERTIFICATE_CHAIN_FOUND / PAdES BaselineLta`).

Tree: a9fe242037624892005807aab73144cce9a60652
QA status: complete
