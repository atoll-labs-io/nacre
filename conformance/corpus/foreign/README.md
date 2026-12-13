# Foreign corpus of the conformance campaign

Signed files written by other tools, read by the campaign (`crates/nacre-validate/tests/campaign.rs`) and by the tests that name them. Every file is public test material whose signer and content are fictitious.

| File | Source | Licence | SHA-256 |
| --- | --- | --- | --- |
| `public/pdf-signed-added-page.pdf` | a byte-identical copy of esig/dss, tag `6.5.1`, `dss-pades/src/test/resources/validation/pdf-signed-added-page.pdf`, <https://github.com/esig/dss/blob/6.5.1/dss-pades/src/test/resources/validation/pdf-signed-added-page.pdf>: one page signed, then a revision adding a second page; signed by `good-user` of Nowina's fictitious `PKI-TEST` (`good-ca`, `root-ca`); no personal data | LGPL-2.1 | `467573be2135cb83c17e450a1ea7992f087d79d4f18f5386509020901da7a2ec` |
| `public/patelle-decision-lta.pdf` | a byte-identical copy of Patelle (`atoll-labs-io/patelle`), commit `8f3c54a`, `tests/fixtures/decision-fictive.signed.pdf`: one page of fictitious text signed by `nacre-pades` for Patelle at `PAdES-BASELINE-LTA` on 2026-12-13, by the fictitious self-signed P-256 `CN=Nacre test signer`; a DigiCert signature timestamp whose chain climbs through an OCSP response and the cross-certificate "DigiCert Trusted Root G4" signed `sha384WithRSAEncryption` to "DigiCert Assured ID Root CA", self-signed `sha1WithRSAEncryption`; a `/DSS` of five certificates and three OCSP responses, no CRL; then an SSL.com document timestamp (s51, ADR-0032); no personal data | Apache-2.0 | `375d57fc72e037c2341abd7aa772444ff32f25fd3e9040f8bd2199e8e3dbb4da` |

DSS public files that carry a real person's name are read locally only, never committed; a forged case of the same shape stands in for each, here `pades-spoofing-replaced-reason.pdf` by the attack case `crates/nacre-validate/tests/corpus/attacks/isa-reason-replaced.pdf` and the bench case `m2-b-reason-replaced`.

## `anchors/`

The trust anchors of `public/patelle-decision-lta.pdf`, in PEM, read by
`crates/nacre-validate/tests/public_lta.rs`. The campaign reads `*.pdf` only and keeps the
bench root as its anchor.

| File | Certificate | Source | SHA-256 |
| --- | --- | --- | --- |
| `nacre-test-signer.pem` | the fictitious signer `CN=Nacre test signer,O=Nacre tests,C=FR`, self-signed P-256 | Patelle, commit `8f3c54a`, `tests/fixtures/signer-fictif.crt.pem` (Apache-2.0) | `4a9d7488008f14f25b66ff1f319bce2ad4e9b95ae46bcf10a2b14a797d4a7531` |
| `digicert-assured-id-root-ca.pem` | *DigiCert Assured ID Root CA*, root of the signature timestamp | Patelle, same commit, `conformance/dss/anchors/`, downloaded from <https://cacerts.digicert.com/DigiCertAssuredIDRootCA.crt> | `b52fae9cd8dcf49285f0337cd815deca13fedd31f653bf07f61579451517e18c` |
| `ssl-com-root-rsa.pem` | *SSL.com Root Certification Authority RSA*, root of the document timestamp | Patelle, same commit, `conformance/dss/anchors/`, downloaded from <http://www.ssl.com/repository/SSLcomRootCertificationAuthorityRSA.crt> | `2e368debd3626ea9c5d94c582d80050a530b505aa77ba231eb13e4d208c36d67` |

The two roots are public CA certificates, not test material: they carry no private key and
no personal data, and are published by their CAs for anyone to trust or not.
