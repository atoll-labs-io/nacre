---
adr: 0032
title: SHA-1 is verified only to recognise a self-signed certificate
status: accepted
date: 2026-12-13
scope: story s51-pades-lta-level
supersedes: []
superseded-by: []
---

# ADR-0032 — SHA-1 is verified only to recognise a self-signed certificate

## Context and Problem Statement
s51's research (`docs/research/s51-pades-lta-level.md`) shows why Nacre reads `PAdES-BASELINE-T` where DSS 6.5.1 reads `-LTA` on a B-LTA file with a DigiCert signature timestamp. One of the three causes is the end of the timestamp chain: the root "DigiCert Assured ID Root CA" signs itself in `sha1WithRSAEncryption`. Nacre verifies no SHA-1 signature, so `Node::is_self_signed` (`crates/nacre-validate/src/chain.rs:312-314`) is false and the level walk `covered` (`crates/nacre-validate/src/level.rs:385-400`) cannot end at that root. ADR-0025 skips self-signed certificates in that walk, as DSS does. Many public roots still in force sign themselves in SHA-1, so Nacre has to decide how such a root ends a chain.

## Considered Options
- **A — SHA-1 for the self-signature only.** `sha1WithRSAEncryption` is verified in one place: deciding whether a certificate signs itself with its own key. Every signature one key makes over another's data (a certificate, a CRL, an OCSP response) stays refused in SHA-1.
- **B — SHA-1 everywhere, as DSS does.** Both verifiers, in `nacre-validate` and `nacre-revocation`, accept `sha1WithRSAEncryption` for every signature.
- **C — Stop the walk at a trust anchor.** The walk ends at a certificate equal to a trust anchor, whatever its signature. No SHA-1 is verified.

## Ranking the options
All three are open source and frugal. A adds the `sha1` crate to `nacre-validate`, a crate already in the workspace (`nacre-revocation`, `nacre-tsp`); B adds it too; C adds nothing.
- **Security.** A self-signature is a key's statement about itself. It gives no trust, since trust comes from the anchors the caller passes. An attacker who wants one makes a genuine self-signed certificate in SHA-256 and gains nothing by forging one in SHA-1. A therefore opens nothing. B accepts SHA-1 signatures by third parties, and chosen-prefix collisions on SHA-1 are practical (SHAmbles, 2020). A CA's SHA-1 signature could then vouch for a certificate or a response the CA never signed. Nacre already refuses ESS v1's SHA-1 for the same reason (`docs/security/attacks/tsp.md`).
- **Structure.** C makes the level depend on the anchors. The same file would read LT with one anchor list and T with another, against ADR-0025, where the level is structural. No DSS case shows that rule either.
- **Easy for an AI to handle.** A is one function with one rule. B is simpler code but a wider surface to audit. C mixes trust into the level.

Rank: **A**, then C, then B.

## Decision Outcome
Chosen option: **A**, chosen by the person on 2026-12-13 (`docs/stories.md`, s51). A ends the walk at a SHA-1 root without accepting any SHA-1 signature that one party makes about another.

The rule:
- `sha1WithRSAEncryption` is verified only when the certificate names itself as issuer and the key is its own (`Node::is_self_signed`).
- Path building (`build_chain`, the TSA paths) and the level walk's issuer search keep refusing it. So do the CRL and OCSP verifier of `nacre-revocation` and the verification of a delegated responder.
- The rule holds under every `ValidationPolicy`; it is no switch.

### Consequences
- Good, because a chain ending at a SHA-1 public root reaches LT and LTA as it does in DSS. `public_lta_file_has_the_dss_level` (`crates/nacre-validate/tests/public_lta.rs`) has the bench confirm that DSS 6.5.1 reads the same level on s51's file.
- Good, because no third-party SHA-1 signature is accepted. `crates/nacre-validate/tests/rsa_signatures.rs` and `crates/nacre-revocation/tests/rsa_signatures.rs` prove it.
- Bad, because DSS 6.5.1 may accept a third-party SHA-1 signature that Nacre refuses. Under `dss()`, such a file would then differ from DSS on its chain or its level. The campaign holds no such file today: it is at 0 differences while Nacre refuses SHA-1 everywhere. If one appears, the person decides whether to add a switch (ADR-0026) or keep the difference.
- Neutral: ECDSA with SHA-1 stays refused, even for a self-signature. Only `sha1WithRSAEncryption` roots are known to be in force.
