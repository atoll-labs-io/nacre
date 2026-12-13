#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

//! The timestamps the validator judged, exposed in `SignatureValidation::timestamps` (s52):
//! on `patelle-decision-lta.pdf` (s51), offline and against DSS 6.5.1's diagnostic data, then
//! on PDFs signed at test time under a fictitious PKI (root, intermediate, signer, TSA),
//! signature stamped 2026-10-22T08:00Z, control date 2026-10-23T00:00Z.

mod support;

use std::time::SystemTime;

use der::{DateTime, Encode};
use nacre_conformance::Dss;
use nacre_pades::Level;
use nacre_validate::{
    ChainDefect, JudgedTimestamp, SignatureValidation, TimestampDefect, TimestampKind,
    TrustAnchors, ValidationPolicy, validate_with_policy,
};
use p256::ecdsa::SigningKey;
use serde_json::Value;
use sha2::{Digest, Sha256};
use support::forge::{
    ChainSigner, ForgedTsa, Role, crl, document_timestamp, instant, issue, key, signed, time,
    with_dss,
};
use x509_cert::Certificate;

const PDF: &[u8] =
    include_bytes!("../../../conformance/corpus/foreign/public/patelle-decision-lta.pdf");

/// The SHA-256 of the DigiCert certificate that signed the file's signature timestamp, and
/// of the SSL.com one that signed its document timestamp, as DSS 6.5.1 names them
/// (`C-<sha256>`) in its diagnostic data on the same bytes.
const SIGNATURE_TSA: &str = "2DA09DA7F4131F9FE72DB6C5E6E9C9656755AF043F1EA742CC0D2120E141EBFC";
const DOCUMENT_TSA: &str = "574FEA17AAFA5E7C6A2B9B08C998B1735E450B3873CA44E6A24CA0930E63F3B0";

fn hex(der: &[u8]) -> String {
    Sha256::digest(der)
        .iter()
        .map(|byte| format!("{byte:02X}"))
        .collect()
}

fn utc(at: SystemTime) -> String {
    DateTime::from_system_time(at).unwrap().to_string()
}

fn certificate_pem(pem: &[u8]) -> Vec<u8> {
    let (label, der) = der::pem::decode_vec(pem).unwrap();
    assert_eq!(label, "CERTIFICATE");
    der
}

/// Patelle's three anchors: the test signer, DigiCert Assured ID Root CA, SSL.com's RSA root.
fn patelle_anchors() -> TrustAnchors {
    let anchors = [
        certificate_pem(include_bytes!(
            "../../../conformance/corpus/foreign/anchors/nacre-test-signer.pem"
        )),
        certificate_pem(include_bytes!(
            "../../../conformance/corpus/foreign/anchors/digicert-assured-id-root-ca.pem"
        )),
        certificate_pem(include_bytes!(
            "../../../conformance/corpus/foreign/anchors/ssl-com-root-rsa.pem"
        )),
    ];
    TrustAnchors::from_certificates(anchors.iter().map(Vec::as_slice)).unwrap()
}

fn single(
    pdf: &[u8],
    anchors: &TrustAnchors,
    at: SystemTime,
    policy: &ValidationPolicy,
) -> SignatureValidation {
    let mut results = validate_with_policy(pdf, anchors, at, None, policy).unwrap();
    assert_eq!(results.len(), 1);
    results.remove(0)
}

/// The kind, the `genTime` and the SHA-256 of the TSA certificate (the path's leaf) of `entry`.
fn summary(entry: &JudgedTimestamp) -> (TimestampKind, Option<String>, Option<String>) {
    (
        entry.kind,
        entry.gen_time.map(utc),
        entry
            .path
            .as_ref()
            .map(|path| hex(path.certificates.first().unwrap())),
    )
}

/// Criteria 1, 2 (without DSS) and 4: the file's signature timestamp, then its document
/// timestamp, with the `genTime` and the TSA certificate DSS reports, whatever the preset.
/// Under `dss()` the signature timestamp proves the best-signature-time and the document
/// timestamp, whose SSL.com chain has no revocation data in `/DSS`, is listed with its
/// defect; under `strict()` neither proves a time, both are listed with their path.
#[test]
fn public_lta_file_lists_both_timestamps_offline() {
    let at = DateTime::new(2027, 1, 1, 0, 0, 0).unwrap().to_system_time();
    let expected = vec![
        (
            TimestampKind::Signature,
            Some("2026-12-13T09:12:48Z".to_owned()),
            Some(SIGNATURE_TSA.to_owned()),
        ),
        (
            TimestampKind::Document,
            Some("2026-12-13T09:12:49Z".to_owned()),
            Some(DOCUMENT_TSA.to_owned()),
        ),
    ];

    let dss = single(PDF, &patelle_anchors(), at, &ValidationPolicy::dss());
    assert_eq!(
        dss.timestamps.iter().map(summary).collect::<Vec<_>>(),
        expected
    );
    assert!(
        dss.timestamps[0].defect.is_none(),
        "{:?}",
        dss.timestamps[0].defect
    );
    assert!(dss.timestamps[1].defect.is_some());
    assert_eq!(dss.best_signature_time, dss.timestamps[0].gen_time);

    let strict = single(PDF, &patelle_anchors(), at, &ValidationPolicy::strict());
    assert_eq!(
        strict.timestamps.iter().map(summary).collect::<Vec<_>>(),
        expected
    );
    assert!(strict.timestamps.iter().all(|entry| entry.defect.is_some()));
    assert_eq!(strict.best_signature_time, None);
}

/// Criterion 2: DSS 6.5.1's diagnostic data on the same bytes lists the same timestamps,
/// oldest first, with the same kind, `ProductionTime` and signing certificate.
#[test]
#[ignore = "conformance"]
fn public_lta_timestamps_match_dss() {
    let name = "s52-patelle-decision-lta";
    Dss::from_env().unwrap().validate(name, PDF).unwrap();
    let body =
        std::fs::read(nacre_conformance::reports_dir().join(format!("{name}.json"))).unwrap();
    let response: Value = serde_json::from_slice(&body).unwrap();
    let text = |value: &Value, pointer: &str| {
        value
            .pointer(pointer)
            .and_then(Value::as_str)
            .unwrap()
            .to_owned()
    };
    let mut theirs: Vec<(TimestampKind, Option<String>, Option<String>)> = response
        .pointer("/DiagnosticData/Timestamp")
        .and_then(Value::as_array)
        .unwrap()
        .iter()
        .map(|timestamp| {
            let kind = match text(timestamp, "/Type").as_str() {
                "SIGNATURE_TIMESTAMP" => TimestampKind::Signature,
                "DOCUMENT_TIMESTAMP" => TimestampKind::Document,
                other => panic!("DSS timestamp type {other}"),
            };
            let certificate = text(timestamp, "/SigningCertificate/Certificate");
            (
                kind,
                Some(text(timestamp, "/ProductionTime")),
                Some(certificate.strip_prefix("C-").unwrap().to_owned()),
            )
        })
        .collect();
    theirs.sort_by(|a, b| a.1.cmp(&b.1));
    assert_eq!(theirs.len(), 2, "DSS: {theirs:?}");

    let ours = single(
        PDF,
        &patelle_anchors(),
        SystemTime::now(),
        &ValidationPolicy::dss(),
    );
    assert_eq!(
        ours.timestamps.iter().map(summary).collect::<Vec<_>>(),
        theirs
    );
}

struct Pki {
    root: Certificate,
    root_key: SigningKey,
    intermediate: Certificate,
    intermediate_key: SigningKey,
    signer: Certificate,
    signer_key: SigningKey,
    tsa: Certificate,
    tsa_key: SigningKey,
}

impl Pki {
    fn new() -> Self {
        let root_key = key(&[0x61; 32]);
        let intermediate_key = key(&[0x62; 32]);
        let signer_key = key(&[0x63; 32]);
        let tsa_key = key(&[0x64; 32]);
        let root = issue(
            Role::Ca,
            "CN=Nacre s52 root,O=Nacre tests,C=FR",
            1,
            &root_key,
            None,
            &root_key,
        );
        let intermediate = issue(
            Role::Ca,
            "CN=Nacre s52 intermediate,O=Nacre tests,C=FR",
            2,
            &intermediate_key,
            Some(&root),
            &root_key,
        );
        let signer = issue(
            Role::Signer,
            "CN=Nacre s52 signer,O=Nacre tests,C=FR",
            3,
            &signer_key,
            Some(&intermediate),
            &intermediate_key,
        );
        let tsa = issue(
            Role::Tsa,
            "CN=Nacre s52 TSA,O=Nacre tests,C=FR",
            4,
            &tsa_key,
            Some(&intermediate),
            &intermediate_key,
        );
        Self {
            root,
            root_key,
            intermediate,
            intermediate_key,
            signer,
            signer_key,
            tsa,
            tsa_key,
        }
    }

    fn signer(&self) -> ChainSigner {
        ChainSigner {
            key: self.signer_key.clone(),
            chain: vec![der(&self.signer), der(&self.intermediate)],
        }
    }

    /// The PKI's TSA answering with `gen_time`, over `imprint` when given.
    fn tsa(&self, gen_time: DateTime, imprint: Option<Vec<u8>>) -> ForgedTsa {
        ForgedTsa {
            key: self.tsa_key.clone(),
            certificates: vec![der(&self.tsa)],
            gen_time,
            imprint,
        }
    }

    /// A TSA no anchor certifies, self-signed, answering at 08:00.
    fn stranger(&self) -> ForgedTsa {
        let key = key(&[0x65; 32]);
        let certificate = issue(
            Role::Tsa,
            "CN=Nacre s52 stranger TSA,O=Nacre tests,C=FR",
            5,
            &key,
            None,
            &key,
        );
        ForgedTsa {
            key,
            certificates: vec![der(&certificate)],
            gen_time: eight(),
            imprint: None,
        }
    }

    /// `pdf` given a `/DSS` holding the intermediate's and the root's CRLs of
    /// 2026-10-22T10:00Z, revoking nothing.
    fn with_crls(&self, pdf: &[u8]) -> Vec<u8> {
        let (this, next) = (time(2026, 10, 22, 10, 0, 0), time(2026, 11, 22, 0, 0, 0));
        with_dss(
            pdf,
            &[],
            &[
                crl(&self.intermediate, &self.intermediate_key, this, next, &[]),
                crl(&self.root, &self.root_key, this, next, &[]),
            ],
        )
    }

    /// The single signature of `pdf`, judged on 2026-10-23T00:00Z under `strict()`, the
    /// root as anchor.
    fn judge(&self, pdf: &[u8]) -> SignatureValidation {
        let root = der(&self.root);
        let anchors = TrustAnchors::from_certificates([root.as_slice()]).unwrap();
        single(
            pdf,
            &anchors,
            instant(2026, 10, 23, 0, 0, 0),
            &ValidationPolicy::strict(),
        )
    }
}

fn der(certificate: &Certificate) -> Vec<u8> {
    certificate.to_der().unwrap()
}

fn eight() -> DateTime {
    DateTime::new(2026, 10, 22, 8, 0, 0).unwrap()
}

/// Criterion 3: a token over another imprint is listed with its defect, no `genTime` and no
/// path; one whose authority no anchor certifies with its `genTime` and no path; a signature
/// without timestamp has an empty list.
#[test]
fn refused_tokens_are_listed_and_an_unstamped_signature_has_none() {
    let pki = Pki::new();

    let wrong_imprint = pki.judge(&pki.with_crls(&signed(
        &pki.signer(),
        Level::T {
            tsa: &pki.tsa(eight(), Some(vec![0x5a; 32])),
        },
    )));
    assert_eq!(wrong_imprint.timestamps.len(), 1);
    let entry = &wrong_imprint.timestamps[0];
    assert_eq!(entry.kind, TimestampKind::Signature);
    assert!(
        matches!(
            entry.defect,
            Some(TimestampDefect::Token(nacre_tsp::Error::ImprintMismatch))
        ),
        "{:?}",
        entry.defect
    );
    assert_eq!(entry.gen_time, None);
    assert!(entry.path.is_none());
    assert_eq!(wrong_imprint.best_signature_time, None);

    let untrusted = pki.judge(&pki.with_crls(&signed(
        &pki.signer(),
        Level::T {
            tsa: &pki.stranger(),
        },
    )));
    assert_eq!(untrusted.timestamps.len(), 1);
    let entry = &untrusted.timestamps[0];
    assert!(
        matches!(
            entry.defect,
            Some(TimestampDefect::Chain(ChainDefect::NoPath))
        ),
        "{:?}",
        entry.defect
    );
    assert_eq!(entry.gen_time, Some(eight().to_system_time()));
    assert!(entry.path.is_none());

    let basic = pki.judge(&pki.with_crls(&signed(&pki.signer(), Level::B)));
    assert!(basic.timestamps.is_empty(), "{:?}", basic.timestamps);
}

/// Criteria 1 and 4: a signature timestamp at 08:00 by a TSA no anchor certifies, then a
/// document timestamp at 09:00 by the PKI's TSA. Both are listed, signature first; the
/// best-signature-time is the `genTime` of the entry that proves it, the later one, not the
/// earliest `genTime` listed.
#[test]
fn best_signature_time_is_the_entry_that_proves_it() {
    let pki = Pki::new();
    let stamped = signed(
        &pki.signer(),
        Level::T {
            tsa: &pki.stranger(),
        },
    );
    let nine = DateTime::new(2026, 10, 22, 9, 0, 0).unwrap();
    let pdf = pki.with_crls(&document_timestamp(&stamped, &pki.tsa(nine, None)));

    let result = pki.judge(&pdf);

    let kinds: Vec<TimestampKind> = result.timestamps.iter().map(|entry| entry.kind).collect();
    assert_eq!(kinds, [TimestampKind::Signature, TimestampKind::Document]);
    let (refused, proving) = (&result.timestamps[0], &result.timestamps[1]);
    assert_eq!(refused.gen_time, Some(eight().to_system_time()));
    assert!(refused.defect.is_some());
    assert!(proving.defect.is_none(), "{:?}", proving.defect);
    assert_eq!(proving.gen_time, Some(nine.to_system_time()));
    let path = proving.path.as_ref().unwrap();
    assert_eq!(path.certificates.first(), Some(&der(&pki.tsa)));
    assert_eq!(path.certificates.last(), Some(&der(&pki.root)));
    assert_eq!(result.best_signature_time, proving.gen_time);
}
