#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

//! `patelle-decision-lta.pdf` (`conformance/corpus/foreign/`): a B-LTA PDF that `nacre-pades`
//! signed for Patelle with public timestamp authorities. Its signature timestamp's chain
//! climbs through an OCSP response and a cross-certificate signed in SHA-384 to a root
//! self-signed in SHA-1; DSS 6.5.1 reads it `PAdES-BASELINE-LTA` (s51, ADR-0032). Then a bench
//! case of the same shape whose timestamp chain lacks its data in `/DSS`.

mod support;

use std::time::SystemTime;

use der::{DateTime, Decode, Encode};
use nacre_conformance::Dss;
use nacre_core::{Indication, SignatureForm, SignatureLevel, SignatureProfile};
use nacre_pades::Level;
use nacre_tsp::HttpTsa;
use nacre_validate::{SignatureValidation, TrustAnchors, ValidationPolicy, validate_with_policy};
use p256::ecdsa::SigningKey;
use support::forge;
use support::{BenchSigner, bench_certificate, bench_key};
use x509_cert::Certificate;
use x509_cert::time::Time;

const PDF: &[u8] =
    include_bytes!("../../../conformance/corpus/foreign/public/patelle-decision-lta.pdf");
const TSA_URL: &str = "http://127.0.0.1:18081/cgi-bin/tsa";
const DOCUMENT_TSA_URL: &str = "http://127.0.0.1:18081/cgi-bin/tsa2";

fn pades(profile: SignatureProfile) -> Option<SignatureLevel> {
    Some(SignatureLevel {
        form: SignatureForm::PAdES,
        profile,
    })
}

fn certificate_pem(pem: &[u8]) -> Vec<u8> {
    let (label, der) = der::pem::decode_vec(pem).unwrap();
    assert_eq!(label, "CERTIFICATE");
    der
}

/// The single signature of `pdf`, judged offline at `at` under `policy`.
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

fn bench_anchors() -> TrustAnchors {
    let root = bench_certificate("root.cert.pem");
    TrustAnchors::from_certificates([root.as_slice()]).unwrap()
}

/// Criterion 1, and the offline half of criterion 2: with Patelle's three anchors, the file
/// passes at LTA under both presets. With none, the SHA-1 self-signature still ends the
/// level walk, but it gives no trust.
#[test]
fn public_lta_file_passes_at_lta_offline() {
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
    let anchors = TrustAnchors::from_certificates(anchors.iter().map(Vec::as_slice)).unwrap();
    let at = DateTime::new(2027, 1, 1, 0, 0, 0).unwrap().to_system_time();

    for policy in [ValidationPolicy::strict(), ValidationPolicy::dss()] {
        let result = single(PDF, &anchors, at, &policy);
        assert_eq!(
            (result.report.indication(), result.report.level()),
            (
                Indication::TotalPassed,
                pades(SignatureProfile::BaselineLta)
            ),
            "{:?}",
            result.defect
        );
    }

    let untrusted = single(
        PDF,
        &TrustAnchors::default(),
        at,
        &ValidationPolicy::strict(),
    );
    assert_eq!(
        untrusted.report.level(),
        pades(SignatureProfile::BaselineLta)
    );
    assert_ne!(untrusted.report.indication(), Indication::TotalPassed);
    assert!(untrusted.chain.is_none(), "{:?}", untrusted.chain);
}

/// Criterion 2, and the bench check ADR-0032 asks for: DSS 6.5.1 reads the file at LTA,
/// its SHA-1 root counted as self-signed, and Nacre reads the level DSS reads.
#[test]
#[ignore = "conformance"]
fn public_lta_file_has_the_dss_level() {
    let reports = Dss::from_env()
        .unwrap()
        .validate("s51-patelle-decision-lta", PDF)
        .unwrap();
    assert_eq!(reports.signatures.len(), 1);
    let theirs = reports.signatures[0].report.level();
    assert_eq!(theirs, pades(SignatureProfile::BaselineLta), "DSS");

    for policy in [ValidationPolicy::strict(), ValidationPolicy::dss()] {
        let ours = single(PDF, &bench_anchors(), SystemTime::now(), &policy);
        assert_eq!(ours.report.level(), theirs, "Nacre: {:?}", ours.defect);
    }
}

/// An OCSP response "good" on `certificate`, signed by its issuer, produced at `produced`.
fn ocsp(
    certificate: &Certificate,
    issuer: &Certificate,
    key: &SigningKey,
    produced: Time,
) -> Vec<u8> {
    forge::ocsp(certificate, issuer, key, issuer, None, produced, None, &[])
}

/// Criterion 3: the bench signer stamped by the bench TSA, a `/DSS` of OCSP responses only,
/// then a document timestamp. Without the TSA's response, both DSS and Nacre stay at T; with
/// it, both read LTA, so the case differs from the file by that response alone.
#[test]
#[ignore = "conformance"]
fn uncovered_timestamp_chain_keeps_the_dss_level() {
    let certificate = |name: &str| Certificate::from_der(&bench_certificate(name)).unwrap();
    let (root, intermediate) = (
        certificate("root.cert.pem"),
        certificate("intermediate.cert.pem"),
    );
    let (signer, tsa) = (certificate("signer.cert.pem"), certificate("tsa.cert.pem"));
    let (root_key, intermediate_key) = (bench_key("root"), bench_key("intermediate"));
    let produced = Time::from(DateTime::from_system_time(SystemTime::now()).unwrap());

    let stamped = forge::signed(
        &BenchSigner::load(),
        Level::T {
            tsa: &HttpTsa::new(TSA_URL),
        },
    );
    let certificates: Vec<Vec<u8>> = [&signer, &intermediate, &root, &tsa]
        .iter()
        .map(|c| c.to_der().unwrap())
        .collect();
    let signer_side = vec![
        ocsp(&signer, &intermediate, &intermediate_key, produced),
        ocsp(&intermediate, &root, &root_key, produced),
    ];
    let mut both = signer_side.clone();
    both.push(ocsp(&tsa, &intermediate, &intermediate_key, produced));
    let document_tsa = HttpTsa::new(DOCUMENT_TSA_URL);

    for (name, ocsps, expected) in [
        (
            "s51-tsa-chain-uncovered",
            signer_side,
            SignatureProfile::BaselineT,
        ),
        ("s51-tsa-chain-covered", both, SignatureProfile::BaselineLta),
    ] {
        let pdf = forge::document_timestamp(
            &forge::with_dss_ocsps(&stamped, &certificates, &[], &ocsps),
            &document_tsa,
        );
        let reports = Dss::from_env().unwrap().validate(name, &pdf).unwrap();
        assert_eq!(reports.signatures.len(), 1, "{name}");
        let theirs = reports.signatures[0].report.level();
        assert_eq!(theirs, pades(expected), "DSS on {name}");
        for policy in [ValidationPolicy::strict(), ValidationPolicy::dss()] {
            let ours = single(&pdf, &bench_anchors(), SystemTime::now(), &policy);
            assert_eq!(ours.report.level(), theirs, "Nacre on {name}");
        }
    }
}
