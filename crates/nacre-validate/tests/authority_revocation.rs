#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

//! The revocation state of a timestamp authority (s53) from the origins `anchor_sets.rs`
//! leaves out: a `RevocationSource`, an OCSP response, the token of a document timestamp, and
//! no data to need. A house root issues the signer, a public root the authority, valid until 2027-01-01.

mod support;

use std::time::SystemTime;

use der::{DateTime, Encode};
use nacre_cms::SignedData;
use nacre_core::{DigestAlgorithm, RevocationSource, TimestampAuthority};
use nacre_pades::Level;
use nacre_validate::{
    AnchorSets, AuthorityRevocation, ChainDefect, JudgedTimestamp, SignatureValidation,
    TimestampDefect, TrustAnchors, ValidationPolicy, validate_with_anchor_sets,
};
use p256::ecdsa::SigningKey;
use support::Stub;
use support::forge::{
    ChainSigner, ForgedTsa, Role, crl, document_timestamp, instant, issue, issue_valid, key, ocsp,
    signed, time, with_dss_ocsps,
};
use x509_cert::Certificate;
use x509_cert::time::Time;

struct Pki {
    house: Certificate,
    public: Certificate,
    public_key: SigningKey,
    authority: Certificate,
    tsa: ForgedTsa,
    /// The CRL of the house root, revoking nothing.
    house_crl: Vec<u8>,
    /// Signed by the house's signer, stamped 2026-10-22T08:00Z by the authority.
    stamped: Vec<u8>,
}

fn der(certificate: &Certificate) -> Vec<u8> {
    certificate.to_der().unwrap()
}

fn nine() -> Time {
    time(2026, 10, 22, 9, 0, 0)
}

fn pki() -> Pki {
    let (house_key, public_key) = (key(&[0x81; 32]), key(&[0x82; 32]));
    let root = |subject, serial, key| issue(Role::Ca, subject, serial, key, None, key);
    let house = root("CN=Nacre s53 house root,O=Nacre tests,C=FR", 1, &house_key);
    let public = root(
        "CN=Nacre s53 public root,O=Nacre tests,C=FR",
        2,
        &public_key,
    );
    let signer_key = key(&[0x83; 32]);
    let signer = issue(
        Role::Signer,
        "CN=Nacre s53 signer,O=Nacre tests,C=FR",
        3,
        &signer_key,
        Some(&house),
        &house_key,
    );
    let authority_key = key(&[0x84; 32]);
    let authority = issue_valid(
        Role::Tsa,
        "CN=Nacre s53 TSA,O=Nacre tests,C=FR",
        4,
        &authority_key,
        Some(&public),
        &public_key,
        time(2026, 1, 1, 0, 0, 0),
        time(2027, 1, 1, 0, 0, 0),
    );
    let tsa = ForgedTsa {
        key: authority_key,
        certificates: vec![der(&authority)],
        gen_time: DateTime::new(2026, 10, 22, 8, 0, 0).unwrap(),
        imprint: None,
    };
    let signer = ChainSigner {
        key: signer_key,
        chain: vec![der(&signer)],
    };
    Pki {
        house_crl: crl(&house, &house_key, nine(), time(2035, 1, 1, 0, 0, 0), &[]),
        stamped: signed(&signer, Level::T { tsa: &tsa }),
        house,
        public,
        public_key,
        authority,
        tsa,
    }
}

impl Pki {
    /// The one timestamp of the document, its `/DSS` holding the house CRL and `ocsps`,
    /// judged at `at` with `anchor` alone trusted for authorities.
    fn timestamp(
        &self,
        anchor: &Certificate,
        ocsps: &[Vec<u8>],
        at: SystemTime,
        source: Option<&dyn RevocationSource>,
    ) -> JudgedTimestamp {
        let crls = std::slice::from_ref(&self.house_crl);
        let pdf = with_dss_ocsps(&self.stamped, &[], crls, ocsps);
        let mut result = self.judge(&pdf, anchor, at, source);
        assert_eq!(result.timestamps.len(), 1);
        result.timestamps.remove(0)
    }

    /// The one signature of `pdf` judged at `at`, `anchor` alone trusted for authorities.
    fn judge(
        &self,
        pdf: &[u8],
        anchor: &Certificate,
        at: SystemTime,
        source: Option<&dyn RevocationSource>,
    ) -> SignatureValidation {
        let trust = |anchor| TrustAnchors::from_certificates([der(anchor).as_slice()]).unwrap();
        let mut sets = AnchorSets::default();
        sets.signers = trust(&self.house);
        sets.timestamp_authorities = trust(anchor);
        let policy = ValidationPolicy::strict();
        let mut results = validate_with_anchor_sets(pdf, &sets, at, source, &policy).unwrap();
        assert_eq!(results.len(), 1);
        results.remove(0)
    }

    /// The public root's CRL of 2026-10-22 at `hour`, listing `revoked`.
    fn public_crl(&self, hour: u8, revoked: &[(&Certificate, Time)]) -> Vec<u8> {
        crl(
            &self.public,
            &self.public_key,
            time(2026, 10, 22, hour, 0, 0),
            time(2035, 1, 1, 0, 0, 0),
            revoked,
        )
    }
}

/// `tsa`, its tokens carrying `crls` in their `SignedData`.
struct WithCrls<'a> {
    tsa: &'a ForgedTsa,
    crls: Vec<Vec<u8>>,
}

impl TimestampAuthority for WithCrls<'_> {
    fn timestamp(
        &self,
        algorithm: DigestAlgorithm,
        imprint: &[u8],
    ) -> Result<Vec<u8>, nacre_core::Error> {
        let mut token = SignedData::from_der(&self.tsa.timestamp(algorithm, imprint)?).unwrap();
        token.crls = self.crls.clone();
        Ok(token.to_der().unwrap())
    }
}

fn control_date() -> SystemTime {
    instant(2026, 10, 23, 0, 0, 0)
}

#[test]
fn source_is_asked_about_an_expired_authority() {
    let pki = pki();
    let revoking = pki.public_crl(9, &[(&pki.authority, nine())]);
    for (failing, state) in [
        (false, AuthorityRevocation::Revoked),
        (true, AuthorityRevocation::NoData),
    ] {
        let source = Stub {
            intermediate: Vec::new(),
            intermediate_crl: Vec::new(),
            root_crl: revoking.clone(),
            failing,
        };
        let expired = instant(2027, 6, 1, 0, 0, 0);
        let entry = pki.timestamp(&pki.public, &[], expired, Some(&source));
        assert!(
            matches!(
                entry.defect,
                Some(TimestampDefect::Chain(ChainDefect::Expired { depth: 0 }))
            ),
            "{:?}",
            entry.defect
        );
        assert!(entry.path.is_none());
        assert_eq!(entry.authority_revocation, state);
    }
}

#[test]
fn source_is_asked_about_an_authority_within_its_validity() {
    let pki = pki();
    for (failing, state) in [
        (false, AuthorityRevocation::Revoked),
        (true, AuthorityRevocation::NoData),
    ] {
        let source = Stub {
            intermediate: Vec::new(),
            intermediate_crl: Vec::new(),
            root_crl: pki.public_crl(9, &[(&pki.authority, nine())]),
            failing,
        };
        let entry = pki.timestamp(&pki.public, &[], control_date(), Some(&source));
        assert!(entry.path.is_some());
        assert_eq!(entry.authority_revocation, state);
    }
}

/// The `/DSS` says "not revoked" at 09:00; the CRL in the document timestamp's token, issued
/// at 10:00, says "revoked". It sets the state of every timestamp and moves nothing else.
#[test]
fn crl_of_a_document_timestamp_token_sets_the_state_alone() {
    let pki = pki();
    let crls = [pki.house_crl.clone(), pki.public_crl(9, &[])];
    let stamped = with_dss_ocsps(&pki.stamped, &[], &crls, &[]);
    let carrying = WithCrls {
        tsa: &pki.tsa,
        crls: vec![pki.public_crl(10, &[(&pki.authority, nine())])],
    };
    let plain = document_timestamp(&stamped, &pki.tsa);
    let carried = document_timestamp(&stamped, &carrying);

    for (at, proven) in [
        (control_date(), true),
        (instant(2027, 6, 1, 0, 0, 0), false),
    ] {
        let [mut before, mut after] =
            [&plain, &carried].map(|pdf| pki.judge(pdf, &pki.public, at, None));
        assert_eq!(before.best_signature_time.is_some(), proven);
        for (result, state) in [
            (&mut before, AuthorityRevocation::NotRevoked),
            (&mut after, AuthorityRevocation::Revoked),
        ] {
            assert_eq!(result.timestamps.len(), 2);
            for entry in &mut result.timestamps {
                assert_eq!(entry.authority_revocation, state, "{:?}", entry.kind);
                entry.authority_revocation = AuthorityRevocation::NoData;
            }
            // The two files differ by the length of the CRL, hence of the later revision.
            result.later_revisions.clear();
        }
        assert_eq!(format!("{before:?}"), format!("{after:?}"));
    }
}

#[test]
fn ocsp_response_declares_the_authority_revoked() {
    let pki = pki();
    let response = ocsp(
        &pki.authority,
        &pki.public,
        &pki.public_key,
        &pki.public,
        None,
        nine(),
        Some((nine(), None)),
        &[],
    );
    let entry = pki.timestamp(&pki.public, &[response], control_date(), None);
    assert_eq!(entry.authority_revocation, AuthorityRevocation::Revoked);
}

#[test]
fn authority_that_is_an_anchor_needs_no_data() {
    let pki = pki();
    let entry = pki.timestamp(&pki.authority, &[], control_date(), None);
    assert!(entry.defect.is_none(), "{:?}", entry.defect);
    assert_eq!(entry.authority_revocation, AuthorityRevocation::NotRevoked);
}
