#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

//! Signers and timestamp authorities judged against separate anchors (s53), on PDFs signed at
//! test time under a fictitious PKI: a house root that issues the signer, a public root that
//! issues the timestamp authority. Signatures are stamped 2026-10-22T08:00Z and judged on
//! 2026-10-23T00:00Z unless a case says otherwise. Then the level on
//! `patelle-decision-lta.pdf` (`conformance/corpus/foreign/`), offline and against DSS 6.5.1.

mod support;

use std::time::SystemTime;

use der::{DateTime, Encode};
use nacre_conformance::Dss;
use nacre_core::{Indication, SignatureForm, SignatureLevel, SignatureProfile, SubIndication};
use nacre_pades::Level;
use nacre_revocation::CrlReason;
use nacre_validate::{
    AnchorSets, AuthorityRevocation, ChainDefect, Defect, JudgedTimestamp, RevocationDefect,
    SignatureValidation, TimestampDefect, TrustAnchors, ValidationPolicy,
    validate_with_anchor_sets, validate_with_policy,
};
use p256::ecdsa::SigningKey;
use support::forge::{
    ChainSigner, ForgedTsa, Role, crl, crl_with_reasons, document_timestamp, instant, issue,
    issue_valid, key, signed, time, with_dss,
};
use x509_cert::Certificate;
use x509_cert::time::Time;

const PUBLIC_LTA: &[u8] =
    include_bytes!("../../../conformance/corpus/foreign/public/patelle-decision-lta.pdf");

/// A CA with its key.
struct Ca {
    certificate: Certificate,
    key: SigningKey,
}

impl Ca {
    fn root(subject: &str, serial: u64, secret: u8) -> Self {
        let key = key(&[secret; 32]);
        let certificate = issue(Role::Ca, subject, serial, &key, None, &key);
        Self { certificate, key }
    }

    fn intermediate(&self, subject: &str, serial: u64, secret: u8) -> Self {
        let key = key(&[secret; 32]);
        let certificate = issue(
            Role::Ca,
            subject,
            serial,
            &key,
            Some(&self.certificate),
            &self.key,
        );
        Self { certificate, key }
    }

    /// A signer of serial 3, expiring on `not_after`.
    fn signer(&self, not_after: Time) -> (Certificate, ChainSigner) {
        let key = key(&[0x73; 32]);
        let certificate = issue_valid(
            Role::Signer,
            "CN=Nacre s53 signer,O=Nacre tests,C=FR",
            3,
            &key,
            Some(&self.certificate),
            &self.key,
            time(2026, 1, 1, 0, 0, 0),
            not_after,
        );
        let signer = ChainSigner {
            key,
            chain: vec![der(&certificate)],
        };
        (certificate, signer)
    }

    /// A timestamp authority of serial 4, expiring on 2027-01-01, answering 08:00.
    fn tsa(&self) -> (Certificate, ForgedTsa) {
        let key = key(&[0x74; 32]);
        let certificate = issue_valid(
            Role::Tsa,
            "CN=Nacre s53 TSA,O=Nacre tests,C=FR",
            4,
            &key,
            Some(&self.certificate),
            &self.key,
            time(2026, 1, 1, 0, 0, 0),
            time(2027, 1, 1, 0, 0, 0),
        );
        let tsa = ForgedTsa {
            key,
            certificates: vec![der(&certificate), der(&self.certificate)],
            gen_time: DateTime::new(2026, 10, 22, 8, 0, 0).unwrap(),
            imprint: None,
        };
        (certificate, tsa)
    }

    /// Its CRL of 2026-10-22T10:00Z listing `revoked`.
    fn crl(&self, revoked: &[(&Certificate, Time)]) -> Vec<u8> {
        self.crl_of(time(2026, 10, 22, 10, 0, 0), revoked)
    }

    fn crl_of(&self, this_update: Time, revoked: &[(&Certificate, Time)]) -> Vec<u8> {
        let next_update = time(2035, 1, 1, 0, 0, 0);
        crl(
            &self.certificate,
            &self.key,
            this_update,
            next_update,
            revoked,
        )
    }
}

fn house() -> Ca {
    Ca::root("CN=Nacre s53 house root,O=Nacre tests,C=FR", 1, 0x71)
}

fn public() -> Ca {
    Ca::root("CN=Nacre s53 public root,O=Nacre tests,C=FR", 2, 0x72)
}

fn der(certificate: &Certificate) -> Vec<u8> {
    certificate.to_der().unwrap()
}

fn far() -> Time {
    time(2036, 1, 1, 0, 0, 0)
}

fn stamp_time() -> SystemTime {
    instant(2026, 10, 22, 8, 0, 0)
}

fn control_date() -> SystemTime {
    instant(2026, 10, 23, 0, 0, 0)
}

fn anchors(cas: &[&Ca]) -> TrustAnchors {
    let certificates: Vec<Vec<u8>> = cas.iter().map(|ca| der(&ca.certificate)).collect();
    TrustAnchors::from_certificates(certificates.iter().map(Vec::as_slice)).unwrap()
}

fn sets(signers: &[&Ca], timestamp_authorities: &[&Ca]) -> AnchorSets {
    let mut sets = AnchorSets::default();
    sets.signers = anchors(signers);
    sets.timestamp_authorities = anchors(timestamp_authorities);
    sets
}

fn only(mut results: Vec<SignatureValidation>) -> SignatureValidation {
    assert_eq!(results.len(), 1);
    results.remove(0)
}

fn judge(
    pdf: &[u8],
    sets: &AnchorSets,
    at: SystemTime,
    policy: &ValidationPolicy,
) -> SignatureValidation {
    only(validate_with_anchor_sets(pdf, sets, at, None, policy).unwrap())
}

fn single(
    pdf: &[u8],
    anchors: &TrustAnchors,
    at: SystemTime,
    policy: &ValidationPolicy,
) -> SignatureValidation {
    only(validate_with_policy(pdf, anchors, at, None, policy).unwrap())
}

fn presets() -> [ValidationPolicy; 2] {
    [ValidationPolicy::strict(), ValidationPolicy::dss()]
}

fn verdict(result: &SignatureValidation) -> (Indication, Option<SubIndication>) {
    (result.report.indication(), result.report.sub_indication())
}

const NO_CHAIN: (Indication, Option<SubIndication>) = (
    Indication::Indeterminate,
    Some(SubIndication::NoCertificateChainFound),
);

/// The one timestamp of `result`.
fn stamp(result: &SignatureValidation) -> &JudgedTimestamp {
    assert_eq!(result.timestamps.len(), 1);
    &result.timestamps[0]
}

fn refused_without_path(entry: &JudgedTimestamp) {
    assert!(
        matches!(
            entry.defect,
            Some(TimestampDefect::Chain(ChainDefect::NoPath))
        ),
        "{:?}",
        entry.defect
    );
    assert_eq!(entry.gen_time, Some(stamp_time()));
    assert!(entry.path.is_none());
    assert_eq!(entry.authority_revocation, AuthorityRevocation::NoData);
}

/// Criterion 1: the signer's path ends in the first set, the authority's in the second;
/// swapped, neither set serves the other role.
#[test]
fn each_path_ends_in_the_set_of_its_role() {
    let (house, public) = (house(), public());
    let (_, signer) = house.signer(far());
    let (_, tsa) = public.tsa();
    let pdf = with_dss(
        &signed(&signer, Level::T { tsa: &tsa }),
        &[],
        &[house.crl(&[]), public.crl(&[])],
    );

    for policy in presets() {
        let result = judge(&pdf, &sets(&[&house], &[&public]), control_date(), &policy);
        assert_eq!(
            verdict(&result),
            (Indication::TotalPassed, None),
            "{:?}",
            result.defect
        );
        let chain = result.chain.as_ref().unwrap();
        assert_eq!(chain.certificates.last(), Some(&der(&house.certificate)));
        let entry = stamp(&result);
        assert!(entry.defect.is_none(), "{:?}", entry.defect);
        let path = entry.path.as_ref().unwrap();
        assert_eq!(path.certificates.last(), Some(&der(&public.certificate)));
        assert_eq!(result.best_signature_time, Some(stamp_time()));

        let swapped = judge(&pdf, &sets(&[&public], &[&house]), control_date(), &policy);
        assert_eq!(verdict(&swapped), NO_CHAIN, "{:?}", swapped.defect);
        assert!(swapped.chain.is_none());
        refused_without_path(stamp(&swapped));
        assert_eq!(swapped.best_signature_time, None);
    }
}

/// Criterion 2: a signer whose root is only among the authorities' anchors, or judged with
/// no signer anchor at all, has no chain; its timestamp is still judged.
#[test]
fn signer_rooted_among_the_authorities_has_no_chain() {
    let (house, public) = (house(), public());
    let (_, signer) = house.signer(far());
    let (_, tsa) = public.tsa();
    let pdf = with_dss(
        &signed(&signer, Level::T { tsa: &tsa }),
        &[],
        &[house.crl(&[]), public.crl(&[])],
    );

    for policy in presets() {
        for signers in [&[][..], &[&public][..]] {
            let result = judge(
                &pdf,
                &sets(signers, &[&house, &public]),
                control_date(),
                &policy,
            );
            assert_eq!(verdict(&result), NO_CHAIN, "{:?}", result.defect);
            assert!(result.chain.is_none());
            let entry = stamp(&result);
            assert!(entry.defect.is_none(), "{:?}", entry.defect);
            assert_eq!(result.best_signature_time, Some(stamp_time()));
        }
    }
}

/// Criterion 3: an authority only a signer anchor certifies, or judged with no authority
/// anchor, dates nothing. The signer, revoked after the stamp, is then refused as it is with
/// no timestamp, where one set holding the same root would pass it.
#[test]
fn authority_rooted_among_the_signers_dates_nothing() {
    let (house, public) = (house(), public());
    let (certificate, signer) = house.signer(far());
    let (_, tsa) = house.tsa();
    let crls = [house.crl(&[(&certificate, time(2026, 10, 22, 9, 0, 0))])];
    let stamped = with_dss(&signed(&signer, Level::T { tsa: &tsa }), &[], &crls);
    let basic = with_dss(&signed(&signer, Level::B), &[], &crls);

    for policy in presets() {
        let trusted = single(&stamped, &anchors(&[&house]), control_date(), &policy);
        assert_eq!(verdict(&trusted), (Indication::TotalPassed, None));

        for authorities in [&[][..], &[&public][..]] {
            let sets = sets(&[&house], authorities);
            let result = judge(&stamped, &sets, control_date(), &policy);
            refused_without_path(stamp(&result));
            assert_eq!(result.best_signature_time, None);
            assert_eq!(
                verdict(&result),
                (Indication::Indeterminate, Some(SubIndication::RevokedNoPoe)),
                "{:?}",
                result.defect
            );
            let unstamped = judge(&basic, &sets, control_date(), &policy);
            assert!(unstamped.timestamps.is_empty());
            assert_eq!(verdict(&result), verdict(&unstamped));
        }
    }
}

/// Criterion 4: a signer expired since is judged at the time the other set's authority
/// proves, as with one set holding both roots; without that authority it is expired.
#[test]
fn expired_signer_is_judged_at_the_proven_time() {
    let (house, public) = (house(), public());
    let (_, signer) = house.signer(time(2026, 10, 22, 12, 0, 0));
    let (_, tsa) = public.tsa();
    let pdf = with_dss(
        &signed(&signer, Level::T { tsa: &tsa }),
        &[],
        &[house.crl(&[]), public.crl(&[])],
    );

    for policy in presets() {
        let result = judge(&pdf, &sets(&[&house], &[&public]), control_date(), &policy);
        let union = single(&pdf, &anchors(&[&house, &public]), control_date(), &policy);
        assert_eq!(
            verdict(&result),
            (Indication::TotalPassed, None),
            "{:?}",
            result.defect
        );
        assert_eq!(result.best_signature_time, Some(stamp_time()));
        assert_eq!(format!("{result:?}"), format!("{union:?}"));

        let undated = judge(&pdf, &sets(&[&house], &[]), control_date(), &policy);
        assert_eq!(undated.report.indication(), Indication::Indeterminate);
    }
}

/// Criterion 5: two roots of the same name, one per set. The CRL of one covers no
/// certificate of the other's path, whether it says "not revoked" or "revoked".
#[test]
fn revocation_data_of_the_other_set_does_not_count() {
    const TWIN: &str = "CN=Nacre s53 twin root,O=Nacre tests,C=FR";
    let (ours, theirs) = (Ca::root(TWIN, 1, 0x71), Ca::root(TWIN, 2, 0x72));
    let (certificate, signer) = ours.signer(far());
    let (authority, tsa) = theirs.tsa();
    let stamped = signed(&signer, Level::T { tsa: &tsa });
    let sets = sets(&[&ours], &[&theirs]);
    let revoked = [
        (&certificate, time(2026, 10, 22, 7, 0, 0)),
        (&authority, time(2026, 10, 22, 7, 0, 0)),
    ];

    for policy in presets() {
        for crl in [theirs.crl(&[]), theirs.crl(&revoked[..1])] {
            let pdf = with_dss(&stamped, &[], &[crl]);
            let result = judge(&pdf, &sets, control_date(), &policy);
            assert!(
                matches!(
                    result.defect,
                    Some(Defect::Revocation(RevocationDefect::Missing { depth: 0 }))
                ),
                "{:?}",
                result.defect
            );
            assert!(stamp(&result).defect.is_none());
        }

        for crl in [ours.crl(&[]), ours.crl(&revoked[1..])] {
            let pdf = with_dss(&stamped, &[], &[crl]);
            let result = judge(&pdf, &sets, control_date(), &policy);
            assert_eq!(verdict(&result), (Indication::TotalPassed, None));
            let entry = stamp(&result);
            assert!(
                matches!(
                    entry.defect,
                    Some(TimestampDefect::Revocation(RevocationDefect::Missing {
                        depth: 0
                    }))
                ),
                "{:?}",
                entry.defect
            );
            assert_eq!(entry.authority_revocation, AuthorityRevocation::NoData);
        }
    }
}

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

/// The anchors of `patelle-decision-lta.pdf`: its signer, and the roots of its two
/// authorities.
fn public_lta_anchors() -> ([Vec<u8>; 1], [Vec<u8>; 2]) {
    (
        [certificate_pem(include_bytes!(
            "../../../conformance/corpus/foreign/anchors/nacre-test-signer.pem"
        ))],
        [
            certificate_pem(include_bytes!(
                "../../../conformance/corpus/foreign/anchors/digicert-assured-id-root-ca.pem"
            )),
            certificate_pem(include_bytes!(
                "../../../conformance/corpus/foreign/anchors/ssl-com-root-rsa.pem"
            )),
        ],
    )
}

fn public_lta_sets() -> AnchorSets {
    let (signers, authorities) = public_lta_anchors();
    let mut sets = AnchorSets::default();
    sets.signers = TrustAnchors::from_certificates(signers.iter().map(Vec::as_slice)).unwrap();
    sets.timestamp_authorities =
        TrustAnchors::from_certificates(authorities.iter().map(Vec::as_slice)).unwrap();
    sets
}

/// Criterion 6, offline: on a file whose roots are only in the configuration, the two sets
/// give LTA as their union does, where either set alone gives T; then the public B-LTA file.
#[test]
fn level_is_read_with_both_sets() {
    let (house, public) = (house(), public());
    let (_, signer) = house.signer(far());
    let (_, mut tsa) = public.tsa();
    tsa.certificates.truncate(1);
    let pdf = document_timestamp(
        &with_dss(
            &signed(&signer, Level::T { tsa: &tsa }),
            &[],
            &[house.crl(&[]), public.crl(&[])],
        ),
        &tsa,
    );
    let (signers, authorities) = public_lta_anchors();
    let everyone =
        TrustAnchors::from_certificates(signers.iter().chain(&authorities).map(Vec::as_slice))
            .unwrap();
    let later = instant(2027, 1, 1, 0, 0, 0);

    for policy in presets() {
        let level = |anchors: &TrustAnchors| {
            single(&pdf, anchors, control_date(), &policy)
                .report
                .level()
        };
        let result = judge(&pdf, &sets(&[&house], &[&public]), control_date(), &policy);
        assert_eq!(result.report.level(), pades(SignatureProfile::BaselineLta));
        assert_eq!(result.report.level(), level(&anchors(&[&house, &public])));
        for alone in [&house, &public] {
            assert_eq!(
                level(&anchors(&[alone])),
                pades(SignatureProfile::BaselineT)
            );
        }

        let result = judge(PUBLIC_LTA, &public_lta_sets(), later, &policy);
        let union = single(PUBLIC_LTA, &everyone, later, &policy);
        assert_eq!(result.report.level(), pades(SignatureProfile::BaselineLta));
        assert_eq!(format!("{result:?}"), format!("{union:?}"));
    }
}

/// Criterion 6: with one set per role, the public B-LTA file has the level DSS 6.5.1 reads.
#[test]
#[ignore = "conformance"]
fn public_lta_file_has_the_dss_level_with_two_sets() {
    let reports = Dss::from_env()
        .unwrap()
        .validate("s53-patelle-decision-lta", PUBLIC_LTA)
        .unwrap();
    assert_eq!(reports.signatures.len(), 1);
    let theirs = reports.signatures[0].report.level();
    assert_eq!(theirs, pades(SignatureProfile::BaselineLta), "DSS");

    for policy in presets() {
        let ours = judge(PUBLIC_LTA, &public_lta_sets(), SystemTime::now(), &policy);
        assert_eq!(ours.report.level(), theirs, "Nacre: {:?}", ours.defect);
    }
}

/// Criterion 7: each judged timestamp carries what authentic data declares of its
/// authority's path (authority, intermediate, public root as anchor), whatever the dates,
/// and its defect stays the one the dates give.
#[test]
fn authority_revocation_is_declared_whatever_the_dates() {
    use AuthorityRevocation::{NoData, NotRevoked, Revoked};

    let (house, public) = (house(), public());
    let ca = public.intermediate("CN=Nacre s53 TSA CA,O=Nacre tests,C=FR", 5, 0x75);
    let (_, signer) = house.signer(far());
    let (authority, tsa) = ca.tsa();
    let stamped = signed(&signer, Level::T { tsa: &tsa });
    let entry = |crls: &[Vec<u8>], at: SystemTime| {
        let mut data = vec![house.crl(&[])];
        data.extend_from_slice(crls);
        let pdf = with_dss(&stamped, &[], &data);
        let mut result = judge(
            &pdf,
            &sets(&[&house], &[&public]),
            at,
            &ValidationPolicy::strict(),
        );
        assert_eq!(result.timestamps.len(), 1);
        result.timestamps.remove(0)
    };
    let nine = time(2026, 10, 22, 9, 0, 0);
    let old = time(2026, 10, 1, 0, 0, 0);
    // After the authority's notAfter, 2027-01-01.
    let expired = instant(2027, 6, 1, 0, 0, 0);

    let clear = entry(&[ca.crl(&[]), public.crl(&[])], control_date());
    assert!(clear.defect.is_none(), "{:?}", clear.defect);
    assert_eq!(clear.authority_revocation, NotRevoked);

    // An older "revoked" wins over the later "not revoked" the verdict follows.
    let hold = crl_with_reasons(
        &ca.certificate,
        &ca.key,
        old,
        far(),
        &[(&authority, old, Some(CrlReason::CertificateHold))],
    );
    let held = entry(&[ca.crl(&[]), hold, public.crl(&[])], control_date());
    assert!(held.defect.is_none(), "{:?}", held.defect);
    assert_eq!(held.authority_revocation, Revoked);

    // Revoked on a date after the control date: the verdict does not count it yet.
    let november = time(2026, 11, 1, 0, 0, 0);
    let later = entry(
        &[
            ca.crl(&[]),
            ca.crl_of(november, &[(&authority, november)]),
            public.crl(&[]),
        ],
        control_date(),
    );
    assert!(later.defect.is_none(), "{:?}", later.defect);
    assert_eq!(later.authority_revocation, Revoked);

    // Too old for the verdict, which finds no data; not for the state.
    let stale = entry(
        &[ca.crl_of(old, &[]), public.crl_of(old, &[])],
        control_date(),
    );
    assert!(
        matches!(
            stale.defect,
            Some(TimestampDefect::Revocation(RevocationDefect::Missing {
                depth: 0
            }))
        ),
        "{:?}",
        stale.defect
    );
    assert_eq!(stale.authority_revocation, NotRevoked);

    // The intermediate revoked, the authority itself without data.
    let ca_revoked = public.crl(&[(&ca.certificate, nine)]);
    let through_ca = entry(std::slice::from_ref(&ca_revoked), control_date());
    assert_eq!(through_ca.authority_revocation, Revoked);

    // One certificate of the two covered, or the covering CRL signed by another key.
    assert_eq!(
        entry(&[ca.crl(&[])], control_date()).authority_revocation,
        NoData
    );
    let impostor = crl(
        &ca.certificate,
        &house.key,
        nine,
        far(),
        &[(&authority, nine)],
    );
    assert_eq!(
        entry(&[impostor, public.crl(&[])], control_date()).authority_revocation,
        NoData
    );

    // Expired since: no path and the same defect as ever, the state still declared, even
    // from a CRL issued after the authority expired.
    let march = time(2027, 3, 1, 0, 0, 0);
    for (crls, state) in [
        (vec![ca.crl(&[]), public.crl(&[])], NotRevoked),
        (
            vec![ca.crl(&[(&authority, nine)]), public.crl(&[])],
            Revoked,
        ),
        (
            vec![
                ca.crl(&[]),
                public.crl(&[]),
                public.crl_of(march, &[(&ca.certificate, march)]),
            ],
            Revoked,
        ),
        (Vec::new(), NoData),
    ] {
        let entry = entry(&crls, expired);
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

/// Criterion 8: one set given for both roles answers as [`validate_with_policy`] does, on
/// every file of the attack corpus and on the public B-LTA file.
#[test]
fn one_set_given_twice_answers_as_before() {
    let root = include_bytes!("corpus/chain/root.der").as_slice();
    let mut twice = AnchorSets::default();
    twice.signers = TrustAnchors::from_certificates([root]).unwrap();
    twice.timestamp_authorities = twice.signers.clone();
    let corpus = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/corpus/attacks");
    let mut files: Vec<Vec<u8>> = std::fs::read_dir(corpus)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.extension().is_some_and(|e| e == "pdf"))
        .map(|path| std::fs::read(path).unwrap())
        .collect();
    assert!(files.len() > 40, "{}", files.len());
    files.push(PUBLIC_LTA.to_vec());

    for pdf in &files {
        for policy in presets() {
            assert_eq!(
                format!(
                    "{:?}",
                    validate_with_anchor_sets(pdf, &twice, control_date(), None, &policy)
                ),
                format!(
                    "{:?}",
                    validate_with_policy(pdf, &twice.signers, control_date(), None, &policy)
                )
            );
        }
    }
}
