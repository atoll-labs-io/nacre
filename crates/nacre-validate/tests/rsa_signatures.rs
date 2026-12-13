#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

//! RSA certificates written by OpenSSL (`corpus/rsa/`): a root self-signed in
//! `sha1WithRSAEncryption`, given as anchor, a CA it issued in `sha384WithRSAEncryption`, and
//! two signers of that CA, one signed in SHA-384, the other in SHA-1 (s51, ADR-0032).

use std::time::SystemTime;

use der::DateTime;
use nacre_validate::{ChainDefect, TrustAnchors, build_chain};

const ROOT: &[u8] = include_bytes!("corpus/rsa/root-sha1.der");
const CA: &[u8] = include_bytes!("corpus/rsa/ca-sha384.der");

fn at() -> SystemTime {
    DateTime::new(2027, 1, 1, 0, 0, 0).unwrap().to_system_time()
}

#[test]
fn sha384_certificate_is_verified_and_a_third_party_sha1_one_is_refused() {
    let anchors = TrustAnchors::from_certificates([ROOT]).unwrap();

    let path = build_chain(
        include_bytes!("corpus/rsa/leaf-sha384.der"),
        &[CA],
        &anchors,
        at(),
    )
    .unwrap();
    assert_eq!(path.certificates.len(), 3);

    let refused = build_chain(
        include_bytes!("corpus/rsa/leaf-sha1.der"),
        &[CA],
        &anchors,
        at(),
    );
    assert_eq!(refused, Err(ChainDefect::NoPath));
}
