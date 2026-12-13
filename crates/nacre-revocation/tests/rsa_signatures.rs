#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

//! RSA signatures written by OpenSSL (`corpus/ocsp-rsa/`), all by one RSA CA: an OCSP
//! response and a CRL signed `sha384WithRSAEncryption` verify, and the same response signed
//! `sha1WithRSAEncryption` is refused (s51, ADR-0032). OpenSSL stamps `thisUpdate` with the
//! generation time, so the judgement date is read from each response.

use der::oid::ObjectIdentifier;
use nacre_revocation::{Crl, CrlStatus, Error, OcspResponse, OcspStatus};

const CA: &[u8] = include_bytes!("corpus/ocsp-rsa/ca.der");
const LEAF: &[u8] = include_bytes!("corpus/ocsp-rsa/leaf.der");
const SHA1_WITH_RSA_ENCRYPTION: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.5");

fn ocsp_status(response: &[u8]) -> Result<OcspStatus, Error> {
    let response = OcspResponse::from_der(response).unwrap();
    let at = response.this_update().unwrap();
    response.status(LEAF, CA, at)
}

#[test]
fn sha384_is_verified_and_sha1_is_refused() {
    let good = ocsp_status(include_bytes!("corpus/ocsp-rsa/good-sha384.der"));
    assert_eq!(good.unwrap(), OcspStatus::Good);

    let crl = Crl::from_der(include_bytes!("corpus/ocsp-rsa/ca-sha384.crl")).unwrap();
    assert_eq!(
        crl.status(LEAF, CA, crl.this_update()).unwrap(),
        CrlStatus::NotRevoked
    );

    let refused = ocsp_status(include_bytes!("corpus/ocsp-rsa/good-sha1.der"));
    assert!(
        matches!(
            refused,
            Err(Error::UnsupportedAlgorithm(oid)) if oid == SHA1_WITH_RSA_ENCRYPTION
        ),
        "{refused:?}"
    );
}
