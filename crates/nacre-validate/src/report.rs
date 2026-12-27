use std::time::SystemTime;

use nacre_core::{Indication, SignatureLevel, SubIndication, ValidationReport};
use nacre_pdf::ObjectId;

use crate::{CertificatePath, ChainDefect, RevocationDefect};

/// The integrity verdict on one signature field.
#[non_exhaustive]
#[derive(Debug)]
pub struct SignatureValidation {
    /// The field's dotted full name.
    pub field: String,
    /// The indication and sub-indication, and the level the signature's structure reaches,
    /// as DSS 6.5.1 reads it (ADR-0025): set for every listed signature, whatever its
    /// verdict.
    pub report: ValidationReport,
    /// The digest of the signed bytes matches the CMS `messageDigest`.
    pub digest_verified: bool,
    /// The CMS signature verifies with the signer certificate's key.
    pub signature_verified: bool,
    /// The first rule the signature broke, `None` when every check passed.
    pub defect: Option<Defect>,
    /// Each revision appended after the one the signed bytes end at, oldest first; empty
    /// when the signed bytes end at no revision.
    pub later_revisions: Vec<LaterRevision>,
    /// The certification path from the signer to a trust anchor that RFC 5280 judges
    /// valid at the best-signature-time, `None` when no path was found or the signature
    /// failed before its chain was built. `Some` with a [`Defect::Revocation`],
    /// [`Defect::OutOfRangeNotRevoked`], [`Defect::ClaimedTimeBeforeCertificate`],
    /// [`Defect::ClaimedTimeMissing`] or [`Defect::ClaimedTimeAfterCertificate`] means the
    /// path is valid but a check judged after it failed.
    pub chain: Option<CertificatePath>,
    /// The `genTime` of the earliest timestamp, a signature timestamp or a document
    /// timestamp after the signature, whose token verifies and whose authority's path and
    /// revocation pass at the control date; `None` when no timestamp gives that proof, the
    /// control date then standing for it. The level of [`SignatureValidation::report`] does
    /// not depend on it (ADR-0025).
    pub best_signature_time: Option<SystemTime>,
    /// The timestamps judged for this signature, oldest first in file order: its signature
    /// timestamps in attribute order, then each document timestamp after it, by revision.
    /// Empty when the signature has no timestamp, when no trust anchor was given for either
    /// role, or when the signature failed before its chain was judged. The earliest
    /// [`JudgedTimestamp::gen_time`] of the entries with no defect is
    /// [`SignatureValidation::best_signature_time`].
    pub timestamps: Vec<JudgedTimestamp>,
}

/// One timestamp the validator judged for a signature, and its verdict.
#[non_exhaustive]
#[derive(Debug)]
pub struct JudgedTimestamp {
    pub kind: TimestampKind,
    /// The token's `genTime`, `Some` once the token verifies over its imprint.
    pub gen_time: Option<SystemTime>,
    /// The timestamping authority's path, leaf first, `Some` once it was built, kept when a
    /// check judged after it refused the token.
    pub path: Option<CertificatePath>,
    /// The first rule the timestamp broke; `None` means it proves its `genTime`.
    pub defect: Option<TimestampDefect>,
    /// What revocation data declares of the authority's path, whatever the dates. It changes
    /// no verdict: [`JudgedTimestamp::defect`] is judged apart. It may be
    /// [`AuthorityRevocation::Revoked`] with [`JudgedTimestamp::path`] `None`, for an
    /// authority out of its validity at the control date.
    pub authority_revocation: AuthorityRevocation,
}

/// What authentic revocation data, issued by who may, declares of a timestamp authority's
/// path. The data read is the CRLs of the signature's CMS, of its timestamp tokens and of the
/// tokens of the document timestamps after it, the CRLs and OCSP responses of the `/DSS`, and
/// the answers of the [`RevocationSource`](nacre_core::RevocationSource) when one is given.
/// The CRLs of document timestamp tokens count here only, never in a verdict.
///
/// Data the validator cannot use counts as absent, whatever it says of the certificate: for
/// instance a CRL with a critical extension or without `nextUpdate`, an OCSP response with a critical extension under
/// [`ValidationPolicy::refuse_critical_ocsp_extensions`](crate::ValidationPolicy::refuse_critical_ocsp_extensions),
/// and any item past the first 256 of the document timestamp tokens, or past the first 256
/// of the rest. [`AuthorityRevocation::NotRevoked`] therefore speaks of the usable data only;
/// a caller that needs the authority's present status gives a source that asks its issuer.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthorityRevocation {
    /// Some usable data declares a certificate of the path below the anchor revoked or on
    /// hold, whatever its dates, even if later data lifted the hold.
    Revoked,
    /// Each certificate of the path below the anchor has usable data, and none says
    /// revoked. True also of an authority that is itself an anchor, which leaves no certificate to cover.
    NotRevoked,
    /// Anything else, a token that does not verify or an authority no anchor certifies
    /// included.
    NoData,
}

/// Where a judged timestamp sits.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimestampKind {
    /// A signature timestamp, an unsigned attribute over the signature value.
    Signature,
    /// A document timestamp (`/SubFilter /ETSI.RFC3161`) in a revision after the signature.
    Document,
}

/// Why a judged timestamp proves no time, in the order the checks run.
#[non_exhaustive]
#[derive(Debug)]
pub enum TimestampDefect {
    /// A document timestamp whose `/ByteRange` or `/Contents` fails the checks a
    /// signature's pass, or whose `/Contents` holds no DER ([`Defect::ContentsNotDer`]).
    SignedBytes(Defect),
    /// The token is unreadable or does not verify over its imprint.
    Token(nacre_tsp::Error),
    /// The authority's path was not built to a trust anchor at the control date.
    Chain(ChainDefect),
    /// The CA certificate at `depth` of the authority's path, below the anchor, has no
    /// `subjectKeyIdentifier` (ADR-0030).
    CaKeyIdentifierMissing { depth: usize },
    /// The authority's path fails revocation at the control date.
    Revocation(RevocationDefect),
    /// The `genTime` is after the control date.
    AfterControlDate,
}

/// One revision appended after a signature, and what it changes.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LaterRevision {
    /// The offset just past this revision's `%%EOF`.
    pub end: usize,
    /// Every object reachable from the catalog that the revision changes or adds, sorted,
    /// whatever the verdict.
    pub changed: Vec<ObjectId>,
    pub verdict: RevisionVerdict,
}

/// Whether a later revision is one a signed document may receive.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RevisionVerdict {
    /// Every change matches an allowed kind; an empty list means nothing visible changed.
    Allowed(Vec<AllowedChange>),
    /// `refused` lists, sorted, the changed objects no rule accepts.
    NotAllowed { refused: Vec<ObjectId> },
    /// The document as of this revision, or of the one before, cannot be read.
    Unreadable,
}

/// A kind of change a later revision may make.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AllowedChange {
    /// The document security store (`/DSS`) is added or extended.
    Dss,
    /// A document timestamp is added.
    DocumentTimestamp,
    /// A signature is added.
    Signature,
    /// Form fields are filled, as the DocMDP and FieldMDP permissions in force allow.
    FormFill,
}

/// The first rule a signature broke. Every structural defect gives `TOTAL_FAILED` /
/// `FORMAT_FAILURE`; a [`Defect::Cms`] gives the outcome of its CMS error, a
/// [`Defect::Chain`] that of its chain defect, a [`Defect::Revocation`] that of its
/// revocation defect; the defects judged after revocation are `INDETERMINATE`. A
/// defect a [`ValidationPolicy`](crate::ValidationPolicy) switch guards is not given with
/// that switch off: the revision defects, [`Defect::ByteRangeNotWholeFile`], the
/// sneaky-signature case of [`Defect::AddedByRevisionNotAllowed`], the signer's key usage
/// and validity among the [`Defect::Chain`] ones.
#[non_exhaustive]
#[derive(Debug)]
pub enum Defect {
    /// `/V` is neither absent, `null` nor a reference, or the object it names is no
    /// dictionary.
    NotASignatureDictionary,
    /// Under
    /// [`ValidationPolicy::refuse_unsupported_sub_filters`](crate::ValidationPolicy::refuse_unsupported_sub_filters),
    /// `/SubFilter` is missing, not a name, or neither `/ETSI.CAdES.detached` nor
    /// `/adbe.pkcs7.detached`. Off, no `/SubFilter` gives this defect.
    UnsupportedSubFilter,
    /// `/Contents` is absent, `null`, empty or not a string.
    ContentsMissing,
    /// `/ByteRange` is not an array of four non-negative integers.
    ByteRangeMalformed,
    /// The first signed range does not start at byte 0.
    ByteRangeNotFromStart,
    /// The second signed range starts before the first one ends.
    ByteRangeOverlap,
    /// The second signed range ends past the end of the file.
    ByteRangeOutsideFile,
    /// The bytes between the two ranges are not exactly the `/Contents` hex string.
    GapNotContents,
    /// The signed bytes do not end where a revision ends.
    ByteRangeNotWholeFile,
    /// A later revision, the one ending at `end`, is not allowed or cannot be read.
    RevisionNotAllowed { end: usize },
    /// The root `/Pages` `/Count` of the revision the signed bytes end at, `signed`, differs
    /// from that of the last revision, `last`: DSS 6.5.1's rule "Do signed and final
    /// revisions contain equal amount of pages?" (`PdfPageDifference`), a `/Count` other
    /// than a number read as 0. Applied under every policy, and judged before the CMS
    /// verdict, as DSS runs its format checks first.
    PageCountChanged { signed: i64, last: i64 },
    /// The signature field, as the last revision holds it, is missing from the revision the
    /// signed bytes end at, or its `/V`, `/Rect`, `/AP` or `/F` differs there beyond what
    /// DSS 6.5.1 tolerates: its rule "Is the signature dictionary consistent?"
    /// (`PdfSignatureDictionary`). Applied under every policy, and judged before the CMS
    /// verdict, as DSS runs its format checks first.
    SignatureDictionaryChanged,
    /// The revision that added this signature, the one ending at `end`, refuses it as a
    /// signature: on a certified document, one whose field shows a widget the certified
    /// state did not place at the same rectangle, or any signature under DocMDP 1.
    AddedByRevisionNotAllowed { end: usize },
    /// `/Contents` is not one DER `SEQUENCE` followed only by zero bytes.
    ContentsNotDer,
    /// The CMS `SignedData` is unreadable or does not verify.
    Cms(nacre_cms::Error),
    /// A path reaches a trust anchor but breaks a rule of RFC 5280; judged last, once the
    /// integrity and the later revisions passed. Its report is [`ChainDefect::report`].
    Chain(ChainDefect),
    /// The path is valid but a certificate of it is revoked at or before the
    /// best-signature-time, or has no usable revocation data; judged after the chain. Its
    /// report is [`RevocationDefect::report`].
    Revocation(RevocationDefect),
    /// Under a [`ValidationPolicy`](crate::ValidationPolicy) that judges revocation before
    /// validity, a certificate of the path, the one the [`ChainDefect::Expired`] or
    /// [`ChainDefect::NotYetValid`] it holds names, is out of its validity at the
    /// best-signature-time while its revocation data says it is not revoked:
    /// `INDETERMINATE` / `OUT_OF_BOUNDS_NOT_REVOKED`, the path kept.
    OutOfRangeNotRevoked(ChainDefect),
    /// The CA certificate at `depth` of the path, below the anchor, has no
    /// `subjectKeyIdentifier`: `INDETERMINATE` / `CERTIFICATE_CHAIN_GENERAL_FAILURE`, the
    /// path kept, as DSS 6.5.1 does. Judged under every policy, once the revocation and
    /// the validity of the path passed, before the claimed signing time.
    CaKeyIdentifierMissing { depth: usize },
    /// The signing time the signature dictionary claims (`/M`) is before the signer
    /// certificate's `notBefore`: `INDETERMINATE` / `SIG_CONSTRAINTS_FAILURE`, the path
    /// kept. Judged under every policy, once the chain and its revocation passed.
    ClaimedTimeBeforeCertificate,
    /// The signature dictionary has no `/M`, or one that is not a readable PDF date:
    /// `INDETERMINATE` / `SIG_CONSTRAINTS_FAILURE`, the path kept, as DSS does. Judged
    /// under every policy, once the chain and its revocation passed.
    ClaimedTimeMissing,
    /// The signing time the signature dictionary claims (`/M`) is after the signer
    /// certificate's `notAfter`: `INDETERMINATE` / `SIG_CONSTRAINTS_FAILURE`, the path
    /// kept, as DSS does. Judged under every policy, once the chain and its revocation
    /// passed.
    ClaimedTimeAfterCertificate,
}

impl SignatureValidation {
    /// A signature every check passed: `chain` is its valid path, whose revocation passed
    /// too, and the signature `TOTAL_PASSED`; `None` when no path reaches an anchor. The
    /// level is set afterwards ([`SignatureValidation::with_level`]).
    pub(crate) fn sound(
        field: String,
        later_revisions: Vec<LaterRevision>,
        chain: Option<CertificatePath>,
        best_signature_time: Option<SystemTime>,
    ) -> Self {
        let report = match chain {
            Some(_) => ValidationReport::passed(None),
            None => ValidationReport::indeterminate(SubIndication::NoCertificateChainFound, None),
        };
        Self {
            field,
            report,
            digest_verified: true,
            signature_verified: true,
            defect: None,
            later_revisions,
            chain,
            best_signature_time,
            timestamps: Vec::new(),
        }
    }

    /// A signature a later modification fails, `modified` being that defect: the verified
    /// flags keep what the integrity checks established, those of `integrity` when the CMS
    /// did not verify.
    pub(crate) fn modified(
        field: String,
        modified: Defect,
        integrity: Option<Defect>,
        later_revisions: Vec<LaterRevision>,
    ) -> Self {
        let (digest_verified, signature_verified) = match integrity {
            Some(defect) => {
                let failed = Self::defective(String::new(), defect, Vec::new());
                (failed.digest_verified, failed.signature_verified)
            }
            None => (true, true),
        };
        Self {
            digest_verified,
            signature_verified,
            ..Self::defective(field, modified, later_revisions)
        }
    }

    /// A signature whose valid `chain` failed a check judged after it: revocation, validity
    /// after revocation, or the claimed signing time.
    pub(crate) fn after_chain(
        field: String,
        defect: Defect,
        later_revisions: Vec<LaterRevision>,
        chain: CertificatePath,
        best_signature_time: Option<SystemTime>,
    ) -> Self {
        Self {
            chain: Some(chain),
            best_signature_time,
            ..Self::defective(field, defect, later_revisions)
        }
    }

    /// `self` with `level` as the level of its report, its indication and sub-indication
    /// unchanged.
    pub(crate) fn with_level(self, level: Option<SignatureLevel>) -> Self {
        let report = match (self.report.indication(), self.report.sub_indication()) {
            (Indication::TotalPassed, _) => ValidationReport::passed(level),
            (Indication::TotalFailed, Some(sub)) => ValidationReport::failed(sub, level),
            (Indication::Indeterminate, Some(sub)) => ValidationReport::indeterminate(sub, level),
            _ => self.report.clone(),
        };
        Self { report, ..self }
    }

    pub(crate) fn defective(
        field: String,
        defect: Defect,
        later_revisions: Vec<LaterRevision>,
    ) -> Self {
        let failed = || ValidationReport::failed(SubIndication::FormatFailure, None);
        // The revision rule is judged last, once the digest and the signature verified.
        let (report, digest_verified, signature_verified) = match &defect {
            Defect::Cms(error) => {
                let (report, digest_verified) = cms_outcome(error);
                (report, digest_verified, false)
            }
            Defect::RevisionNotAllowed { .. }
            | Defect::AddedByRevisionNotAllowed { .. }
            | Defect::PageCountChanged { .. }
            | Defect::SignatureDictionaryChanged => (failed(), true, true),
            Defect::Chain(chain) => (chain.report(), true, true),
            Defect::Revocation(revocation) => (revocation.report(), true, true),
            Defect::OutOfRangeNotRevoked(_) => (
                ValidationReport::indeterminate(SubIndication::OutOfBoundsNotRevoked, None),
                true,
                true,
            ),
            Defect::CaKeyIdentifierMissing { .. } => (
                ValidationReport::indeterminate(
                    SubIndication::CertificateChainGeneralFailure,
                    None,
                ),
                true,
                true,
            ),
            Defect::ClaimedTimeBeforeCertificate
            | Defect::ClaimedTimeMissing
            | Defect::ClaimedTimeAfterCertificate => (
                ValidationReport::indeterminate(SubIndication::SigConstraintsFailure, None),
                true,
                true,
            ),
            _ => (failed(), false, false),
        };
        Self {
            field,
            report,
            digest_verified,
            signature_verified,
            defect: Some(defect),
            later_revisions,
            chain: None,
            best_signature_time: None,
            timestamps: Vec::new(),
        }
    }
}

/// The report a CMS verification error gives, and whether the digest was verified before
/// it: `nacre-cms` checks the message digest just before the signature, so only
/// `SignatureInvalid` comes after a verified digest.
fn cms_outcome(error: &nacre_cms::Error) -> (ValidationReport, bool) {
    use nacre_cms::Error as E;
    match error {
        E::MessageDigestMismatch | E::DigestLength { .. } => (
            ValidationReport::failed(SubIndication::HashFailure, None),
            false,
        ),
        E::SignatureInvalid => (
            ValidationReport::failed(SubIndication::SigCryptoFailure, None),
            true,
        ),
        E::AlgorithmMismatch => (
            ValidationReport::failed(SubIndication::SigCryptoFailure, None),
            false,
        ),
        E::SignerCertificateNotFound | E::SigningCertificateMismatch => (
            ValidationReport::indeterminate(SubIndication::NoSigningCertificateFound, None),
            false,
        ),
        E::UnsupportedAlgorithm(_) => (
            ValidationReport::indeterminate(SubIndication::CryptoConstraintsFailureNoPoe, None),
            false,
        ),
        _ => (
            ValidationReport::failed(SubIndication::FormatFailure, None),
            false,
        ),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use der::oid::ObjectIdentifier;
    use nacre_cms::Error as E;
    use nacre_core::Indication::{self, *};
    use nacre_core::SubIndication::*;

    #[test]
    fn every_cms_error_has_its_outcome() {
        let oid = ObjectIdentifier::new_unwrap("1.2.3");
        let der = || der::Error::from(der::ErrorKind::Failed);
        let rows: Vec<(E, Indication, SubIndication, bool)> = vec![
            (E::MessageDigestMismatch, TotalFailed, HashFailure, false),
            (
                E::DigestLength {
                    expected: 32,
                    actual: 20,
                },
                TotalFailed,
                HashFailure,
                false,
            ),
            (E::SignatureInvalid, TotalFailed, SigCryptoFailure, true),
            (E::AlgorithmMismatch, TotalFailed, SigCryptoFailure, false),
            (
                E::SignerCertificateNotFound,
                Indeterminate,
                NoSigningCertificateFound,
                false,
            ),
            (
                E::SigningCertificateMismatch,
                Indeterminate,
                NoSigningCertificateFound,
                false,
            ),
            (
                E::UnsupportedAlgorithm(oid),
                Indeterminate,
                CryptoConstraintsFailureNoPoe,
                false,
            ),
            (E::Der(der()), TotalFailed, FormatFailure, false),
            (E::NotSignedData, TotalFailed, FormatFailure, false),
            (E::SignerCount(2), TotalFailed, FormatFailure, false),
            (
                E::MissingSignedAttributes,
                TotalFailed,
                FormatFailure,
                false,
            ),
            (E::MissingAttribute(oid), TotalFailed, FormatFailure, false),
            (
                E::DuplicateAttribute(oid),
                TotalFailed,
                FormatFailure,
                false,
            ),
            (
                E::AttributeValueCount(oid),
                TotalFailed,
                FormatFailure,
                false,
            ),
            (
                E::ForbiddenAttribute(oid),
                TotalFailed,
                FormatFailure,
                false,
            ),
            (E::ContentTypeMismatch, TotalFailed, FormatFailure, false),
            (E::ContentMissing, TotalFailed, FormatFailure, false),
            (E::ContentAmbiguous, TotalFailed, FormatFailure, false),
            (E::Certificate(der()), TotalFailed, FormatFailure, false),
            (
                E::Signer(nacre_core::Error::Signer("x".into())),
                TotalFailed,
                FormatFailure,
                false,
            ),
        ];
        assert_eq!(rows.len(), 20);
        for (error, indication, sub, digest_verified) in rows {
            let name = format!("{error:?}");
            let v = SignatureValidation::defective("f".into(), Defect::Cms(error), Vec::new());
            assert_eq!(v.report.indication(), indication, "{name}");
            assert_eq!(v.report.sub_indication(), Some(sub), "{name}");
            assert_eq!(v.digest_verified, digest_verified, "{name}");
            assert!(!v.signature_verified, "{name}");
        }
    }
}
