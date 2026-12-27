use std::collections::HashSet;
use std::time::SystemTime;

use der::asn1::ObjectIdentifier;
use der::{Decode, Encode, Header, Reader, SliceReader, Tag};
use nacre_cms::SignedData;
use nacre_core::{DigestAlgorithm, RevocationData, RevocationSource};
use nacre_pdf::{Dictionary, Document, Object, ReadOptions};
use sha2::{Digest, Sha256};

use x509_cert::Certificate;
use x509_cert::ext::pkix::SubjectKeyIdentifier;

use crate::chain::{Purpose, Rules, build_path, in_validity, repeats_extension};
use crate::date::pdf_date;
use crate::level::{DocumentTimestamp, Structure};
use crate::modifications::changed_since;
use crate::revisions::{Qualified, qualify};
use crate::revocation::{FRESHNESS_TOLERANCE, RevocationPool, declared, judge_path};
use crate::{
    AnchorSets, AuthorityRevocation, CertificatePath, ChainDefect, Defect, Error, JudgedTimestamp,
    LaterRevision, RevisionVerdict, SignatureValidation, TimestampDefect, TimestampKind,
    TrustAnchors, ValidationPolicy,
};

/// Bounds the hashing one call may do to 64 times the largest accepted input (50 MB).
const MAX_SIGNATURES: usize = 64;

const SUB_FILTERS: [&[u8]; 2] = [b"ETSI.CAdES.detached", b"adbe.pkcs7.detached"];

/// `id-aa-signatureTimeStampToken` (RFC 3161 Appendix A).
pub(crate) const SIGNATURE_TIME_STAMP_TOKEN: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.2.14");

/// Signature timestamps of one signature that are judged; later ones are ignored.
pub(crate) const MAX_TIMESTAMPS: usize = 16;

/// Validates the integrity of every signature of `pdf`, in field order, and qualifies each
/// revision appended after it, trusting no certificate.
///
/// An empty signature field is left out, and a document timestamp (`/SubFilter
/// /ETSI.RFC3161`) is not listed as a signature; a field whose `/V` is neither a reference nor names a dictionary is listed with
/// [`Defect::NotASignatureDictionary`]. A signature whose bytes and CMS verify, and whose
/// later revisions are all allowed, ends `INDETERMINATE` / `NO_CERTIFICATE_CHAIN_FOUND`,
/// since no path can reach an anchor; any defect ends `TOTAL_FAILED` or `INDETERMINATE`
/// with its sub-indication, named in [`SignatureValidation::defect`]. Every report carries
/// the level the signature's structure reaches, whatever its verdict (ADR-0025, see the
/// crate documentation). [`validate_with_anchors`] judges the chain.
///
/// An unreadable PDF, one holding more than 64 signatures, or more than 64 revisions after
/// its oldest signed one, is an [`Error`]. Every rule of [`ValidationPolicy::strict`]
/// applies.
pub fn validate(pdf: &[u8]) -> Result<Vec<SignatureValidation>, Error> {
    // With no anchor no path exists, so the control date is never read.
    validate_with_anchors(pdf, &TrustAnchors::default(), SystemTime::UNIX_EPOCH)
}

/// [`validate_with_revocation`] with no [`RevocationSource`]: only the revocation data the
/// document carries is read.
pub fn validate_with_anchors(
    pdf: &[u8],
    anchors: &TrustAnchors,
    at: SystemTime,
) -> Result<Vec<SignatureValidation>, Error> {
    validate_with_revocation(pdf, anchors, at, None)
}

/// Validates as [`validate`] does, then, for each signature that passed every other check,
/// judges its certificate chain and its revocation up to `anchors`, the control date being
/// `at`.
///
/// The best-signature-time is the `genTime` of the earliest timestamp whose token verifies,
/// whose authority's path (leaf `id-kp-timeStamping`) reaches `anchors` valid at `at`, and
/// whose revocation passes at `at`; with no such timestamp, or one dated after `at`, it is
/// `at`. It is returned in [`SignatureValidation::best_signature_time`], and every timestamp
/// judged, with its `genTime`, its authority's path and its verdict, in
/// [`SignatureValidation::timestamps`]. A signature
/// timestamp counts over the signature value; a document timestamp in a revision after the
/// signature counts over its own signed bytes, which must pass the checks a signature's
/// do. At most 16 of each are judged, each against a SHA-256 imprint only: a token whose
/// imprint uses another algorithm gives no proof of time.
///
/// The signer's path is built and judged (RFC 5280) at the best-signature-time from the
/// certificates of the CMS and of the document's `/DSS` (`/Certs`, unfiltered streams
/// only). Then each certificate of it below the anchor is judged against the CRLs of the
/// CMS and of the signature timestamp tokens, the `/DSS` `/CRLs` and `/OCSPs`, and the one
/// answer of `source` when given: of the data that verifies and was issued within the certificate's
/// validity, from its `notBefore` to its `notAfter`, the latest decides. Data issued after
/// the `notAfter` is dropped under every policy, as DSS 6.5.1 does: a signer expired since,
/// even one valid at the time a timestamp proves, then has no usable data. Under
/// `require_fresh_revocation`, a "not revoked" counts only when issued within 24 hours
/// before `at` (the CRL's `thisUpdate`, the response's `producedAt`), for the path of
/// each timestamp authority and, with no best-signature-time, for the signer's, so an old
/// "not revoked" in the `/DSS` cannot pass a key revoked since: a deliberate departure
/// from DSS, which ignores freshness everywhere. An older proof of revocation dated at or
/// before the best-signature-time still counts, unless its reason is `certificateHold`. A revocation
/// at or before the best-signature-time gives [`Defect::Revocation`], `INDETERMINATE` /
/// `REVOKED_NO_POE` (`REVOKED_CA_NO_POE` for a CA), or `TRY_LATER` when it is a
/// `certificateHold`, as DSS does, and a certificate with no usable data gives
/// `INDETERMINATE` / `CERTIFICATE_CHAIN_GENERAL_FAILURE`; all keep the path in
/// [`SignatureValidation::chain`]. A path whose revocation passes gives `TOTAL_PASSED`,
/// unless the signing time the signature dictionary claims (`/M`) is missing
/// or unreadable ([`Defect::ClaimedTimeMissing`]), before the signer's `notBefore`
/// ([`Defect::ClaimedTimeBeforeCertificate`]) or after its `notAfter`
/// ([`Defect::ClaimedTimeAfterCertificate`]): `INDETERMINATE` / `SIG_CONSTRAINTS_FAILURE`,
/// the path kept, under every policy, as DSS does.
///
/// No path gives `INDETERMINATE` / `NO_CERTIFICATE_CHAIN_FOUND` with no defect; a path with
/// a defect gives [`Defect::Chain`] and its report.
///
/// `source` is reached only for certificates of a path an anchor certifies, and its
/// failures count as no answer. It is asked about every certificate below the anchor of a
/// timestamp authority's path, even one out of its validity at `at`, for
/// [`JudgedTimestamp::authority_revocation`], which changes no verdict. Nothing else
/// here opens a connection or reads the clock.
///
/// Every rule of [`ValidationPolicy::strict`] applies; [`validate_with_policy`] chooses.
pub fn validate_with_revocation(
    pdf: &[u8],
    anchors: &TrustAnchors,
    at: SystemTime,
    source: Option<&dyn RevocationSource>,
) -> Result<Vec<SignatureValidation>, Error> {
    validate_with_policy(pdf, anchors, at, source, &ValidationPolicy::strict())
}

/// Validates as [`validate_with_revocation`] does, applying only the rules `policy` keeps
/// on. `anchors` serves both roles, signers and timestamp authorities;
/// [`validate_with_anchor_sets`] takes one set for each.
/// [`ValidationPolicy::strict`] is what the entry points without a policy apply;
/// [`ValidationPolicy::dss`] gives the verdict DSS 6.5.1 gives and reopens the attacks its
/// documentation names.
///
/// With [`ValidationPolicy::refuse_trailing_data`] off, a file with data after its last
/// `startxref … %%EOF` is judged as it stands before that data. With
/// [`ValidationPolicy::list_unusable_signatures`] off, a field whose `/V`, `/Contents` or
/// `/ByteRange` cannot be used is left out of the result. With
/// [`ValidationPolicy::refuse_unsupported_sub_filters`] off, a signature under any other
/// `/SubFilter`, missing or not a name included, is verified as a detached CMS. With
/// [`ValidationPolicy::refuse_misplaced_xref`] off, a cross-reference offset landing on
/// whitespace before its section is read past that whitespace. With
/// [`ValidationPolicy::ignore_expired_certs_on_crl`] off, a CRL or an OCSP response issued
/// after a certificate's `notAfter` counts for it when its `expiredCertsOnCRL` or its
/// `archiveCutoff` is at or before that `notAfter`. With
/// [`ValidationPolicy::judge_issuer_of_revoked_data`] off, a certificate whose deciding
/// revocation data says "revoked" escapes the issuer rule below (ADR-0030). With
/// [`ValidationPolicy::judge_anchor_delegated_responder`] off, a delegated OCSP responder of
/// the anchor escapes it too, and with
/// [`ValidationPolicy::refuse_critical_ocsp_extensions`] off, an OCSP response is read
/// whatever its critical extensions (ADR-0031). With
/// [`ValidationPolicy::judge_malformed_extensions`] off, a certificate of a verified
/// signature's CMS or of one of its signature timestamp tokens that repeats an extension
/// is an [`Error::MalformedCertificate`]; the `/DSS` certificates are not scanned.
///
/// Under every policy, revocation data whose issuing CA, below the anchor, or whose
/// delegated OCSP responder is out of its validity at `at` gives
/// [`RevocationDefect::IssuerOutOfBounds`], the anchor's delegate aside when
/// [`ValidationPolicy::judge_anchor_delegated_responder`] is off, and a CA below the anchor without
/// `subjectKeyIdentifier` gives [`Defect::CaKeyIdentifierMissing`] on the signer's path and
/// takes any proof of time from a timestamp token on its authority's path (ADR-0030).
///
/// [`RevocationDefect::IssuerOutOfBounds`]: crate::RevocationDefect::IssuerOutOfBounds
pub fn validate_with_policy(
    pdf: &[u8],
    anchors: &TrustAnchors,
    at: SystemTime,
    source: Option<&dyn RevocationSource>,
    policy: &ValidationPolicy,
) -> Result<Vec<SignatureValidation>, Error> {
    validate_with(pdf, anchors, at, source, policy, MAX_SIGNATURES)
}

/// Validates as [`validate_with_policy`] does, each role judged against its own anchors: the
/// signer's path ends in [`AnchorSets::signers`], the path of every timestamp authority, of a
/// signature or document timestamp alike, in [`AnchorSets::timestamp_authorities`]. Neither
/// set serves the other role; only the level, which is structural (ADR-0025), reads both.
///
/// A signer the first set does not certify ends `INDETERMINATE` /
/// `NO_CERTIFICATE_CHAIN_FOUND`, its timestamps still judged. An authority the second set
/// does not certify proves no time: its timestamp is listed with
/// [`ChainDefect::NoPath`]. With both sets empty no timestamp is listed, as
/// [`validate_with_policy`] does with no anchor.
///
/// As with every entry point, `source` is also asked about an authority out of its validity
/// at `at`, for [`JudgedTimestamp::authority_revocation`], which changes no verdict.
pub fn validate_with_anchor_sets(
    pdf: &[u8],
    anchors: &AnchorSets,
    at: SystemTime,
    source: Option<&dyn RevocationSource>,
    policy: &ValidationPolicy,
) -> Result<Vec<SignatureValidation>, Error> {
    let roles = Roles {
        signers: &anchors.signers,
        timestamp_authorities: &anchors.timestamp_authorities,
        all: &anchors.union(),
    };
    validate_with(pdf, roles, at, source, policy, MAX_SIGNATURES)
}

/// The anchors each judgement reads.
#[derive(Clone, Copy)]
struct Roles<'a> {
    signers: &'a TrustAnchors,
    timestamp_authorities: &'a TrustAnchors,
    /// Both, for the level alone, which is structural (ADR-0025).
    all: &'a TrustAnchors,
}

impl<'a> From<&'a TrustAnchors> for Roles<'a> {
    fn from(anchors: &'a TrustAnchors) -> Self {
        Self {
            signers: anchors,
            timestamp_authorities: anchors,
            all: anchors,
        }
    }
}

fn validate_with<'a>(
    pdf: &[u8],
    roles: impl Into<Roles<'a>>,
    at: SystemTime,
    source: Option<&dyn RevocationSource>,
    policy: &ValidationPolicy,
    max_signatures: usize,
) -> Result<Vec<SignatureValidation>, Error> {
    let roles = roles.into();
    let mut options = ReadOptions::default();
    options.misplaced_xref = !policy.refuse_misplaced_xref;
    let (pdf, doc) = match Document::parse_with_options(pdf, &options) {
        Err(nacre_pdf::Error::TrailingData { offset }) if !policy.refuse_trailing_data => {
            let prefix = pdf
                .get(..offset)
                .ok_or(nacre_pdf::Error::TrailingData { offset })?;
            (prefix, Document::parse_with_options(prefix, &options)?)
        }
        parsed => (pdf, parsed?),
    };
    let mut signatures = Vec::new();
    for field in doc.signature_fields() {
        if field.value_unreadable {
            signatures.push((field.name.clone(), None, None));
            continue;
        }
        let Some(value) = field.value else {
            continue;
        };
        let dict = match doc.object(value) {
            Ok(Object::Dictionary(dict)) => Some(dict),
            _ => None,
        };
        if dict.as_ref().is_some_and(is_document_timestamp) {
            continue;
        }
        signatures.push((field.name.clone(), Some(value), dict));
    }
    if signatures.len() > max_signatures {
        return Err(Error::TooManySignatures {
            count: signatures.len(),
            max: max_signatures,
        });
    }

    let revision_of = |end: usize| doc.revisions().iter().position(|r| r.end == end);
    let checked: Vec<_> = signatures
        .into_iter()
        .map(|(field, value, dict)| {
            let (end, result) = check(&doc, pdf, dict.clone(), policy);
            ((field, dict, end), value, end.and_then(revision_of), result)
        })
        .filter(|(_, _, _, result)| policy.list_unusable_signatures || !unusable(result))
        .collect();
    if !policy.judge_malformed_extensions
        && checked.iter().any(|(_, _, _, result)| {
            result.as_ref().is_ok_and(|signed| {
                let stamped: Vec<Vec<u8>> = signed
                    .timestamps
                    .iter()
                    .filter_map(|token| SignedData::from_der(token).ok())
                    .flat_map(|data| data.certificates)
                    .collect();
                signed
                    .certificates
                    .iter()
                    .chain([&signed.signer])
                    .chain(&stamped)
                    .filter_map(|der| Certificate::from_der(der).ok())
                    .any(|certificate| repeats_extension(&certificate))
            })
        })
    {
        return Err(Error::MalformedCertificate);
    }
    let first = checked.iter().filter_map(|(_, _, at, _)| *at).min();
    let later = match first {
        Some(first) => qualify(pdf, &doc, first, policy.refuse_sneaky_signatures, &options)?,
        None => Vec::new(),
    };
    let dss = Dss::read(&doc, pdf);
    let structure = Structure::read(&doc, pdf, &options, roles.all);
    // Read once for every signature, and only when one is followed by a later revision.
    let last_objects = checked
        .iter()
        .any(|((_, _, end), _, _, _)| end.is_some_and(|end| end < pdf.len()))
        .then(|| doc.reachable().ok())
        .flatten();

    Ok(checked
        .into_iter()
        .map(|((field, dict, end), value, revision, result)| {
            let level = structure.level(&doc, dict.as_ref());
            let (own, mine): (Option<&Qualified>, Vec<LaterRevision>) = match (revision, first) {
                (Some(at), Some(first)) => (
                    (at - first).checked_sub(1).and_then(|i| later.get(i)),
                    later
                        .iter()
                        .skip(at - first)
                        .map(|q| q.revision.clone())
                        .collect(),
                ),
                _ => (None, Vec::new()),
            };
            // A signature its own revision refuses as a signature (SSA, DocMDP 1) would
            // otherwise read as sound, nothing being appended after it. One added beside a
            // change refused for another reason is judged on its own signed bytes.
            let added_by = own
                .zip(value)
                .filter(|(q, value)| {
                    (policy.refuse_later_revisions && q.refused_signatures.contains(value))
                        || (policy.refuse_sneaky_signatures && q.sneaky_signatures.contains(value))
                })
                .map(|(q, _)| q)
                .map(|q| q.revision.end);
            let refused = mine
                .iter()
                .filter(|_| policy.refuse_later_revisions)
                .find(|r| !matches!(r.verdict, RevisionVerdict::Allowed(_)))
                .map(|r| r.end);
            // DSS runs its format checks before crypto and chain.
            let modified = end.zip(value).and_then(|(end, value)| {
                changed_since(
                    &doc,
                    last_objects.as_ref(),
                    pdf,
                    end,
                    &field,
                    value,
                    &options,
                )
            });
            let validation = match (modified, result, added_by, refused) {
                (Some(defect), result, _, _) => {
                    SignatureValidation::modified(field, defect, result.err(), mine)
                }
                (None, Err(defect), _, _) => SignatureValidation::defective(field, defect, mine),
                (None, Ok(_), Some(end), _) => SignatureValidation::defective(
                    field,
                    Defect::AddedByRevisionNotAllowed { end },
                    mine,
                ),
                (None, Ok(_), None, Some(end)) => {
                    SignatureValidation::defective(field, Defect::RevisionNotAllowed { end }, mine)
                }
                (None, Ok(signed), None, None) => {
                    let later: Vec<&DocumentTimestamp> = structure
                        .timestamps
                        .iter()
                        .filter(|timestamp| end.is_some_and(|end| timestamp.end > end))
                        .collect();
                    let context = Context {
                        roles,
                        at,
                        source,
                        dss: &dss,
                        policy,
                        doc: &doc,
                        pdf,
                    };
                    context.judge(field, mine, &signed, &later)
                }
            };
            validation.with_level(level)
        })
        .collect())
}

/// A signature timestamp token, with the certificates and CRLs its `SignedData` carries.
struct Token<'a> {
    der: &'a [u8],
    certificates: Vec<Vec<u8>>,
    crls: Vec<Vec<u8>>,
}

/// A document timestamp whose signed bytes passed: its token, their SHA-256, and the
/// certificates and CRLs the token's `SignedData` carries.
struct DocumentToken {
    der: Vec<u8>,
    imprint: Vec<u8>,
    certificates: Vec<Vec<u8>>,
    crls: Vec<Vec<u8>>,
}

/// What a sound signature's chain, timestamps and revocation are judged with.
struct Context<'a> {
    roles: Roles<'a>,
    at: SystemTime,
    source: Option<&'a dyn RevocationSource>,
    dss: &'a Dss,
    policy: &'a ValidationPolicy,
    doc: &'a Document<'a>,
    pdf: &'a [u8],
}

impl Context<'_> {
    /// Judges `signed`, whose document timestamps after it are `later`.
    fn judge(
        &self,
        field: String,
        mine: Vec<LaterRevision>,
        signed: &Signed,
        later: &[&DocumentTimestamp],
    ) -> SignatureValidation {
        if self.roles.signers.is_empty() && self.roles.timestamp_authorities.is_empty() {
            return SignatureValidation::sound(field, mine, None, None);
        }
        let tokens: Vec<Token<'_>> = signed
            .timestamps
            .iter()
            .map(|der| {
                let (certificates, crls) = SignedData::from_der(der)
                    .map(|data| (data.certificates, data.crls))
                    .unwrap_or_default();
                Token {
                    der,
                    certificates,
                    crls,
                }
            })
            .collect();
        // The signature's own data first, so whatever `/DSS` appends cannot push it out of
        // the capped pool.
        let revocation: Vec<RevocationData> = signed
            .crls
            .iter()
            .chain(tokens.iter().flat_map(|token| &token.crls))
            .chain(&self.dss.crls)
            .cloned()
            .map(RevocationData::Crl)
            .chain(self.dss.ocsps.iter().cloned().map(RevocationData::Ocsp))
            .collect();
        let pool =
            RevocationPool::from_der(&revocation, self.policy.refuse_critical_ocsp_extensions);
        let archived: Vec<Result<DocumentToken, Defect>> = later
            .iter()
            .map(|timestamp| self.document_token(timestamp))
            .collect();
        // Kept out of `pool`, which decides verdicts: these CRLs feed the state alone.
        let archived_crls: Vec<RevocationData> = archived
            .iter()
            .flatten()
            .flat_map(|token| &token.crls)
            .cloned()
            .map(RevocationData::Crl)
            .collect();
        let state_only =
            RevocationPool::from_der(&archived_crls, self.policy.refuse_critical_ocsp_extensions);

        let stamped = tokens.iter().map(|token| {
            let certificates: Vec<&[u8]> = token
                .certificates
                .iter()
                .chain(&signed.certificates)
                .chain(&self.dss.certificates)
                .map(Vec::as_slice)
                .collect();
            self.proven_time(
                TimestampKind::Signature,
                token.der,
                &certificates,
                &signed.imprint,
                &pool,
                &state_only,
            )
        });
        let archived = archived
            .into_iter()
            .map(|token| self.document_time(token, signed, &pool, &state_only));
        let timestamps: Vec<JudgedTimestamp> = stamped.chain(archived).collect();
        let best_signature_time = timestamps
            .iter()
            .filter(|entry| entry.defect.is_none())
            .filter_map(|entry| entry.gen_time)
            .min();
        let time = best_signature_time.unwrap_or(self.at);
        // With no proof of existence, data issued long before the control date could
        // predate a revocation the signer's key already suffered.
        let issued_from = best_signature_time
            .is_none()
            .then(|| self.fresh_from())
            .flatten();

        let certificates: Vec<&[u8]> = signed
            .certificates
            .iter()
            .chain(&self.dss.certificates)
            .map(Vec::as_slice)
            .collect();
        match build_path(
            &signed.signer,
            &certificates,
            self.roles.signers,
            time,
            Purpose::Signing,
            Rules {
                signer_key_usage: self.policy.judge_signer_key_usage,
                validity: self.policy.judge_validity_before_revocation,
            },
        ) {
            Ok(path) => {
                let defect = judge_path(
                    &path,
                    &pool,
                    self.source,
                    time,
                    issued_from,
                    Some(self.at),
                    self.policy,
                )
                .map_err(Defect::Revocation)
                .and_then(|()| self.after_revocation(&path, signed, time));
                let judged = match defect {
                    Ok(()) => {
                        SignatureValidation::sound(field, mine, Some(path), best_signature_time)
                    }
                    Err(defect) => SignatureValidation::after_chain(
                        field,
                        defect,
                        mine,
                        path,
                        best_signature_time,
                    ),
                };
                SignatureValidation {
                    timestamps,
                    ..judged
                }
            }
            Err(ChainDefect::NoPath) => SignatureValidation {
                timestamps,
                ..SignatureValidation::sound(field, mine, None, best_signature_time)
            },
            Err(defect) => SignatureValidation {
                best_signature_time,
                timestamps,
                ..SignatureValidation::defective(field, Defect::Chain(defect), mine)
            },
        }
    }

    /// What is judged once `path`'s revocation passed at `time`: the validity of each
    /// certificate below the anchor when the walk left it out, then the
    /// `subjectKeyIdentifier` of each CA below the anchor, then the claimed signing time,
    /// which must be readable and within the signer's validity.
    fn after_revocation(
        &self,
        path: &CertificatePath,
        signed: &Signed,
        time: SystemTime,
    ) -> Result<(), Defect> {
        let below_anchor = path
            .certificates
            .split_last()
            .map_or(&[][..], |(_, below)| below);
        let certificates: Vec<Certificate> = below_anchor
            .iter()
            .filter_map(|der| Certificate::from_der(der).ok())
            .collect();
        if !self.policy.judge_validity_before_revocation {
            for (depth, certificate) in certificates.iter().enumerate() {
                in_validity(certificate, time, depth).map_err(Defect::OutOfRangeNotRevoked)?;
            }
        }
        if let Some(depth) = ca_without_key_identifier(path) {
            return Err(Defect::CaKeyIdentifierMissing { depth });
        }
        let Some(signer) = certificates.first() else {
            return Ok(());
        };
        let validity = signer.tbs_certificate().validity();
        match signed.claimed_time {
            None => Err(Defect::ClaimedTimeMissing),
            Some(claimed) if claimed < validity.not_before.to_system_time() => {
                Err(Defect::ClaimedTimeBeforeCertificate)
            }
            Some(claimed) if claimed > validity.not_after.to_system_time() => {
                Err(Defect::ClaimedTimeAfterCertificate)
            }
            Some(_) => Ok(()),
        }
    }

    /// The token of the document timestamp `timestamp`, once its signed bytes pass the
    /// checks of a signature's, `/SubFilter /ETSI.RFC3161` allowed.
    fn document_token(&self, timestamp: &DocumentTimestamp) -> Result<DocumentToken, Defect> {
        let (end, contents, [b, c]) = signed_bytes(
            self.doc,
            self.pdf,
            Some(timestamp.dict.clone()),
            self.policy,
            &[b"ETSI.RFC3161"],
        )?;
        let (Some(token), Some(first), Some(second)) = (
            der_prefix(&contents),
            self.pdf.get(..b),
            self.pdf.get(c..end),
        ) else {
            return Err(Defect::ContentsNotDer);
        };
        let mut hasher = Sha256::new();
        hasher.update(first);
        hasher.update(second);
        let (certificates, crls) = SignedData::from_der(token)
            .map(|data| (data.certificates, data.crls))
            .unwrap_or_default();
        Ok(DocumentToken {
            der: token.to_vec(),
            imprint: hasher.finalize().to_vec(),
            certificates,
            crls,
        })
    }

    /// A document timestamp judged for `signed`: it proves its `genTime` when its signed
    /// bytes passed and its token proves a time over their SHA-256
    /// ([`Context::proven_time`]), its authority's path built from the certificates of the
    /// token, of `signed` and of the `/DSS`.
    fn document_time(
        &self,
        token: Result<DocumentToken, Defect>,
        signed: &Signed,
        pool: &RevocationPool,
        state_only: &RevocationPool,
    ) -> JudgedTimestamp {
        let token = match token {
            Ok(token) => token,
            Err(defect) => {
                return JudgedTimestamp {
                    kind: TimestampKind::Document,
                    gen_time: None,
                    path: None,
                    defect: Some(TimestampDefect::SignedBytes(defect)),
                    authority_revocation: AuthorityRevocation::NoData,
                };
            }
        };
        let certificates: Vec<&[u8]> = token
            .certificates
            .iter()
            .chain(&signed.certificates)
            .chain(&self.dss.certificates)
            .map(Vec::as_slice)
            .collect();
        self.proven_time(
            TimestampKind::Document,
            &token.der,
            &certificates,
            &token.imprint,
            pool,
            state_only,
        )
    }

    /// The start of the window in which a "not revoked" counts, under
    /// `require_fresh_revocation`: 24 hours before the control date.
    fn fresh_from(&self) -> Option<SystemTime> {
        self.policy
            .require_fresh_revocation
            .then(|| self.at.checked_sub(FRESHNESS_TOLERANCE).unwrap_or(self.at))
    }

    /// The timestamp token `token` of `kind` judged: it proves its `genTime` over `imprint`
    /// when it verifies,
    /// its authority's path, built from `certificates`, reaches an anchor at the control
    /// date, holds no CA below the anchor without `subjectKeyIdentifier`, as DSS 6.5.1
    /// requires (ADR-0030), and passes revocation there, and it is not after the control
    /// date. Under `require_fresh_revocation`, the authority's path counts only a "not
    /// revoked" issued within 24 hours before the control date: its data has no proof of
    /// existence. The authority's revocation state is read last, from `state_only`
    /// too, and decides nothing.
    fn proven_time(
        &self,
        kind: TimestampKind,
        token: &[u8],
        certificates: &[&[u8]],
        imprint: &[u8],
        pool: &RevocationPool,
        state_only: &RevocationPool,
    ) -> JudgedTimestamp {
        let entry = |gen_time, path, defect, authority_revocation| JudgedTimestamp {
            kind,
            gen_time,
            path,
            defect,
            authority_revocation,
        };
        let no_data = AuthorityRevocation::NoData;
        let verified = match nacre_tsp::verify_token(token, DigestAlgorithm::Sha256, imprint) {
            Ok(verified) => verified,
            Err(error) => return entry(None, None, Some(TimestampDefect::Token(error)), no_data),
        };
        let time = x509_cert::time::Time::from(verified.gen_time()).to_system_time();
        let build = |rules| {
            build_path(
                verified.tsa_certificate(),
                certificates,
                self.roles.timestamp_authorities,
                self.at,
                Purpose::Timestamping,
                rules,
            )
        };
        let path = match build(Rules::STRICT) {
            Ok(path) => path,
            Err(defect) => {
                // A revocation stays declared once the authority expired: its path is then
                // built again with no validity judged, for this state alone.
                let state = if defect == ChainDefect::NoPath {
                    no_data
                } else {
                    build(Rules {
                        validity: false,
                        ..Rules::STRICT
                    })
                    .map_or(no_data, |path| {
                        declared(&path, pool, state_only, self.source)
                    })
                };
                return entry(
                    Some(time),
                    None,
                    Some(TimestampDefect::Chain(defect)),
                    state,
                );
            }
        };
        let defect = if let Some(depth) = ca_without_key_identifier(&path) {
            Some(TimestampDefect::CaKeyIdentifierMissing { depth })
        } else if let Err(defect) = judge_path(
            &path,
            pool,
            self.source,
            self.at,
            self.fresh_from(),
            None,
            self.policy,
        ) {
            Some(TimestampDefect::Revocation(defect))
        } else if time > self.at {
            Some(TimestampDefect::AfterControlDate)
        } else {
            None
        };
        let state = declared(&path, pool, state_only, self.source);
        entry(Some(time), Some(path), defect, state)
    }
}

/// The depth of the first CA of `path`, below the anchor and above the leaf, without
/// `subjectKeyIdentifier`.
fn ca_without_key_identifier(path: &CertificatePath) -> Option<usize> {
    let below_anchor = path
        .certificates
        .split_last()
        .map_or(&[][..], |(_, below)| below);
    below_anchor
        .iter()
        .filter_map(|der| Certificate::from_der(der).ok())
        .enumerate()
        .skip(1)
        .find(|(_, ca)| {
            !matches!(
                ca.tbs_certificate().get_extension::<SubjectKeyIdentifier>(),
                Ok(Some(_))
            )
        })
        .map(|(depth, _)| depth)
}

pub(crate) fn is_document_timestamp(dict: &Dictionary) -> bool {
    matches!(dict.get(b"SubFilter"), Some(Object::Name(n)) if n == b"ETSI.RFC3161")
}

/// The defects of a field whose `/V`, `/Contents` or `/ByteRange` cannot be used at all.
fn unusable(result: &Result<Signed, Defect>) -> bool {
    matches!(
        result,
        Err(Defect::NotASignatureDictionary
            | Defect::ContentsMissing
            | Defect::ContentsNotDer
            | Defect::ByteRangeMalformed)
    )
}

/// Runs the checks on one signature: where its signed bytes end, once known, and the first
/// defect. The revisions after it are judged by the caller, last.
fn check(
    doc: &Document<'_>,
    pdf: &[u8],
    dict: Option<Dictionary>,
    policy: &ValidationPolicy,
) -> (Option<usize>, Result<Signed, Defect>) {
    let claimed_time = dict
        .as_ref()
        .and_then(|dict| match follow_once(doc, dict.get(b"M")) {
            Some(Object::String(bytes)) => pdf_date(&bytes),
            _ => None,
        });
    match signed_bytes(doc, pdf, dict, policy, &SUB_FILTERS) {
        Ok((end, contents, [b, c])) => (
            Some(end),
            verify(pdf, &contents, [b, c, end]).map(|signed| Signed {
                claimed_time,
                ..signed
            }),
        ),
        Err(defect) => (None, Err(defect)),
    }
}

// The order of the checks is part of the contract: each case of the attack corpus must
// reach the rule that names it. `sub_filters` are those the caller supports.
fn signed_bytes(
    doc: &Document<'_>,
    pdf: &[u8],
    dict: Option<Dictionary>,
    policy: &ValidationPolicy,
    sub_filters: &[&[u8]],
) -> Result<(usize, Vec<u8>, [usize; 2]), Defect> {
    let dict = dict.ok_or(Defect::NotASignatureDictionary)?;

    if policy.refuse_unsupported_sub_filters
        && !matches!(dict.get(b"SubFilter"), Some(Object::Name(n)) if sub_filters.contains(&n.as_slice()))
    {
        return Err(Defect::UnsupportedSubFilter);
    }

    let contents = match follow_once(doc, dict.get(b"Contents")) {
        Some(Object::String(bytes)) if !bytes.is_empty() => bytes,
        _ => return Err(Defect::ContentsMissing),
    };

    let [a, b, c, d] = byte_range(doc, &dict).ok_or(Defect::ByteRangeMalformed)?;
    if a != 0 {
        return Err(Defect::ByteRangeNotFromStart);
    }
    if b > c {
        return Err(Defect::ByteRangeOverlap);
    }
    let end = c
        .checked_add(d)
        .filter(|end| *end <= pdf.len())
        .ok_or(Defect::ByteRangeOutsideFile)?;
    if !gap_is_contents(pdf.get(b..c).unwrap_or_default(), &contents) {
        return Err(Defect::GapNotContents);
    }
    if policy.refuse_later_revisions && !doc.revisions().iter().any(|r| r.end == end) {
        return Err(Defect::ByteRangeNotWholeFile);
    }
    Ok((end, contents, [b, c]))
}

/// What a verified CMS gives the chain and revocation, as DER: the signer's certificate,
/// every certificate and CRL it carries, the SHA-256 of the signature value and the first
/// signature timestamp tokens.
struct Signed {
    signer: Vec<u8>,
    certificates: Vec<Vec<u8>>,
    crls: Vec<Vec<u8>>,
    imprint: Vec<u8>,
    timestamps: Vec<Vec<u8>>,
    /// The signing time the signature dictionary's `/M` claims, when readable.
    claimed_time: Option<SystemTime>,
}

fn verify(pdf: &[u8], contents: &[u8], [b, c, end]: [usize; 3]) -> Result<Signed, Defect> {
    let der = der_prefix(contents).ok_or(Defect::ContentsNotDer)?;

    let mut hasher = Sha256::new();
    hasher.update(pdf.get(..b).unwrap_or_default());
    hasher.update(pdf.get(c..end).unwrap_or_default());
    let digest = hasher.finalize();
    let signed = SignedData::from_der(der).map_err(Defect::Cms)?;
    let verified = signed
        .verify_detached_digest(&digest)
        .map_err(Defect::Cms)?;
    let info = verified.signer_info();
    let timestamps = info
        .unsigned_attrs
        .iter()
        .filter(|attribute| attribute.oid == SIGNATURE_TIME_STAMP_TOKEN)
        .flat_map(|attribute| &attribute.values)
        .take(MAX_TIMESTAMPS)
        .filter_map(|value| value.to_der().ok())
        .collect();
    let imprint = Sha256::digest(&info.signature).to_vec();
    let signer = verified.certificate().to_vec();
    Ok(Signed {
        signer,
        certificates: signed.certificates.clone(),
        crls: signed.crls.clone(),
        imprint,
        timestamps,
        claimed_time: None,
    })
}

/// The raw data of the unfiltered streams the document's `/DSS` lists.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Dss {
    pub(crate) certificates: Vec<Vec<u8>>,
    pub(crate) crls: Vec<Vec<u8>>,
    pub(crate) ocsps: Vec<Vec<u8>>,
}

impl Dss {
    pub(crate) fn read(doc: &Document<'_>, pdf: &[u8]) -> Self {
        let Some(Object::Dictionary(dss)) = follow_once(doc, doc.catalog().get(b"DSS")) else {
            return Self::default();
        };
        Self {
            certificates: dss_streams(doc, pdf, &dss, b"Certs"),
            crls: dss_streams(doc, pdf, &dss, b"CRLs"),
            ocsps: dss_streams(doc, pdf, &dss, b"OCSPs"),
        }
    }

    /// Adds what `other` holds and `self` does not.
    pub(crate) fn extend(&mut self, other: &Dss) {
        for (mine, theirs) in [
            (&mut self.certificates, &other.certificates),
            (&mut self.crls, &other.crls),
            (&mut self.ocsps, &other.ocsps),
        ] {
            let known: HashSet<&Vec<u8>> = mine.iter().collect();
            let added: Vec<Vec<u8>> = theirs
                .iter()
                .filter(|item| !known.contains(item))
                .cloned()
                .collect();
            mine.extend(added);
        }
    }
}

/// The raw data of each unfiltered stream the `/DSS` array `key` lists. Anything
/// unreadable is left out: the judgement then misses it rather than guesses.
fn dss_streams(doc: &Document<'_>, pdf: &[u8], dss: &Dictionary, key: &[u8]) -> Vec<Vec<u8>> {
    let Some(Object::Array(items)) = follow_once(doc, dss.get(key)) else {
        return Vec::new();
    };
    items
        .iter()
        .filter_map(|item| match follow_once(doc, Some(item)) {
            Some(Object::Stream(stream)) if stream.dict.get(b"Filter").is_none() => {
                pdf.get(stream.data).map(<[u8]>::to_vec)
            }
            _ => None,
        })
        .collect()
}

/// The value of an entry, one reference followed.
pub(crate) fn follow_once(doc: &Document<'_>, value: Option<&Object>) -> Option<Object> {
    match value? {
        Object::Reference(id) => doc.object(*id).ok(),
        direct => Some(direct.clone()),
    }
}

pub(crate) fn byte_range(doc: &Document<'_>, dict: &Dictionary) -> Option<[usize; 4]> {
    let Object::Array(items) = follow_once(doc, dict.get(b"ByteRange"))? else {
        return None;
    };
    let [a, b, c, d] = items.as_slice() else {
        return None;
    };
    let number = |item: &Object| match item {
        Object::Integer(n) => usize::try_from(*n).ok(),
        _ => None,
    };
    Some([number(a)?, number(b)?, number(c)?, number(d)?])
}

/// Whether `gap` is exactly `<`, an even run of hex digits and `>`, decoding to `contents`.
fn gap_is_contents(gap: &[u8], contents: &[u8]) -> bool {
    let Some(hex) = gap
        .strip_prefix(b"<")
        .and_then(|rest| rest.strip_suffix(b">"))
    else {
        return false;
    };
    let mut pairs = hex.chunks_exact(2);
    if !pairs.remainder().is_empty() || hex.len() / 2 != contents.len() {
        return false;
    }
    pairs.by_ref().zip(contents).all(|(pair, byte)| match pair {
        [high, low] => {
            let digit = |c: u8| char::from(c).to_digit(16);
            matches!((digit(*high), digit(*low)), (Some(h), Some(l)) if h * 16 + l == u32::from(*byte))
        }
        _ => false,
    })
}

/// The leading DER `SEQUENCE` of `contents`, when every byte after it is zero.
pub(crate) fn der_prefix(contents: &[u8]) -> Option<&[u8]> {
    let mut reader = SliceReader::new(contents).ok()?;
    let header = Header::decode(&mut reader).ok()?;
    if header.tag() != Tag::Sequence {
        return None;
    }
    let len = usize::try_from((reader.position() + header.length()).ok()?).ok()?;
    let (der, padding) = contents.split_at_checked(len)?;
    padding.iter().all(|b| *b == 0).then_some(der)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use nacre_core::TestSigner;
    use nacre_pades::{DateTime, sign};

    #[test]
    fn signatures_over_the_cap_are_refused() {
        let signer = TestSigner::from_secret(&[0x11; 32]).unwrap();
        let time = DateTime::new(2026, 10, 22, 8, 0, 0).unwrap();
        let once = sign(
            include_bytes!("../tests/corpus/unsigned.pdf"),
            &signer,
            time,
        )
        .unwrap();
        let twice = sign(&once, &signer, time).unwrap();

        let error = validate_with(
            &twice,
            &TrustAnchors::default(),
            SystemTime::UNIX_EPOCH,
            None,
            &ValidationPolicy::strict(),
            1,
        )
        .unwrap_err();

        assert!(
            matches!(error, Error::TooManySignatures { count: 2, max: 1 }),
            "{error}"
        );
    }

    #[test]
    fn too_many_revisions_are_refused() {
        let signer = TestSigner::from_secret(&[0x11; 32]).unwrap();
        let time = DateTime::new(2026, 10, 22, 8, 0, 0).unwrap();
        let mut pdf = sign(
            include_bytes!("../tests/corpus/unsigned.pdf"),
            &signer,
            time,
        )
        .unwrap();
        for _ in 0..64 {
            pdf = Document::parse(&pdf).unwrap().update().finish().unwrap();
        }
        assert!(validate(&pdf).is_ok());

        pdf = Document::parse(&pdf).unwrap().update().finish().unwrap();
        let error = validate(&pdf).unwrap_err();

        assert!(
            matches!(error, Error::TooManyRevisions { count: 65, max: 64 }),
            "{error}"
        );
    }
}
