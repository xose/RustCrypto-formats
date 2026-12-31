//! RFC 5652 CMS `SignedData` cryptographic signature verification.

use alloc::vec::Vec;
use const_oid::{
    ObjectIdentifier,
    db::{rfc5911, rfc5912},
};
use core::fmt;
use der::{Encode, asn1::OctetString};
use x509_cert::{
    certificate::{CertificateInner, Profile},
    verify::{
        DigestAlgorithm, VerifyError as X509VerifyError, parse_rsa_pss_params,
        verify_prehash_ecdsa, verify_prehash_rsa_pkcs1v15, verify_prehash_rsa_pss,
    },
};

use crate::signed_data::{SignedAttributes, SignerInfo};

/// Errors produced during CMS `SignedData` signature verification.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum VerifyError {
    /// ASN.1 DER/BER encoding or decoding error.
    Asn1(der::Error),
    /// Underlying X.509 / SPKI signature verification error.
    X509(X509VerifyError),
    /// SignerInfo `digestAlgorithm` is unsupported or disallowed.
    UnsupportedDigestAlgorithm(ObjectIdentifier),
    /// SignerInfo `signatureAlgorithm` is unsupported.
    UnsupportedSignatureAlgorithm(ObjectIdentifier),
    /// `signatureAlgorithm` hash does not match `SignerInfo.digestAlgorithm`.
    DigestAlgorithmMismatch,
    /// `signedAttrs` was present but empty (violates RFC 5652 §5.3 `SIZE (1..MAX)`).
    EmptySignedAttributes,
    /// `signedAttrs` is missing the mandatory `content-type` attribute (RFC 5652 §5.3).
    MissingContentTypeAttribute,
    /// `signedAttrs` is missing the mandatory `message-digest` attribute (RFC 5652 §5.3).
    MissingMessageDigestAttribute,
    /// `signedAttrs` contains duplicate occurrences of a single-occurrence attribute.
    DuplicateAttribute(ObjectIdentifier),
    /// A signed attribute has an invalid number or encoding of values.
    InvalidAttributeValue(ObjectIdentifier),
    /// `content-type` signed attribute does not match `encapContentInfo.eContentType`.
    ContentTypeMismatch,
    /// `message-digest` signed attribute does not match the digest of the signed content.
    MessageDigestMismatch,
}

impl fmt::Display for VerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Asn1(err) => write!(f, "ASN.1 error: {err}"),
            Self::X509(err) => write!(f, "X.509 verification error: {err}"),
            Self::UnsupportedDigestAlgorithm(oid) => {
                write!(f, "unsupported digest algorithm: {oid}")
            }
            Self::UnsupportedSignatureAlgorithm(oid) => {
                write!(f, "unsupported signature algorithm: {oid}")
            }
            Self::DigestAlgorithmMismatch => {
                f.write_str("signatureAlgorithm hash does not match SignerInfo.digestAlgorithm")
            }
            Self::EmptySignedAttributes => f.write_str("signedAttrs is present but empty"),
            Self::MissingContentTypeAttribute => {
                f.write_str("signedAttrs missing required content-type attribute")
            }
            Self::MissingMessageDigestAttribute => {
                f.write_str("signedAttrs missing required message-digest attribute")
            }
            Self::DuplicateAttribute(oid) => {
                write!(f, "duplicate signed attribute: {oid}")
            }
            Self::InvalidAttributeValue(oid) => {
                write!(f, "invalid value for signed attribute: {oid}")
            }
            Self::ContentTypeMismatch => {
                f.write_str("content-type attribute does not match encapContentInfo.eContentType")
            }
            Self::MessageDigestMismatch => {
                f.write_str("message-digest attribute does not match content digest")
            }
        }
    }
}

impl core::error::Error for VerifyError {}

impl From<der::Error> for VerifyError {
    fn from(err: der::Error) -> Self {
        Self::Asn1(err)
    }
}

impl From<X509VerifyError> for VerifyError {
    fn from(err: X509VerifyError) -> Self {
        Self::X509(err)
    }
}

/// Produce the canonical DER encoding of `signedAttrs` with an explicit `SET OF` tag (`0x31`)
/// per [RFC 5652 Section 5.4] and ITU-T X.690 Section 11.6.
///
/// Sorts both each attribute's `values` set and the outer `SignedAttributes` set, ensuring
/// canonical DER output even when the enclosing `SignedData` was decoded using
/// [`der::EncodingRules::Ber`].
///
/// [RFC 5652 Section 5.4]: https://www.rfc-editor.org/rfc/rfc5652#section-5.4
///
/// # Errors
/// Returns [`der::Error`] if sorting or DER encoding fails.
pub fn canonical_signed_attrs_der(attrs: &SignedAttributes) -> der::Result<Vec<u8>> {
    let mut sorted = Vec::with_capacity(attrs.len());
    for attr in attrs.iter() {
        let mut cloned = attr.clone();
        cloned.values.sort()?;
        sorted.push(cloned);
    }
    let canonical = SignedAttributes::try_from(sorted)?;
    canonical.to_der()
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

impl<P: Profile> SignerInfo<P> {
    /// Verify this `SignerInfo` over detached `content` using `signer_cert` per
    /// [RFC 5652 Section 5.4].
    ///
    /// - Enforces supported SHA-2 digest algorithms (`SHA-256`, `SHA-384`, `SHA-512`).
    /// - When `signed_attrs` is present, validates mandatory `content-type` (matching
    ///   `econtent_type`) and `message-digest` (matching `Hash(content)`) attributes and
    ///   verifies the signature over [`canonical_signed_attrs_der`].
    /// - When `signed_attrs` is absent, verifies the signature directly over `content`.
    /// - Supports RSA PKCS#1 v1.5 (`rsaEncryption` per RFC 3370 §3.2 and `sha*WithRSAEncryption`),
    ///   RSASSA-PSS (`id-RSASSA-PSS` per RFC 4056), and ECDSA (`ecdsa-with-SHA*` / `id-ecPublicKey`
    ///   over P-256, P-384, and P-521).
    ///
    /// On success, returns the verified [`DigestAlgorithm`].
    ///
    /// [RFC 5652 Section 5.4]: https://www.rfc-editor.org/rfc/rfc5652#section-5.4
    ///
    /// # Errors
    /// Returns [`VerifyError`] if attributes, algorithms, or cryptographic verification fail.
    pub fn verify_detached(
        &self,
        signer_cert: &CertificateInner<P>,
        econtent_type: ObjectIdentifier,
        content: &[u8],
    ) -> Result<DigestAlgorithm, VerifyError> {
        let digest_alg = DigestAlgorithm::from_oid(self.digest_alg.oid)
            .ok_or(VerifyError::UnsupportedDigestAlgorithm(self.digest_alg.oid))?;

        let content_digest = digest_alg.digest(content);

        let signed_prehash = match &self.signed_attrs {
            Some(attrs) => {
                if attrs.is_empty() {
                    return Err(VerifyError::EmptySignedAttributes);
                }

                let mut seen_content_type = false;
                let mut seen_message_digest = false;

                for attr in attrs.iter() {
                    if attr.oid == rfc5911::ID_CONTENT_TYPE {
                        if seen_content_type {
                            return Err(VerifyError::DuplicateAttribute(attr.oid));
                        }
                        seen_content_type = true;
                        if attr.values.len() != 1 {
                            return Err(VerifyError::InvalidAttributeValue(attr.oid));
                        }
                        let val = attr
                            .values
                            .get(0)
                            .ok_or(VerifyError::InvalidAttributeValue(attr.oid))?;
                        let ct = val
                            .decode_as::<ObjectIdentifier>()
                            .map_err(|_| VerifyError::InvalidAttributeValue(attr.oid))?;
                        if ct != econtent_type {
                            return Err(VerifyError::ContentTypeMismatch);
                        }
                    } else if attr.oid == rfc5911::ID_MESSAGE_DIGEST {
                        if seen_message_digest {
                            return Err(VerifyError::DuplicateAttribute(attr.oid));
                        }
                        seen_message_digest = true;
                        if attr.values.len() != 1 {
                            return Err(VerifyError::InvalidAttributeValue(attr.oid));
                        }
                        let val = attr
                            .values
                            .get(0)
                            .ok_or(VerifyError::InvalidAttributeValue(attr.oid))?;
                        let md = val
                            .decode_as::<OctetString>()
                            .map_err(|_| VerifyError::InvalidAttributeValue(attr.oid))?;
                        if !ct_eq(md.as_bytes(), &content_digest) {
                            return Err(VerifyError::MessageDigestMismatch);
                        }
                    }
                }

                if !seen_content_type {
                    return Err(VerifyError::MissingContentTypeAttribute);
                }
                if !seen_message_digest {
                    return Err(VerifyError::MissingMessageDigestAttribute);
                }

                let attrs_der = canonical_signed_attrs_der(attrs)?;
                digest_alg.digest(&attrs_der)
            }
            None => content_digest,
        };

        let spki = signer_cert.tbs_certificate().subject_public_key_info();
        let sig_bytes = self.signature.as_bytes();
        let sig_oid = self.signature_algorithm.oid;

        if sig_oid == rfc5912::RSA_ENCRYPTION {
            verify_prehash_rsa_pkcs1v15(spki, digest_alg, &signed_prehash, sig_bytes)?;
        } else if sig_oid == rfc5912::SHA_256_WITH_RSA_ENCRYPTION {
            if digest_alg != DigestAlgorithm::Sha256 {
                return Err(VerifyError::DigestAlgorithmMismatch);
            }
            verify_prehash_rsa_pkcs1v15(spki, digest_alg, &signed_prehash, sig_bytes)?;
        } else if sig_oid == rfc5912::SHA_384_WITH_RSA_ENCRYPTION {
            if digest_alg != DigestAlgorithm::Sha384 {
                return Err(VerifyError::DigestAlgorithmMismatch);
            }
            verify_prehash_rsa_pkcs1v15(spki, digest_alg, &signed_prehash, sig_bytes)?;
        } else if sig_oid == rfc5912::SHA_512_WITH_RSA_ENCRYPTION {
            if digest_alg != DigestAlgorithm::Sha512 {
                return Err(VerifyError::DigestAlgorithmMismatch);
            }
            verify_prehash_rsa_pkcs1v15(spki, digest_alg, &signed_prehash, sig_bytes)?;
        } else if sig_oid == rfc5912::ID_RSASSA_PSS {
            let (pss_hash, salt_len) = parse_rsa_pss_params(&self.signature_algorithm)?;
            if pss_hash != digest_alg {
                return Err(VerifyError::DigestAlgorithmMismatch);
            }
            verify_prehash_rsa_pss(spki, digest_alg, salt_len, &signed_prehash, sig_bytes)?;
        } else if sig_oid == rfc5912::ECDSA_WITH_SHA_256 {
            if digest_alg != DigestAlgorithm::Sha256 {
                return Err(VerifyError::DigestAlgorithmMismatch);
            }
            verify_prehash_ecdsa(spki, &signed_prehash, sig_bytes)?;
        } else if sig_oid == rfc5912::ECDSA_WITH_SHA_384 {
            if digest_alg != DigestAlgorithm::Sha384 {
                return Err(VerifyError::DigestAlgorithmMismatch);
            }
            verify_prehash_ecdsa(spki, &signed_prehash, sig_bytes)?;
        } else if sig_oid == rfc5912::ECDSA_WITH_SHA_512 {
            if digest_alg != DigestAlgorithm::Sha512 {
                return Err(VerifyError::DigestAlgorithmMismatch);
            }
            verify_prehash_ecdsa(spki, &signed_prehash, sig_bytes)?;
        } else if sig_oid == rfc5912::ID_EC_PUBLIC_KEY {
            verify_prehash_ecdsa(spki, &signed_prehash, sig_bytes)?;
        } else {
            return Err(VerifyError::UnsupportedSignatureAlgorithm(sig_oid));
        }

        Ok(digest_alg)
    }
}
