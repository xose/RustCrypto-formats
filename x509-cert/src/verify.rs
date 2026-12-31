//! X.509 certificate cryptographic signature verification and RFC 5280 path validation.

use alloc::vec::Vec;
use const_oid::{
    ObjectIdentifier,
    db::{rfc5280, rfc5912},
};
use core::fmt;
use der::{DateTime, Decode, Encode, EncodingRules, oid::AssociatedOid};
use digest::Digest;
use pkcs1::{RsaPssParamsOwned, TrailerField};
use sha2::{Sha256, Sha384, Sha512};
use signature::hazmat::PrehashVerifier;
use spki::DecodePublicKey;

use crate::{
    AlgorithmIdentifier, SubjectPublicKeyInfo,
    certificate::{CertificateInner, Profile, Version},
    ext::pkix::{BasicConstraints, KeyUsage},
};

/// Cryptographic digest algorithms supported for X.509 and CMS signature verification.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum DigestAlgorithm {
    /// SHA-256 (`2.16.840.1.101.3.4.2.1`).
    Sha256,
    /// SHA-384 (`2.16.840.1.101.3.4.2.2`).
    Sha384,
    /// SHA-512 (`2.16.840.1.101.3.4.2.3`).
    Sha512,
}

impl DigestAlgorithm {
    /// Map a digest algorithm OID to a [`DigestAlgorithm`].
    #[must_use]
    pub fn from_oid(oid: ObjectIdentifier) -> Option<Self> {
        if oid == rfc5912::ID_SHA_256 {
            Some(Self::Sha256)
        } else if oid == rfc5912::ID_SHA_384 {
            Some(Self::Sha384)
        } else if oid == rfc5912::ID_SHA_512 {
            Some(Self::Sha512)
        } else {
            None
        }
    }

    /// Return the OID for this digest algorithm.
    #[must_use]
    pub const fn oid(self) -> ObjectIdentifier {
        match self {
            Self::Sha256 => rfc5912::ID_SHA_256,
            Self::Sha384 => rfc5912::ID_SHA_384,
            Self::Sha512 => rfc5912::ID_SHA_512,
        }
    }

    /// Compute the message digest of `data`.
    #[must_use]
    pub fn digest(self, data: &[u8]) -> Vec<u8> {
        match self {
            Self::Sha256 => Sha256::digest(data).to_vec(),
            Self::Sha384 => Sha384::digest(data).to_vec(),
            Self::Sha512 => Sha512::digest(data).to_vec(),
        }
    }
}

/// Errors produced during X.509 signature or certification path verification.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum VerifyError {
    /// ASN.1 DER/BER encoding or decoding error.
    Asn1(der::Error),
    /// SubjectPublicKeyInfo decoding error.
    Spki(spki::Error),
    /// `tbsCertificate.signature` does not match `Certificate.signatureAlgorithm` (RFC 5280 §4.1.1.2).
    AlgorithmMismatch,
    /// Signature or digest algorithm is unsupported.
    UnsupportedAlgorithm(ObjectIdentifier),
    /// Public key algorithm or curve is unsupported.
    UnsupportedPublicKey(ObjectIdentifier),
    /// Public key encoding is malformed or invalid.
    InvalidPublicKey,
    /// Signature encoding is malformed or invalid.
    InvalidSignature,
    /// Cryptographic signature verification failed.
    SignatureVerificationFailed,
    /// Certificate is not yet valid at the verification time.
    NotYetValid,
    /// Certificate has expired at the verification time.
    Expired,
    /// Certificate chain exceeded [`VerifyConfig::max_depth`].
    ChainTooDeep,
    /// No valid path to any configured trust anchor was found.
    UntrustedChain,
    /// An issuing certificate lacks `BasicConstraints { cA: true }` (RFC 5280 §4.2.1.9).
    NotACa,
    /// An issuing CA's `pathLenConstraint` was exceeded (RFC 5280 §6.1.4).
    PathLenConstraintExceeded,
    /// An issuing CA has a `KeyUsage` extension without `keyCertSign` (RFC 5280 §4.2.1.3).
    MissingKeyCertSign,
    /// A certificate contains an unrecognized critical extension (RFC 5280 §4.2).
    UnhandledCriticalExtension(ObjectIdentifier),
}

impl fmt::Display for VerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Asn1(err) => write!(f, "ASN.1 error: {err}"),
            Self::Spki(err) => write!(f, "SPKI error: {err}"),
            Self::AlgorithmMismatch => {
                f.write_str("tbsCertificate.signature does not match signatureAlgorithm")
            }
            Self::UnsupportedAlgorithm(oid) => write!(f, "unsupported signature algorithm: {oid}"),
            Self::UnsupportedPublicKey(oid) => write!(f, "unsupported public key algorithm: {oid}"),
            Self::InvalidPublicKey => f.write_str("invalid public key"),
            Self::InvalidSignature => f.write_str("invalid signature encoding"),
            Self::SignatureVerificationFailed => f.write_str("signature verification failed"),
            Self::NotYetValid => f.write_str("certificate is not yet valid"),
            Self::Expired => f.write_str("certificate has expired"),
            Self::ChainTooDeep => f.write_str("certificate chain exceeds maximum depth"),
            Self::UntrustedChain => f.write_str("unable to build chain to a trust anchor"),
            Self::NotACa => f.write_str("issuing certificate is not a CA"),
            Self::PathLenConstraintExceeded => f.write_str("CA pathLenConstraint exceeded"),
            Self::MissingKeyCertSign => f.write_str("issuing CA KeyUsage lacks keyCertSign"),
            Self::UnhandledCriticalExtension(oid) => {
                write!(f, "unrecognized critical extension: {oid}")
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

impl From<spki::Error> for VerifyError {
    fn from(err: spki::Error) -> Self {
        Self::Spki(err)
    }
}

/// Validate that a [`SubjectPublicKeyInfo`] encodes a well-formed supported public key
/// (RSA, ECDSA P-256, ECDSA P-384, or ECDSA P-521).
///
/// # Errors
/// Returns [`VerifyError`] if the key algorithm/curve is unsupported or the key bytes are invalid.
pub fn validate_public_key(spki: &SubjectPublicKeyInfo) -> Result<(), VerifyError> {
    let spki_der = spki.to_der()?;
    match spki.algorithm.oid {
        rfc5912::RSA_ENCRYPTION | rfc5912::ID_RSASSA_PSS => {
            rsa::PublicKey::from_public_key_der(&spki_der)
                .map_err(|_| VerifyError::InvalidPublicKey)?;
            Ok(())
        }
        rfc5912::ID_EC_PUBLIC_KEY => {
            let curve = spki
                .algorithm
                .parameters
                .as_ref()
                .ok_or(VerifyError::InvalidPublicKey)?
                .decode_as::<ObjectIdentifier>()
                .map_err(|_| VerifyError::InvalidPublicKey)?;
            if curve == rfc5912::SECP_256_R_1 {
                p256::ecdsa::VerifyingKey::from_public_key_der(&spki_der)
                    .map_err(|_| VerifyError::InvalidPublicKey)?;
                Ok(())
            } else if curve == rfc5912::SECP_384_R_1 {
                p384::ecdsa::VerifyingKey::from_public_key_der(&spki_der)
                    .map_err(|_| VerifyError::InvalidPublicKey)?;
                Ok(())
            } else if curve == rfc5912::SECP_521_R_1 {
                p521::ecdsa::VerifyingKey::from_public_key_der(&spki_der)
                    .map_err(|_| VerifyError::InvalidPublicKey)?;
                Ok(())
            } else {
                Err(VerifyError::UnsupportedPublicKey(curve))
            }
        }
        other => Err(VerifyError::UnsupportedPublicKey(other)),
    }
}

/// Verify an RSA PKCS#1 v1.5 signature over a precomputed message digest.
///
/// # Errors
/// Returns [`VerifyError`] if the key is invalid or signature verification fails.
pub fn verify_prehash_rsa_pkcs1v15(
    spki: &SubjectPublicKeyInfo,
    digest_alg: DigestAlgorithm,
    prehash: &[u8],
    signature_bytes: &[u8],
) -> Result<(), VerifyError> {
    let spki_der = spki.to_der()?;
    let pub_key = rsa::PublicKey::from_public_key_der(&spki_der)
        .map_err(|_| VerifyError::InvalidPublicKey)?;
    let sig = rsa::pkcs1v15::Signature::try_from(signature_bytes)
        .map_err(|_| VerifyError::InvalidSignature)?;

    let res = match digest_alg {
        DigestAlgorithm::Sha256 => {
            rsa::pkcs1v15::VerifyingKey::<Sha256>::new(pub_key).verify_prehash(prehash, &sig)
        }
        DigestAlgorithm::Sha384 => {
            rsa::pkcs1v15::VerifyingKey::<Sha384>::new(pub_key).verify_prehash(prehash, &sig)
        }
        DigestAlgorithm::Sha512 => {
            rsa::pkcs1v15::VerifyingKey::<Sha512>::new(pub_key).verify_prehash(prehash, &sig)
        }
    };
    res.map_err(|_| VerifyError::SignatureVerificationFailed)
}

/// Verify an RSASSA-PSS signature over a precomputed message digest with the given salt length.
///
/// # Errors
/// Returns [`VerifyError`] if the key is invalid or signature verification fails.
pub fn verify_prehash_rsa_pss(
    spki: &SubjectPublicKeyInfo,
    digest_alg: DigestAlgorithm,
    salt_len: usize,
    prehash: &[u8],
    signature_bytes: &[u8],
) -> Result<(), VerifyError> {
    let spki_der = spki.to_der()?;
    let pub_key = rsa::PublicKey::from_public_key_der(&spki_der)
        .map_err(|_| VerifyError::InvalidPublicKey)?;
    let sig = rsa::pss::Signature::try_from(signature_bytes)
        .map_err(|_| VerifyError::InvalidSignature)?;

    let res = match digest_alg {
        DigestAlgorithm::Sha256 => {
            rsa::pss::VerifyingKey::<Sha256>::new_with_salt_len(pub_key, salt_len)
                .verify_prehash(prehash, &sig)
        }
        DigestAlgorithm::Sha384 => {
            rsa::pss::VerifyingKey::<Sha384>::new_with_salt_len(pub_key, salt_len)
                .verify_prehash(prehash, &sig)
        }
        DigestAlgorithm::Sha512 => {
            rsa::pss::VerifyingKey::<Sha512>::new_with_salt_len(pub_key, salt_len)
                .verify_prehash(prehash, &sig)
        }
    };
    res.map_err(|_| VerifyError::SignatureVerificationFailed)
}

/// Verify an ASN.1 DER-encoded ECDSA signature over a precomputed message digest.
///
/// Supports NIST P-256, P-384, and P-521 keys.
///
/// # Errors
/// Returns [`VerifyError`] if the key/curve is unsupported or invalid, or verification fails.
pub fn verify_prehash_ecdsa(
    spki: &SubjectPublicKeyInfo,
    prehash: &[u8],
    signature_bytes: &[u8],
) -> Result<(), VerifyError> {
    if spki.algorithm.oid != rfc5912::ID_EC_PUBLIC_KEY {
        return Err(VerifyError::UnsupportedPublicKey(spki.algorithm.oid));
    }
    let curve = spki
        .algorithm
        .parameters
        .as_ref()
        .ok_or(VerifyError::InvalidPublicKey)?
        .decode_as::<ObjectIdentifier>()
        .map_err(|_| VerifyError::InvalidPublicKey)?;
    let spki_der = spki.to_der()?;

    if curve == rfc5912::SECP_256_R_1 {
        let vk = p256::ecdsa::VerifyingKey::from_public_key_der(&spki_der)
            .map_err(|_| VerifyError::InvalidPublicKey)?;
        let sig = p256::ecdsa::DerSignature::try_from(signature_bytes)
            .map_err(|_| VerifyError::InvalidSignature)?;
        vk.verify_prehash(prehash, &sig)
            .map_err(|_| VerifyError::SignatureVerificationFailed)
    } else if curve == rfc5912::SECP_384_R_1 {
        let vk = p384::ecdsa::VerifyingKey::from_public_key_der(&spki_der)
            .map_err(|_| VerifyError::InvalidPublicKey)?;
        let sig = p384::ecdsa::DerSignature::try_from(signature_bytes)
            .map_err(|_| VerifyError::InvalidSignature)?;
        vk.verify_prehash(prehash, &sig)
            .map_err(|_| VerifyError::SignatureVerificationFailed)
    } else if curve == rfc5912::SECP_521_R_1 {
        let vk = p521::ecdsa::VerifyingKey::from_public_key_der(&spki_der)
            .map_err(|_| VerifyError::InvalidPublicKey)?;
        let sig = p521::ecdsa::DerSignature::try_from(signature_bytes)
            .map_err(|_| VerifyError::InvalidSignature)?;
        vk.verify_prehash(prehash, &sig)
            .map_err(|_| VerifyError::SignatureVerificationFailed)
    } else {
        Err(VerifyError::UnsupportedPublicKey(curve))
    }
}

/// Parse and validate `RSASSA-PSS-params` from a signature [`AlgorithmIdentifier`], returning
/// `(digest_algorithm, salt_len)`.
///
/// # Errors
/// Returns [`VerifyError`] if the parameters are malformed, use an unsupported digest/MGF1
/// algorithm, mismatch hash and MGF1 hash, or use an invalid trailer field.
pub fn parse_rsa_pss_params(
    alg: &AlgorithmIdentifier,
) -> Result<(DigestAlgorithm, usize), VerifyError> {
    let params = match &alg.parameters {
        Some(any) => RsaPssParamsOwned::from_der(&any.to_der()?)?,
        None => RsaPssParamsOwned::default(),
    };

    if params.trailer_field != TrailerField::BC {
        return Err(VerifyError::InvalidSignature);
    }

    let hash_alg = DigestAlgorithm::from_oid(params.hash.oid)
        .ok_or(VerifyError::UnsupportedAlgorithm(params.hash.oid))?;

    if params.mask_gen.oid != rfc5912::ID_MGF_1 {
        return Err(VerifyError::UnsupportedAlgorithm(params.mask_gen.oid));
    }
    let mgf_hash_oid = params
        .mask_gen
        .parameters
        .as_ref()
        .map(|p| p.oid)
        .ok_or(VerifyError::InvalidSignature)?;
    if mgf_hash_oid != params.hash.oid {
        return Err(VerifyError::UnsupportedAlgorithm(mgf_hash_oid));
    }

    let salt_len = usize::try_from(params.salt_len).map_err(|_| VerifyError::InvalidSignature)?;
    Ok((hash_alg, salt_len))
}

/// Verify a digital signature over `message` using a [`SubjectPublicKeyInfo`] and signature
/// [`AlgorithmIdentifier`].
///
/// Supports RSA PKCS#1 v1.5 (SHA-256/384/512), RSASSA-PSS (SHA-256/384/512), and ECDSA over
/// NIST P-256/P-384/P-521 (SHA-256/384/512).
///
/// # Errors
/// Returns [`VerifyError`] if the algorithm or public key is unsupported/invalid or signature
/// verification fails.
pub fn verify_signature_with_spki(
    spki: &SubjectPublicKeyInfo,
    alg: &AlgorithmIdentifier,
    message: &[u8],
    signature_bytes: &[u8],
) -> Result<(), VerifyError> {
    if alg.oid == rfc5912::SHA_256_WITH_RSA_ENCRYPTION {
        let digest = DigestAlgorithm::Sha256.digest(message);
        verify_prehash_rsa_pkcs1v15(spki, DigestAlgorithm::Sha256, &digest, signature_bytes)
    } else if alg.oid == rfc5912::SHA_384_WITH_RSA_ENCRYPTION {
        let digest = DigestAlgorithm::Sha384.digest(message);
        verify_prehash_rsa_pkcs1v15(spki, DigestAlgorithm::Sha384, &digest, signature_bytes)
    } else if alg.oid == rfc5912::SHA_512_WITH_RSA_ENCRYPTION {
        let digest = DigestAlgorithm::Sha512.digest(message);
        verify_prehash_rsa_pkcs1v15(spki, DigestAlgorithm::Sha512, &digest, signature_bytes)
    } else if alg.oid == rfc5912::ID_RSASSA_PSS {
        let (digest_alg, salt_len) = parse_rsa_pss_params(alg)?;
        let digest = digest_alg.digest(message);
        verify_prehash_rsa_pss(spki, digest_alg, salt_len, &digest, signature_bytes)
    } else if alg.oid == rfc5912::ECDSA_WITH_SHA_256 {
        let digest = DigestAlgorithm::Sha256.digest(message);
        verify_prehash_ecdsa(spki, &digest, signature_bytes)
    } else if alg.oid == rfc5912::ECDSA_WITH_SHA_384 {
        let digest = DigestAlgorithm::Sha384.digest(message);
        verify_prehash_ecdsa(spki, &digest, signature_bytes)
    } else if alg.oid == rfc5912::ECDSA_WITH_SHA_512 {
        let digest = DigestAlgorithm::Sha512.digest(message);
        verify_prehash_ecdsa(spki, &digest, signature_bytes)
    } else {
        Err(VerifyError::UnsupportedAlgorithm(alg.oid))
    }
}

impl<P: Profile> CertificateInner<P> {
    /// Verify this certificate's signature using `issuer`'s public key.
    ///
    /// Enforces RFC 5280 Section 4.1.1.2 (`tbsCertificate.signature == signatureAlgorithm`) and
    /// verifies the signature over [`Self::tbs_certificate_der`] (preserving verbatim wire bytes).
    ///
    /// # Errors
    /// Returns [`VerifyError`] if algorithm identifiers mismatch, encoding fails, or verification
    /// fails.
    pub fn verify_signature_by(&self, issuer: &CertificateInner<P>) -> Result<(), VerifyError> {
        if self.tbs_certificate().signature() != self.signature_algorithm() {
            return Err(VerifyError::AlgorithmMismatch);
        }
        let tbs_bytes = self.tbs_certificate_der()?;
        let sig_bytes = self
            .signature()
            .as_bytes()
            .ok_or(VerifyError::InvalidSignature)?;
        verify_signature_with_spki(
            issuer.tbs_certificate().subject_public_key_info(),
            self.signature_algorithm(),
            &tbs_bytes,
            sig_bytes,
        )
    }

    /// Returns `true` if the certificate's subject and issuer match canonically
    /// (RFC 5280 Section 6.1).
    #[must_use]
    pub fn is_self_issued(&self) -> bool {
        self.tbs_certificate()
            .subject()
            .canonical_eq(self.tbs_certificate().issuer())
    }
}

/// Configuration for RFC 5280 certification path validation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifyConfig {
    /// Verification timestamp; `None` disables `notBefore`/`notAfter` checks
    /// (matching OpenSSL `X509_V_FLAG_NO_CHECK_TIME` / UEFI Spec 2.10 §8.2.2).
    pub check_time: Option<DateTime>,
    /// Allow non-self-signed trust anchors, including directly matching a leaf trust anchor
    /// (matching OpenSSL `X509_V_FLAG_PARTIAL_CHAIN`).
    pub partial_chain: bool,
    /// Maximum number of intermediate certificates allowed between the leaf and trust anchor.
    pub max_depth: usize,
    /// Require `KeyUsage::keyCertSign` on issuing CA certificates that include a `KeyUsage`
    /// extension (RFC 5280 §4.2.1.3).
    pub check_key_usage: bool,
    /// Reject certificates containing unrecognized critical extensions (RFC 5280 §4.2).
    pub check_critical_extensions: bool,
    /// ASN.1 encoding rules used when decoding certificate extensions (defaults to strict DER).
    pub extension_encoding_rules: EncodingRules,
}

impl Default for VerifyConfig {
    fn default() -> Self {
        Self {
            check_time: None,
            partial_chain: false,
            max_depth: 10,
            check_key_usage: true,
            check_critical_extensions: true,
            extension_encoding_rules: EncodingRules::Der,
        }
    }
}

impl VerifyConfig {
    /// Set the verification timestamp (enabling `notBefore`/`notAfter` checks).
    #[must_use]
    pub fn with_time(mut self, time: DateTime) -> Self {
        self.check_time = Some(time);
        self
    }

    /// Enable or disable `PARTIAL_CHAIN` trust anchor matching.
    #[must_use]
    pub fn with_partial_chain(mut self, partial_chain: bool) -> Self {
        self.partial_chain = partial_chain;
        self
    }

    /// Set the maximum certification path depth.
    #[must_use]
    pub fn with_max_depth(mut self, max_depth: usize) -> Self {
        self.max_depth = max_depth;
        self
    }

    /// Set the [`EncodingRules`] used when decoding certificate extensions.
    #[must_use]
    pub fn with_extension_encoding_rules(mut self, rules: EncodingRules) -> Self {
        self.extension_encoding_rules = rules;
        self
    }
}

/// Known standard X.509 extension OIDs handled or recognized during path validation.
fn is_recognized_extension(oid: ObjectIdentifier) -> bool {
    oid == BasicConstraints::OID
        || oid == KeyUsage::OID
        || oid == rfc5280::ID_CE_EXT_KEY_USAGE
        || oid == rfc5280::ID_CE_SUBJECT_KEY_IDENTIFIER
        || oid == rfc5280::ID_CE_AUTHORITY_KEY_IDENTIFIER
        || oid == rfc5280::ID_CE_SUBJECT_ALT_NAME
        || oid == rfc5280::ID_CE_ISSUER_ALT_NAME
        || oid == rfc5280::ID_CE_CERTIFICATE_POLICIES
        || oid == rfc5280::ID_CE_POLICY_MAPPINGS
        || oid == rfc5280::ID_CE_POLICY_CONSTRAINTS
        || oid == rfc5280::ID_CE_INHIBIT_ANY_POLICY
        || oid == rfc5280::ID_CE_NAME_CONSTRAINTS
        || oid == rfc5280::ID_CE_CRL_DISTRIBUTION_POINTS
        || oid == rfc5280::ID_PE_AUTHORITY_INFO_ACCESS
}

fn check_cert_basics<P: Profile>(
    cert: &CertificateInner<P>,
    config: &VerifyConfig,
) -> Result<(), VerifyError> {
    if let Some(now) = config.check_time {
        let validity = cert.tbs_certificate().validity();
        if now < validity.not_before.to_date_time() {
            return Err(VerifyError::NotYetValid);
        }
        if now > validity.not_after.to_date_time() {
            return Err(VerifyError::Expired);
        }
    }

    if config.check_critical_extensions
        && let Some(exts) = cert.tbs_certificate().extensions()
    {
        for ext in exts {
            if ext.critical && !is_recognized_extension(ext.extn_id) {
                return Err(VerifyError::UnhandledCriticalExtension(ext.extn_id));
            }
        }
    }

    Ok(())
}

/// Validate that `issuer` is permitted to sign a subordinate certificate with
/// `non_self_issued_intermediates_below` non-self-issued intermediate CAs beneath it
/// (RFC 5280 Section 6.1.4(k)-(m)).
fn check_issuer_constraints<P: Profile>(
    issuer: &CertificateInner<P>,
    is_anchor: bool,
    non_self_issued_intermediates_below: usize,
    config: &VerifyConfig,
) -> Result<(), VerifyError> {
    let bc = issuer
        .tbs_certificate()
        .get_extension_with_rules::<BasicConstraints>(config.extension_encoding_rules)?;

    match bc {
        Some((_critical, constraints)) => {
            if !constraints.ca {
                return Err(VerifyError::NotACa);
            }
            if let Some(max_path_len) = constraints.path_len_constraint
                && non_self_issued_intermediates_below
                    > usize::try_from(max_path_len).unwrap_or(usize::MAX)
            {
                return Err(VerifyError::PathLenConstraintExceeded);
            }
        }
        None => {
            // RFC 5280 §4.2.1.9 / OpenSSL: v3 certificates without BasicConstraints are not CAs.
            // Legacy v1/v2 roots are permitted only when explicitly configured as trust anchors.
            if !is_anchor || issuer.tbs_certificate().version() == Version::V3 {
                return Err(VerifyError::NotACa);
            }
        }
    }

    if config.check_key_usage
        && let Some((_critical, ku)) = issuer
            .tbs_certificate()
            .get_extension_with_rules::<KeyUsage>(config.extension_encoding_rules)?
        && !ku.key_cert_sign()
    {
        return Err(VerifyError::MissingKeyCertSign);
    }

    Ok(())
}

fn cert_matches<P: Profile>(a: &CertificateInner<P>, b: &CertificateInner<P>) -> bool {
    match (a.tbs_certificate_der(), b.tbs_certificate_der()) {
        (Ok(ta), Ok(tb)) => ta == tb && a.signature() == b.signature(),
        _ => a == b,
    }
}

/// Build and validate an X.509 certification path from `leaf` to one of `trust_anchors` using
/// optional untrusted `intermediates` per RFC 5280 Section 6.1 and [`VerifyConfig`].
///
/// On success, returns the verified chain ordered from leaf to trust anchor
/// (`[leaf, intermediate_1, ..., trust_anchor]`).
///
/// # Errors
/// Returns [`VerifyError`] if no valid trusted chain can be constructed.
pub fn verify_chain<'a, P: Profile>(
    leaf: &'a CertificateInner<P>,
    intermediates: &'a [CertificateInner<P>],
    trust_anchors: &'a [CertificateInner<P>],
    config: &VerifyConfig,
) -> Result<Vec<&'a CertificateInner<P>>, VerifyError> {
    let mut path = Vec::new();
    path.push(leaf);
    let mut last_err = VerifyError::UntrustedChain;

    if verify_chain_dfs(
        leaf,
        intermediates,
        trust_anchors,
        config,
        0,
        0,
        &mut path,
        &mut last_err,
    ) {
        Ok(path)
    } else {
        Err(last_err)
    }
}

#[allow(clippy::too_many_arguments)]
fn verify_chain_dfs<'a, P: Profile>(
    current: &'a CertificateInner<P>,
    intermediates: &'a [CertificateInner<P>],
    trust_anchors: &'a [CertificateInner<P>],
    config: &VerifyConfig,
    depth: usize,
    non_self_issued_intermediates: usize,
    path: &mut Vec<&'a CertificateInner<P>>,
    last_err: &mut VerifyError,
) -> bool {
    if depth > config.max_depth {
        *last_err = VerifyError::ChainTooDeep;
        return false;
    }

    if let Err(err) = check_cert_basics(current, config) {
        *last_err = err;
        return false;
    }

    // 1. Direct trust anchor match (self-issued anchor, or any anchor when `partial_chain` is set).
    if let Some(anchor) = trust_anchors.iter().find(|a| cert_matches(current, a))
        && (config.partial_chain || current.is_self_issued())
    {
        if current.is_self_issued() {
            match current.verify_signature_by(anchor) {
                Ok(()) => return true,
                Err(err) => {
                    *last_err = err;
                    return false;
                }
            }
        }
        return true;
    }

    // 2. Try terminating the chain directly at a trust anchor that issued `current`.
    for anchor in trust_anchors {
        if !current
            .tbs_certificate()
            .issuer()
            .canonical_eq(anchor.tbs_certificate().subject())
        {
            continue;
        }
        if !config.partial_chain && !anchor.is_self_issued() {
            continue;
        }
        if let Err(err) = check_cert_basics(anchor, config) {
            *last_err = err;
            continue;
        }
        if let Err(err) =
            check_issuer_constraints(anchor, true, non_self_issued_intermediates, config)
        {
            *last_err = err;
            continue;
        }
        if let Err(err) = current.verify_signature_by(anchor) {
            *last_err = err;
            continue;
        }
        if anchor.is_self_issued()
            && let Err(err) = anchor.verify_signature_by(anchor)
        {
            *last_err = err;
            continue;
        }
        path.push(anchor);
        return true;
    }

    // 3. Try extending the chain through an untrusted intermediate CA certificate.
    if depth >= config.max_depth {
        *last_err = VerifyError::ChainTooDeep;
        return false;
    }

    for inter in intermediates {
        if !current
            .tbs_certificate()
            .issuer()
            .canonical_eq(inter.tbs_certificate().subject())
        {
            continue;
        }
        // Prevent cycles and ignore self-issued roots unless they are in `trust_anchors`.
        if path.iter().any(|seen| cert_matches(seen, inter)) {
            continue;
        }
        if inter.is_self_issued() && !trust_anchors.iter().any(|a| cert_matches(a, inter)) {
            continue;
        }
        if let Err(err) =
            check_issuer_constraints(inter, false, non_self_issued_intermediates, config)
        {
            *last_err = err;
            continue;
        }
        if let Err(err) = current.verify_signature_by(inter) {
            *last_err = err;
            continue;
        }

        let next_inter_count = if inter.is_self_issued() {
            non_self_issued_intermediates
        } else {
            non_self_issued_intermediates.saturating_add(1)
        };

        path.push(inter);
        if verify_chain_dfs(
            inter,
            intermediates,
            trust_anchors,
            config,
            depth.saturating_add(1),
            next_inter_count,
            path,
            last_err,
        ) {
            return true;
        }
        path.pop();
    }

    false
}
