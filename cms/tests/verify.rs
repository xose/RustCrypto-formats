#![cfg(all(feature = "verify", feature = "builder"))]

use cms::{
    builder::{SignedDataBuilder, SignerInfoBuilder},
    cert::CertificateChoices,
    signed_data::{EncapsulatedContentInfo, SignedData, SignerIdentifier},
    verify::VerifyError,
};
use const_oid::db::{rfc5911, rfc5912};
use der::{Decode, Encode};
use p256::ecdsa::SigningKey as P256SigningKey;
use p256::elliptic_curve::Generate;
use rsa::pkcs1v15;
use sha2::{Digest, Sha256};
use spki::{AlgorithmIdentifierOwned, SubjectPublicKeyInfoOwned, SubjectPublicKeyInfoRef};
use std::{str::FromStr, time::Duration};
use x509_cert::{
    Certificate,
    builder::{Builder, CertificateBuilder, profile::BuilderProfile},
    certificate::TbsCertificate,
    ext::Extension,
    name::Name,
    serial_number::SerialNumber,
    time::Validity,
    verify::DigestAlgorithm,
};

struct SimpleProfile(Name);

impl BuilderProfile for SimpleProfile {
    fn get_issuer(&self, subject: &Name) -> Name {
        subject.clone()
    }
    fn get_subject(&self) -> Name {
        self.0.clone()
    }
    fn build_extensions(
        &self,
        _spk: SubjectPublicKeyInfoRef<'_>,
        _issuer_spk: SubjectPublicKeyInfoRef<'_>,
        _tbs: &TbsCertificate,
    ) -> x509_cert::builder::Result<Vec<Extension>> {
        Ok(Vec::new())
    }
}

#[test]
fn verify_detached_ecdsa_and_rsa_signed_data() {
    let payload = b"uefi-authenticated-variable-payload";
    let digest_bytes = Sha256::digest(payload);
    let digest_alg = AlgorithmIdentifierOwned {
        oid: rfc5912::ID_SHA_256,
        parameters: None,
    };
    let econtent = EncapsulatedContentInfo {
        econtent_type: rfc5911::ID_DATA,
        econtent: None,
    };

    // 1. ECDSA P-256 detached signature
    let ec_key = P256SigningKey::generate();
    let ec_spki = SubjectPublicKeyInfoOwned::from_key(ec_key.verifying_key()).unwrap();
    let ec_cert = CertificateBuilder::new(
        SimpleProfile(Name::from_str("CN=CMS EC Signer").unwrap()),
        SerialNumber::from(1u32),
        Validity::from_now(Duration::from_secs(3600)).unwrap(),
        ec_spki,
    )
    .unwrap()
    .build::<_, p256::ecdsa::DerSignature>(&ec_key)
    .unwrap();

    let ec_sid = SignerIdentifier::from(&ec_cert);
    let ec_si =
        SignerInfoBuilder::new(ec_sid, digest_alg.clone(), &econtent, Some(&digest_bytes)).unwrap();
    let ci = SignedDataBuilder::new(&econtent)
        .add_digest_algorithm(digest_alg.clone())
        .unwrap()
        .add_certificate(CertificateChoices::Certificate(ec_cert.clone()))
        .unwrap()
        .add_signer_info::<_, p256::ecdsa::DerSignature>(ec_si, &ec_key)
        .unwrap()
        .build()
        .unwrap();

    let sd = SignedData::<x509_cert::certificate::Rfc5280>::from_ber_or_content_info(
        &ci.to_der().unwrap(),
    )
    .unwrap();
    let si = sd.signer_infos.0.get(0).unwrap();
    assert!(si.matches_cert(&ec_cert));
    assert_eq!(
        si.verify_detached(&ec_cert, rfc5911::ID_DATA, payload)
            .unwrap(),
        DigestAlgorithm::Sha256
    );
    // Tampered payload fails with MessageDigestMismatch
    assert_eq!(
        si.verify_detached(&ec_cert, rfc5911::ID_DATA, b"tampered")
            .unwrap_err(),
        VerifyError::MessageDigestMismatch
    );
    // Wrong eContentType fails with ContentTypeMismatch
    assert_eq!(
        si.verify_detached(&ec_cert, rfc5911::ID_SIGNED_DATA, payload)
            .unwrap_err(),
        VerifyError::ContentTypeMismatch
    );

    // 2. RSA PKCS#1 v1.5 detached signature (including bare rsaEncryption signatureAlgorithm OID)
    let mut rng = rand::rng();
    let rsa_priv = rsa::PrivateKey::new(&mut rng, 2048).unwrap();
    let rsa_signer = pkcs1v15::SigningKey::<Sha256>::new(rsa_priv);
    let rsa_pub = rsa::PublicKey::from(rsa_signer.as_ref());
    let rsa_spki = SubjectPublicKeyInfoOwned::from_key(&rsa_pub).unwrap();
    let rsa_cert = CertificateBuilder::new(
        SimpleProfile(Name::from_str("CN=CMS RSA Signer").unwrap()),
        SerialNumber::from(2u32),
        Validity::from_now(Duration::from_secs(3600)).unwrap(),
        rsa_spki,
    )
    .unwrap()
    .build::<_, pkcs1v15::Signature>(&rsa_signer)
    .unwrap();
    let rsa_cert = Certificate::from_der(&rsa_cert.to_der().unwrap()).unwrap();

    let rsa_sid = SignerIdentifier::from(&rsa_cert);
    let rsa_si =
        SignerInfoBuilder::new(rsa_sid, digest_alg.clone(), &econtent, Some(&digest_bytes))
            .unwrap();
    let ci_rsa = SignedDataBuilder::new(&econtent)
        .add_digest_algorithm(digest_alg)
        .unwrap()
        .add_signer_info_cb::<_, pkcs1v15::Signature, _>(rsa_si, &rsa_signer, |info| {
            // Simulate OpenSSL / Microsoft CMS emitting bare rsaEncryption (RFC 3370 §3.2)
            info.signature_algorithm = AlgorithmIdentifierOwned {
                oid: rfc5912::RSA_ENCRYPTION,
                parameters: Some(der::Any::null()),
            };
            Ok(())
        })
        .unwrap()
        .build()
        .unwrap();

    let sd_rsa = SignedData::<x509_cert::certificate::Rfc5280>::from_ber_or_content_info(
        &ci_rsa.to_der().unwrap(),
    )
    .unwrap();
    let si_rsa = sd_rsa.signer_infos.0.get(0).unwrap();
    assert_eq!(
        si_rsa
            .verify_detached(&rsa_cert, rfc5911::ID_DATA, payload)
            .unwrap(),
        DigestAlgorithm::Sha256
    );

    // 3. Detached signature without signedAttrs (-noattr per RFC 5652 §5.4)
    let noattr_si = SignerInfoBuilder::new_without_signed_attributes(
        SignerIdentifier::from(&ec_cert),
        AlgorithmIdentifierOwned {
            oid: rfc5912::ID_SHA_256,
            parameters: None,
        },
        &econtent,
        Some(payload),
    )
    .unwrap();
    let ci_noattr = SignedDataBuilder::new(&econtent)
        .add_digest_algorithm(AlgorithmIdentifierOwned {
            oid: rfc5912::ID_SHA_256,
            parameters: None,
        })
        .unwrap()
        .add_signer_info::<_, p256::ecdsa::DerSignature>(noattr_si, &ec_key)
        .unwrap()
        .build()
        .unwrap();
    let sd_noattr = SignedData::<x509_cert::certificate::Rfc5280>::from_ber_or_content_info(
        &ci_noattr.to_der().unwrap(),
    )
    .unwrap();
    let si_noattr = sd_noattr.signer_infos.0.get(0).unwrap();
    assert!(si_noattr.signed_attrs.is_none());
    assert_eq!(
        si_noattr
            .verify_detached(&ec_cert, rfc5911::ID_DATA, payload)
            .unwrap(),
        DigestAlgorithm::Sha256
    );
}
