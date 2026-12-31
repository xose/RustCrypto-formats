#![cfg(all(feature = "verify", feature = "builder"))]

use core::str::FromStr;
use core::time::Duration;
use der::{DateTime, Decode, Encode};
use p256::ecdsa::SigningKey as P256SigningKey;
use p256::elliptic_curve::Generate;
use rsa::pkcs1v15;
use spki::{SubjectPublicKeyInfoOwned, SubjectPublicKeyInfoRef};
use x509_cert::{
    Certificate,
    builder::{Builder, CertificateBuilder, profile::BuilderProfile},
    certificate::TbsCertificate,
    ext::{
        Extension, ToExtension,
        pkix::{BasicConstraints, KeyUsage, KeyUsages},
    },
    name::Name,
    serial_number::SerialNumber,
    time::Validity,
    verify::{VerifyConfig, VerifyError, validate_public_key, verify_chain},
};

struct TestProfile {
    subject: Name,
    issuer: Option<Name>,
    bc: Option<(bool, Option<u32>)>,
    key_usage: Option<KeyUsage>,
}

impl BuilderProfile for TestProfile {
    fn get_issuer(&self, subject: &Name) -> Name {
        self.issuer.clone().unwrap_or_else(|| subject.clone())
    }

    fn get_subject(&self) -> Name {
        self.subject.clone()
    }

    fn build_extensions(
        &self,
        _spk: SubjectPublicKeyInfoRef<'_>,
        _issuer_spk: SubjectPublicKeyInfoRef<'_>,
        tbs: &TbsCertificate,
    ) -> x509_cert::builder::Result<Vec<Extension>> {
        let mut exts = Vec::new();
        if let Some((ca, path_len_constraint)) = self.bc {
            exts.push(
                BasicConstraints {
                    ca,
                    path_len_constraint,
                }
                .to_extension(tbs.subject(), &exts)?,
            );
        }
        if let Some(ku) = self.key_usage {
            exts.push(ku.to_extension(tbs.subject(), &exts)?);
        }
        Ok(exts)
    }
}

fn build_cert(
    subject_str: &str,
    issuer_cert: Option<&Certificate>,
    subject_spki: SubjectPublicKeyInfoOwned,
    signer: &P256SigningKey,
    serial: u32,
    bc: Option<(bool, Option<u32>)>,
    key_usage: Option<KeyUsage>,
) -> Certificate {
    let profile = TestProfile {
        subject: Name::from_str(subject_str).unwrap(),
        issuer: issuer_cert.map(|ca| ca.tbs_certificate().subject().clone()),
        bc,
        key_usage,
    };
    let validity = Validity::from_now(Duration::from_secs(3600)).unwrap();
    let builder =
        CertificateBuilder::new(profile, SerialNumber::from(serial), validity, subject_spki)
            .unwrap();
    let cert = builder
        .build::<_, p256::ecdsa::DerSignature>(signer)
        .unwrap();
    // Round-trip through DER so `raw_tbs` is populated just like wire certs.
    Certificate::from_der(&cert.to_der().unwrap()).unwrap()
}

#[test]
fn verify_chain_basic_constraints_pathlen_and_partial_chain() {
    let root_key = P256SigningKey::generate();
    let root_spki = SubjectPublicKeyInfoOwned::from_key(root_key.verifying_key()).unwrap();
    let root = build_cert(
        "CN=Test Root CA",
        None,
        root_spki,
        &root_key,
        1,
        Some((true, None)),
        Some(KeyUsage(KeyUsages::KeyCertSign | KeyUsages::CRLSign)),
    );
    validate_public_key(root.tbs_certificate().subject_public_key_info()).unwrap();

    let sub0_key = P256SigningKey::generate();
    let sub0_spki = SubjectPublicKeyInfoOwned::from_key(sub0_key.verifying_key()).unwrap();
    let sub0 = build_cert(
        "CN=Test Sub0 CA",
        Some(&root),
        sub0_spki,
        &root_key,
        2,
        Some((true, Some(0))),
        Some(KeyUsage(KeyUsages::KeyCertSign.into())),
    );

    let leaf_ok_key = P256SigningKey::generate();
    let leaf_ok_spki = SubjectPublicKeyInfoOwned::from_key(leaf_ok_key.verifying_key()).unwrap();
    let leaf_ok = build_cert(
        "CN=Leaf OK",
        Some(&sub0),
        leaf_ok_spki,
        &sub0_key,
        3,
        Some((false, None)),
        Some(KeyUsage(KeyUsages::DigitalSignature.into())),
    );

    let sub_bad_key = P256SigningKey::generate();
    let sub_bad_spki = SubjectPublicKeyInfoOwned::from_key(sub_bad_key.verifying_key()).unwrap();
    let sub_bad = build_cert(
        "CN=Test SubBad CA",
        Some(&sub0),
        sub_bad_spki,
        &sub0_key,
        4,
        Some((true, Some(0))),
        Some(KeyUsage(KeyUsages::KeyCertSign.into())),
    );

    let leaf_bad_key = P256SigningKey::generate();
    let leaf_bad_spki = SubjectPublicKeyInfoOwned::from_key(leaf_bad_key.verifying_key()).unwrap();
    let leaf_bad = build_cert(
        "CN=Leaf Bad",
        Some(&sub_bad),
        leaf_bad_spki,
        &sub_bad_key,
        5,
        Some((false, None)),
        None,
    );

    let no_bc_key = P256SigningKey::generate();
    let no_bc_spki = SubjectPublicKeyInfoOwned::from_key(no_bc_key.verifying_key()).unwrap();
    let no_bc = build_cert(
        "CN=NoBC Inter",
        Some(&root),
        no_bc_spki,
        &root_key,
        6,
        None,
        None,
    );

    let forged_key = P256SigningKey::generate();
    let forged_spki = SubjectPublicKeyInfoOwned::from_key(forged_key.verifying_key()).unwrap();
    let forged = build_cert(
        "CN=Forged Leaf",
        Some(&no_bc),
        forged_spki,
        &no_bc_key,
        7,
        Some((false, None)),
        None,
    );

    let cfg = VerifyConfig::default().with_partial_chain(true);

    // 1. Valid pathLen=0 sub-CA -> OK
    let chain = verify_chain(
        &leaf_ok,
        core::slice::from_ref(&sub0),
        core::slice::from_ref(&root),
        &cfg,
    )
    .unwrap();
    assert_eq!(chain.len(), 3);

    // 2. Violated pathLen=0 -> PathLenConstraintExceeded
    let err = verify_chain(
        &leaf_bad,
        &[sub_bad, sub0.clone()],
        core::slice::from_ref(&root),
        &cfg,
    )
    .unwrap_err();
    assert_eq!(err, VerifyError::PathLenConstraintExceeded);

    // 3. Non-CA intermediate without BasicConstraints -> NotACa
    let err = verify_chain(&forged, &[no_bc], core::slice::from_ref(&root), &cfg).unwrap_err();
    assert_eq!(err, VerifyError::NotACa);

    // 4. Direct non-CA leaf trust anchor succeeds with partial_chain=true, fails with partial_chain=false
    let direct = verify_chain(&leaf_ok, &[], core::slice::from_ref(&leaf_ok), &cfg).unwrap();
    assert_eq!(direct.len(), 1);
    let strict = VerifyConfig::default();
    assert!(verify_chain(&leaf_ok, &[], core::slice::from_ref(&leaf_ok), &strict).is_err());

    // 5. Validity time check works when enabled and is skipped when check_time is None
    let expired_cfg = cfg
        .clone()
        .with_time(DateTime::new(2099, 1, 1, 0, 0, 0).unwrap());
    assert_eq!(
        verify_chain(
            &leaf_ok,
            core::slice::from_ref(&sub0),
            core::slice::from_ref(&root),
            &expired_cfg
        )
        .unwrap_err(),
        VerifyError::Expired
    );
}

#[test]
fn verify_rsa_pkcs1v15_self_signed_certificate() {
    let mut rng = rand::rng();
    let priv_key = rsa::PrivateKey::new(&mut rng, 2048).unwrap();
    let signing_key = pkcs1v15::SigningKey::<sha2::Sha256>::new(priv_key);
    let pub_key = rsa::PublicKey::from(signing_key.as_ref());
    let spki = SubjectPublicKeyInfoOwned::from_key(&pub_key).unwrap();
    let profile = TestProfile {
        subject: Name::from_str("CN=RSA Test Root").unwrap(),
        issuer: None,
        bc: Some((true, None)),
        key_usage: None,
    };
    let validity = Validity::from_now(Duration::from_secs(3600)).unwrap();
    let builder =
        CertificateBuilder::new(profile, SerialNumber::from(10u32), validity, spki).unwrap();
    let cert = builder
        .build::<_, pkcs1v15::Signature>(&signing_key)
        .unwrap();
    let decoded = Certificate::from_der(&cert.to_der().unwrap()).unwrap();

    validate_public_key(decoded.tbs_certificate().subject_public_key_info()).unwrap();
    decoded.verify_signature_by(&decoded).unwrap();
    let chain = verify_chain(
        &decoded,
        &[],
        core::slice::from_ref(&decoded),
        &VerifyConfig::default(),
    )
    .unwrap();
    assert_eq!(chain.len(), 1);
}
