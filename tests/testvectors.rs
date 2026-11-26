use composite_signatures::{
    ID_MLDSA44_ECDSA_P256_SHA256, ID_MLDSA44_ED25519_SHA512, ID_MLDSA44_RSA2048_PKCS15_SHA256, ID_MLDSA44_RSA2048_PSS_SHA256, ID_MLDSA65_ECDSA_BP256_SHA512, ID_MLDSA65_ECDSA_P256_SHA512, ID_MLDSA65_ECDSA_P384_SHA512, ID_MLDSA65_ED25519_SHA512, ID_MLDSA65_RSA3072_PKCS15_SHA512,
    ID_MLDSA65_RSA3072_PSS_SHA512, ID_MLDSA65_RSA4096_PKCS15_SHA512, ID_MLDSA65_RSA4096_PSS_SHA512, ID_MLDSA87_ECDSA_BP384_SHA512, ID_MLDSA87_ECDSA_P384_SHA512, ID_MLDSA87_ECDSA_P521_SHA512, ID_MLDSA87_ED448_SHAKE256, ID_MLDSA87_RSA3072_PSS_SHA512, ID_MLDSA87_RSA4096_PSS_SHA512, SignerWithContext,
    ToBytes, VerifierWithContext, mldsa44_ed25519, mldsa44_p256, mldsa44_rsa2048_pkcs15, mldsa44_rsa2048_pss, mldsa65_bp256, mldsa65_ed25519, mldsa65_p256, mldsa65_p384, mldsa65_rsa3072_pkcs15, mldsa65_rsa3072_pss, mldsa65_rsa4096_pkcs15, mldsa65_rsa4096_pss, mldsa87_bp384, mldsa87_ed448,
    mldsa87_p384, mldsa87_p521, mldsa87_rsa3072_pss, mldsa87_rsa4096_pss,
};
use ml_dsa::{Generate, KeyInit, Keypair, MlDsa44, MlDsa65, MlDsa87, SignatureEncoding, Signer, Verifier};
use pkcs8::der::{Decode, Encode};
use pkcs8::spki::{AlgorithmIdentifier, SignatureAlgorithmIdentifier};
use rand::rngs::SysRng;
use rsa::pkcs8::{DecodePrivateKey, DecodePublicKey, EncodePrivateKey, EncodePublicKey};
use sec1::der::oid::db::fips204::{ID_ML_DSA_44, ID_ML_DSA_65, ID_ML_DSA_87};
use serde::Deserialize;
use serde_with::{base64::Base64, serde_as};
use shake::Update;
use signature::{DigestVerifier, MultipartVerifier, RandomizedSigner};

#[serde_as]
#[derive(Deserialize, Debug, PartialEq)]
struct TestVector {
    #[serde_as(as = "Base64")]
    m: Vec<u8>,
    #[serde_as(as = "Base64")]
    ctx: Vec<u8>,
    tests: Vec<Test>,
}

#[allow(non_snake_case)]
#[serde_as]
#[derive(Deserialize, Debug, PartialEq)]
struct Test {
    tcId: String,
    #[serde_as(as = "Base64")]
    pk: Vec<u8>,
    #[serde_as(as = "Base64")]
    x5c: Vec<u8>,
    #[serde_as(as = "Base64")]
    sk: Vec<u8>,
    #[serde_as(as = "Base64")]
    sk_pkcs8: Vec<u8>,
    #[serde_as(as = "Base64")]
    s: Vec<u8>,
    #[serde_as(as = "Base64")]
    sWithContext: Vec<u8>,
}

/// Test vectors are from RFC 10073
const RAW_JSON: &str = include_str!("testvectors.json");

#[test]
fn context_length_is_limited_to_one_byte() {
    let signing_key = mldsa44_ed25519::SigningKey::generate();
    let verifying_key = signing_key.verifying_key();
    let message = b"context length validation";
    let maximum_context = [0u8; u8::MAX as usize];
    let signature = signing_key.try_sign_with_context(message, &maximum_context).unwrap();

    verifying_key.verify_with_context(message, &maximum_context, &signature).unwrap();

    let oversized_context = [0u8; u8::MAX as usize + 1];
    assert!(signing_key.try_sign_with_context(message, &oversized_context).is_err());
    assert!(verifying_key.verify_with_context(message, &oversized_context, &signature).is_err());
}

#[test]
fn test_with_embedded_json() {
    let vector: TestVector = serde_json::from_str(RAW_JSON).expect("Failed to parse test vector JSON");

    let test0 = &vector.tests[0];
    assert_eq!(test0.tcId, "id-ML-DSA-44");
    let verifier = ml_dsa::VerifyingKey::<MlDsa44>::new(test0.pk.as_slice().try_into().unwrap());
    let signature = ml_dsa::Signature::<MlDsa44>::decode(test0.s.as_slice().try_into().unwrap()).unwrap();
    verifier.verify(vector.m.as_slice(), &signature).unwrap();
    verifier.multipart_verify(&[&[], vector.m.as_slice()], &signature).unwrap();
    verifier
        .verify_digest(
            |d| {
                d.update(vector.m.as_slice());
                Ok(())
            },
            &signature,
        )
        .unwrap();
    let signer = ml_dsa::SigningKey::<MlDsa44>::new_from_slice(test0.sk.as_slice()).unwrap();
    assert_eq!(signer.verifying_key(), verifier);
    let signer_pkcs8 = ml_dsa::SigningKey::<MlDsa44>::from_pkcs8_der(test0.sk_pkcs8.as_slice()).unwrap();
    assert_eq!(signer_pkcs8.to_pkcs8_der().unwrap().as_bytes(), test0.sk_pkcs8.as_slice());
    assert_eq!(signer_pkcs8.verifying_key(), verifier);
    let x509 = x509_cert::Certificate::from_der(&test0.x5c).unwrap();
    assert_eq!(x509.tbs_certificate().subject_public_key_info().subject_public_key.as_bytes().unwrap(), verifier.encode().as_slice());
    assert_eq!(x509.tbs_certificate().subject_public_key_info().to_der().unwrap(), verifier.to_public_key_der().unwrap().as_bytes());
    assert_eq!(x509.tbs_certificate().subject_public_key_info().to_der().unwrap(), verifier.to_public_key_der().unwrap().as_bytes());

    assert_eq!(x509.tbs_certificate().subject_public_key_info().algorithm, AlgorithmIdentifier { oid: ID_ML_DSA_44, parameters: None });
    assert_eq!(ml_dsa::VerifyingKey::<MlDsa44>::SIGNATURE_ALGORITHM_IDENTIFIER, AlgorithmIdentifier { oid: ID_ML_DSA_44, parameters: None });
    verifier.verify(&x509.tbs_certificate().to_der().unwrap(), &ml_dsa::Signature::<MlDsa44>::decode(x509.signature().raw_bytes().try_into().unwrap()).unwrap()).unwrap();
    verifier.verify_with_context(vector.m.as_slice(), vector.ctx.as_slice(), &ml_dsa::Signature::<MlDsa44>::decode(test0.sWithContext.as_slice().try_into().unwrap()).unwrap());

    let test1 = &vector.tests[1];
    assert_eq!(test1.tcId, "id-ML-DSA-65");
    let verifier = ml_dsa::VerifyingKey::<MlDsa65>::new(test1.pk.as_slice().try_into().unwrap());
    let signature = ml_dsa::Signature::<MlDsa65>::decode(test1.s.as_slice().try_into().unwrap()).unwrap();
    verifier.verify(vector.m.as_slice(), &signature).unwrap();
    verifier.multipart_verify(&[&[], vector.m.as_slice()], &signature).unwrap();
    verifier
        .verify_digest(
            |d| {
                d.update(vector.m.as_slice());
                Ok(())
            },
            &signature,
        )
        .unwrap();

    let signer = ml_dsa::SigningKey::<MlDsa65>::from_seed(test1.sk.as_slice().try_into().unwrap());
    assert_eq!(signer.verifying_key(), verifier);
    let signer_pkcs8 = ml_dsa::SigningKey::<MlDsa65>::from_pkcs8_der(test1.sk_pkcs8.as_slice()).unwrap();
    assert_eq!(signer_pkcs8.to_pkcs8_der().unwrap().as_bytes(), test1.sk_pkcs8.as_slice());
    assert_eq!(signer_pkcs8.verifying_key(), verifier);
    let x509 = x509_cert::Certificate::from_der(&test1.x5c).unwrap();
    assert_eq!(x509.tbs_certificate().subject_public_key_info().subject_public_key.as_bytes().unwrap(), verifier.encode().as_slice());
    assert_eq!(x509.tbs_certificate().subject_public_key_info().to_der().unwrap(), verifier.to_public_key_der().unwrap().as_bytes());
    assert_eq!(x509.tbs_certificate().subject_public_key_info().algorithm, AlgorithmIdentifier { oid: ID_ML_DSA_65, parameters: None });
    verifier.verify(&x509.tbs_certificate().to_der().unwrap(), &ml_dsa::Signature::decode(x509.signature().raw_bytes().try_into().unwrap()).unwrap()).unwrap();
    verifier.verify_with_context(vector.m.as_slice(), vector.ctx.as_slice(), &ml_dsa::Signature::decode(test1.sWithContext.as_slice().try_into().unwrap()).unwrap());

    let test2 = &vector.tests[2];
    assert_eq!(test2.tcId, "id-ML-DSA-87");
    let verifier = ml_dsa::VerifyingKey::<MlDsa87>::new(test2.pk.as_slice().try_into().unwrap());
    let signature = ml_dsa::Signature::<MlDsa87>::decode(test2.s.as_slice().try_into().unwrap()).unwrap();
    verifier.verify(vector.m.as_slice(), &signature).unwrap();
    verifier.multipart_verify(&[&[], vector.m.as_slice()], &signature).unwrap();
    verifier
        .verify_digest(
            |d| {
                d.update(vector.m.as_slice());
                Ok(())
            },
            &signature,
        )
        .unwrap();

    let signer = ml_dsa::SigningKey::<MlDsa87>::from_seed(test2.sk.as_slice().try_into().unwrap());
    assert_eq!(signer.verifying_key(), verifier);
    let signer_pkcs8 = ml_dsa::SigningKey::<MlDsa87>::from_pkcs8_der(test2.sk_pkcs8.as_slice()).unwrap();
    assert_eq!(signer_pkcs8.to_pkcs8_der().unwrap().as_bytes(), test2.sk_pkcs8.as_slice());
    assert_eq!(signer_pkcs8.verifying_key(), verifier);
    let x509 = x509_cert::Certificate::from_der(&test2.x5c).unwrap();
    assert_eq!(x509.tbs_certificate().subject_public_key_info().subject_public_key.as_bytes().unwrap(), verifier.encode().as_slice());
    assert_eq!(x509.tbs_certificate().subject_public_key_info().to_der().unwrap(), verifier.to_public_key_der().unwrap().as_bytes());
    assert_eq!(x509.tbs_certificate().subject_public_key_info().algorithm, AlgorithmIdentifier { oid: ID_ML_DSA_87, parameters: None });
    verifier.verify(&x509.tbs_certificate().to_der().unwrap(), &ml_dsa::Signature::decode(x509.signature().raw_bytes().try_into().unwrap()).unwrap()).unwrap();
    verifier.verify_with_context(vector.m.as_slice(), vector.ctx.as_slice(), &ml_dsa::Signature::decode(test2.sWithContext.as_slice().try_into().unwrap()).unwrap());
}
#[test]
fn test_with_embedded_json_a() {
    let vector: TestVector = serde_json::from_str(RAW_JSON).expect("Failed to parse test vector JSON");

    let test3 = &vector.tests[3];
    assert_eq!(test3.tcId, "id-MLDSA44-RSA2048-PSS-SHA256");
    let sk = test3.sk.as_slice();
    let verifier = mldsa44_rsa2048_pss::VerifyingKey::new_from_slice(test3.pk.as_slice()).unwrap();
    let signature2 = mldsa44_rsa2048_pss::Signature::try_from(test3.s.as_slice()).unwrap();
    assert_eq!(signature2.to_bytes().as_slice(), test3.s.as_slice());
    verifier.verify(vector.m.as_slice(), &signature2).unwrap();
    verifier.multipart_verify(&[&[], vector.m.as_slice()], &signature2).unwrap();
    //verifier.verify_digest(|d|Ok(d.update(vector.m.as_slice())), &signature2).unwrap();
    let signing_key = mldsa44_rsa2048_pss::SigningKey::new_from_slice(sk).unwrap();
    let signature = signing_key.try_sign(vector.m.as_slice()).unwrap();
    assert_eq!(signature.encoded_len(), test3.s.as_slice().len());
    verifier.verify(vector.m.as_slice(), &signature).unwrap();
    assert_eq!(signing_key.verifying_key(), verifier);
    assert_eq!(signing_key.to_bytes().as_slice(), &test3.sk);
    assert_eq!(signing_key.verifying_key().to_bytes().as_ref(), test3.pk);
    let signing_key2 = mldsa44_rsa2048_pss::SigningKey::generate();
    let signature = signing_key2.try_sign(&vector.m).unwrap();
    signing_key2.verifying_key().verify(&vector.m, &signature).unwrap();
    let signer_pkcs8 = mldsa44_rsa2048_pss::SigningKey::from_pkcs8_der(test3.sk_pkcs8.as_slice()).unwrap();
    assert_eq!(signer_pkcs8.verifying_key(), verifier);
    let x509 = x509_cert::Certificate::from_der(&test3.x5c).unwrap();
    assert_eq!(x509.tbs_certificate().subject_public_key_info().subject_public_key.as_bytes().unwrap(), verifier.to_bytes().as_ref());
    assert_eq!(x509.tbs_certificate().subject_public_key_info().to_der().unwrap(), verifier.to_public_key_der().unwrap().as_bytes());
    assert_eq!(mldsa44_rsa2048_pss::VerifyingKey::from_public_key_der(&x509.tbs_certificate().subject_public_key_info().to_der().unwrap()).unwrap(), verifier);
    assert_eq!(x509.tbs_certificate().subject_public_key_info().algorithm, AlgorithmIdentifier { oid: ID_MLDSA44_RSA2048_PSS_SHA256, parameters: None });
    verifier.verify(&x509.tbs_certificate().to_der().unwrap(), &mldsa44_rsa2048_pss::Signature::try_from(x509.signature().raw_bytes()).unwrap()).unwrap();
    verifier.verify_with_context(vector.m.as_slice(), vector.ctx.as_slice(), &mldsa44_rsa2048_pss::Signature::try_from(test3.sWithContext.as_slice()).unwrap()).unwrap();

    let test4 = &vector.tests[4];
    assert_eq!(test4.tcId, "id-MLDSA44-RSA2048-PKCS15-SHA256");
    let verifier = mldsa44_rsa2048_pkcs15::VerifyingKey::new_from_slice(test4.pk.as_slice()).unwrap();
    let signature = mldsa44_rsa2048_pkcs15::Signature::try_from(test4.s.as_slice()).unwrap();
    assert_eq!(signature.to_bytes().as_slice(), test4.s.as_slice());
    verifier.verify(vector.m.as_slice(), &signature).unwrap();
    verifier.multipart_verify(&[&[], vector.m.as_slice()], &signature).unwrap();
    //verifier.verify_digest(|d|Ok(d.update(vector.m.as_slice())), &signature).unwrap();
    let signing_key = mldsa44_rsa2048_pkcs15::SigningKey::new_from_slice(test4.sk.as_slice()).unwrap();
    assert_eq!(signing_key.to_bytes().as_slice(), &test4.sk);
    assert_eq!(signing_key.verifying_key(), verifier);
    assert_eq!(signing_key.verifying_key().to_bytes().as_ref(), test4.pk);
    let signing_key2 = mldsa44_rsa2048_pkcs15::SigningKey::generate();
    //let signature = signing_key2.try_sign(&vector.m).unwrap();
    let signature = signing_key2.try_sign_with_rng(&mut SysRng, &vector.m).unwrap();
    signing_key2.verifying_key().verify(&vector.m, &signature).unwrap();
    let signer_pkcs8 = mldsa44_rsa2048_pkcs15::SigningKey::from_pkcs8_der(test4.sk_pkcs8.as_slice()).unwrap();
    assert_eq!(signer_pkcs8.to_pkcs8_der().unwrap().as_bytes(), test4.sk_pkcs8.as_slice());
    assert_eq!(signer_pkcs8.verifying_key(), verifier);
    let x509 = x509_cert::Certificate::from_der(&test4.x5c).unwrap();
    assert_eq!(x509.tbs_certificate().subject_public_key_info().subject_public_key.as_bytes().unwrap(), verifier.to_bytes().as_ref());
    assert_eq!(x509.tbs_certificate().subject_public_key_info().to_der().unwrap(), verifier.to_public_key_der().unwrap().as_bytes());
    assert_eq!(mldsa44_rsa2048_pkcs15::VerifyingKey::from_public_key_der(&x509.tbs_certificate().subject_public_key_info().to_der().unwrap()).unwrap(), verifier);
    assert_eq!(
        x509.tbs_certificate().subject_public_key_info().algorithm,
        AlgorithmIdentifier {
            oid: ID_MLDSA44_RSA2048_PKCS15_SHA256,
            parameters: None
        }
    );
    verifier.verify(&x509.tbs_certificate().to_der().unwrap(), &mldsa44_rsa2048_pkcs15::Signature::try_from(x509.signature().raw_bytes()).unwrap()).unwrap();
    verifier.verify_with_context(vector.m.as_slice(), vector.ctx.as_slice(), &mldsa44_rsa2048_pkcs15::Signature::try_from(test4.sWithContext.as_slice()).unwrap()).unwrap();

    let test5 = &vector.tests[5];
    assert_eq!(test5.tcId, "id-MLDSA44-Ed25519-SHA512");
    let verifier = mldsa44_ed25519::VerifyingKey::new_from_slice(test5.pk.as_slice()).unwrap();
    let signature3 = mldsa44_ed25519::Signature::try_from(test5.s.as_slice()).unwrap();
    assert_eq!(signature3.to_bytes().as_slice(), test5.s.as_slice());
    verifier.verify(vector.m.as_slice(), &signature3).unwrap();
    verifier.multipart_verify(&[&[], vector.m.as_slice()], &signature3).unwrap();
    let signing_key = mldsa44_ed25519::SigningKey::new_from_slice(test5.sk.as_slice()).unwrap();
    assert_eq!(signing_key.to_bytes().as_slice(), &test5.sk);
    assert_eq!(signing_key.verifying_key(), verifier);
    assert_eq!(signing_key.verifying_key().to_bytes().as_ref(), test5.pk);
    let signing_key2 = <mldsa44_ed25519::SigningKey as Generate>::generate();
    let signature = signing_key2.try_sign(&vector.m).unwrap();
    signing_key2.verifying_key().verify(&vector.m, &signature).unwrap();
    let signer_pkcs8 = mldsa44_ed25519::SigningKey::from_pkcs8_der(test5.sk_pkcs8.as_slice()).unwrap();
    assert_eq!(signer_pkcs8.to_pkcs8_der().unwrap().as_bytes(), test5.sk_pkcs8.as_slice());
    assert_eq!(signer_pkcs8.verifying_key(), verifier);
    let x509 = x509_cert::Certificate::from_der(&test5.x5c).unwrap();
    assert_eq!(x509.tbs_certificate().subject_public_key_info().subject_public_key.as_bytes().unwrap(), verifier.to_bytes().as_slice());
    assert_eq!(x509.tbs_certificate().subject_public_key_info().algorithm, AlgorithmIdentifier { oid: ID_MLDSA44_ED25519_SHA512, parameters: None });
    assert_eq!(mldsa44_ed25519::VerifyingKey::from_public_key_der(&x509.tbs_certificate().subject_public_key_info().to_der().unwrap()).unwrap(), verifier);
    verifier.verify(&x509.tbs_certificate().to_der().unwrap(), &mldsa44_ed25519::Signature::try_from(x509.signature().raw_bytes()).unwrap()).unwrap();
    verifier.verify_with_context(vector.m.as_slice(), &vector.ctx, &mldsa44_ed25519::Signature::try_from(test5.sWithContext.as_slice()).unwrap()).unwrap();

    let test6 = &vector.tests[6];
    assert_eq!(test6.tcId, "id-MLDSA44-ECDSA-P256-SHA256");
    let verifier = mldsa44_p256::VerifyingKey::new_from_slice(test6.pk.as_slice()).unwrap();
    let signature = mldsa44_p256::Signature::try_from(test6.s.as_slice()).unwrap();
    assert_eq!(signature.to_bytes().as_ref(), test6.s.as_slice());
    verifier.verify(vector.m.as_slice(), &signature).unwrap();
    verifier.multipart_verify(&[&[], vector.m.as_slice()], &signature).unwrap();
    let signing_key = mldsa44_p256::SigningKey::new_from_slice(test6.sk.as_slice()).unwrap();
    assert_eq!(signing_key.to_bytes().as_slice(), &test6.sk);
    assert_eq!(signing_key.verifying_key(), verifier);
    assert_eq!(signing_key.verifying_key().to_bytes().as_ref(), test6.pk);
    let signing_key2 = mldsa44_p256::SigningKey::generate();
    //let signature = signing_key2.try_sign(&vector.m).unwrap();
    let signature = signing_key2.try_sign_with_rng(&mut SysRng, &vector.m).unwrap();
    signing_key2.verifying_key().verify(&vector.m, &signature).unwrap();
    let signer_pkcs8 = mldsa44_p256::SigningKey::from_pkcs8_der(test6.sk_pkcs8.as_slice()).unwrap();
    assert_eq!(signer_pkcs8.to_pkcs8_der().unwrap().as_bytes(), test6.sk_pkcs8.as_slice());
    assert_eq!(signer_pkcs8.verifying_key(), verifier);
    let x509 = x509_cert::Certificate::from_der(&test6.x5c).unwrap();
    assert_eq!(x509.tbs_certificate().subject_public_key_info().subject_public_key.as_bytes().unwrap(), verifier.to_bytes().as_slice());
    assert_eq!(x509.tbs_certificate().subject_public_key_info().to_der().unwrap(), verifier.to_public_key_der().unwrap().as_bytes());
    assert_eq!(mldsa44_p256::VerifyingKey::from_public_key_der(&x509.tbs_certificate().subject_public_key_info().to_der().unwrap()).unwrap(), verifier);
    assert_eq!(x509.tbs_certificate().subject_public_key_info().algorithm, AlgorithmIdentifier { oid: ID_MLDSA44_ECDSA_P256_SHA256, parameters: None });
    verifier.verify(&x509.tbs_certificate().to_der().unwrap(), &mldsa44_p256::Signature::try_from(x509.signature().raw_bytes()).unwrap()).unwrap();
    verifier.verify_with_context(&vector.m, &vector.ctx, &mldsa44_p256::Signature::try_from(test6.sWithContext.as_slice()).unwrap()).unwrap();

    let test7 = &vector.tests[7];
    assert_eq!(test7.tcId, "id-MLDSA65-RSA3072-PSS-SHA512");
    let verifier = mldsa65_rsa3072_pss::VerifyingKey::new_from_slice(test7.pk.as_slice()).unwrap();
    let signature = mldsa65_rsa3072_pss::Signature::try_from(test7.s.as_slice()).unwrap();
    assert_eq!(signature.to_bytes().as_slice(), test7.s.as_slice());
    verifier.verify(vector.m.as_slice(), &signature).unwrap();
    verifier.multipart_verify(&[&[], vector.m.as_slice()], &signature).unwrap();
    let signing_key = mldsa65_rsa3072_pss::SigningKey::new_from_slice(test7.sk.as_slice()).unwrap();
    assert_eq!(signing_key.to_bytes().as_slice(), &test7.sk);
    assert_eq!(signing_key.verifying_key(), verifier);
    assert_eq!(signing_key.verifying_key().to_bytes().as_ref(), test7.pk);
    let signing_key2 = mldsa65_rsa3072_pss::SigningKey::generate();
    let signature = signing_key2.try_sign(&vector.m).unwrap();
    assert_eq!(signature.encoded_len(), test7.s.as_slice().len());
    signing_key2.verifying_key().verify(&vector.m, &signature).unwrap();
    let signer_pkcs8 = mldsa65_rsa3072_pss::SigningKey::from_pkcs8_der(test7.sk_pkcs8.as_slice()).unwrap();
    assert_eq!(signer_pkcs8.verifying_key(), verifier);
    let x509 = x509_cert::Certificate::from_der(&test7.x5c).unwrap();
    assert_eq!(x509.tbs_certificate().subject_public_key_info().subject_public_key.as_bytes().unwrap(), verifier.to_bytes().as_ref());
    assert_eq!(x509.tbs_certificate().subject_public_key_info().to_der().unwrap(), verifier.to_public_key_der().unwrap().as_bytes());
    assert_eq!(mldsa65_rsa3072_pss::VerifyingKey::from_public_key_der(&x509.tbs_certificate().subject_public_key_info().to_der().unwrap()).unwrap(), verifier);
    assert_eq!(x509.tbs_certificate().subject_public_key_info().algorithm, AlgorithmIdentifier { oid: ID_MLDSA65_RSA3072_PSS_SHA512, parameters: None });
    verifier.verify(&x509.tbs_certificate().to_der().unwrap(), &mldsa65_rsa3072_pss::Signature::try_from(x509.signature().raw_bytes()).unwrap()).unwrap();
    verifier.verify_with_context(&vector.m, &vector.ctx, &mldsa65_rsa3072_pss::Signature::try_from(test7.sWithContext.as_slice()).unwrap()).unwrap();

    let test8 = &vector.tests[8];
    assert_eq!(test8.tcId, "id-MLDSA65-RSA3072-PKCS15-SHA512");
    let sk = test8.sk.as_slice();
    //let signer = ml_dsa::SigningKey::<MlDsa87>::from_seed(&sk.try_into().unwrap());
    //let verifier = signer.verifying_key();
    let verifier = mldsa65_rsa3072_pkcs15::VerifyingKey::new_from_slice(test8.pk.as_slice()).unwrap();
    //verifier.set_context(&vector.ctx);
    let signature = mldsa65_rsa3072_pkcs15::Signature::try_from(test8.s.as_slice()).unwrap();
    assert_eq!(signature.to_bytes().as_slice(), test8.s.as_slice());

    verifier.verify(vector.m.as_slice(), &signature).unwrap();
    verifier.multipart_verify(&[&[], vector.m.as_slice()], &signature).unwrap();
    let signing_key = mldsa65_rsa3072_pkcs15::SigningKey::new_from_slice(sk).unwrap();
    assert_eq!(signing_key.to_bytes().as_slice(), &test8.sk);
    assert_eq!(signing_key.verifying_key(), verifier);
    assert_eq!(signing_key.verifying_key().to_bytes().as_ref(), test8.pk);
    let signing_key2 = mldsa65_rsa3072_pkcs15::SigningKey::generate();
    let signature = signing_key2.try_sign(&vector.m).unwrap();
    signing_key2.verifying_key().verify(&vector.m, &signature).unwrap();
    let signer_pkcs8 = mldsa65_rsa3072_pkcs15::SigningKey::from_pkcs8_der(test8.sk_pkcs8.as_slice()).unwrap();
    assert_eq!(signer_pkcs8.to_pkcs8_der().unwrap().as_bytes(), test8.sk_pkcs8.as_slice());
    assert_eq!(signer_pkcs8.verifying_key(), verifier);
    let x509 = x509_cert::Certificate::from_der(&test8.x5c).unwrap();
    assert_eq!(x509.tbs_certificate().subject_public_key_info().subject_public_key.as_bytes().unwrap(), verifier.to_bytes().as_ref());
    assert_eq!(x509.tbs_certificate().subject_public_key_info().to_der().unwrap(), verifier.to_public_key_der().unwrap().as_bytes());
    assert_eq!(mldsa65_rsa3072_pkcs15::VerifyingKey::from_public_key_der(&x509.tbs_certificate().subject_public_key_info().to_der().unwrap()).unwrap(), verifier);
    assert_eq!(
        x509.tbs_certificate().subject_public_key_info().algorithm,
        AlgorithmIdentifier {
            oid: ID_MLDSA65_RSA3072_PKCS15_SHA512,
            parameters: None
        }
    );
    verifier.verify(&x509.tbs_certificate().to_der().unwrap(), &mldsa65_rsa3072_pkcs15::Signature::try_from(x509.signature().raw_bytes()).unwrap()).unwrap();
    verifier.verify_with_context(&vector.m, &vector.ctx, &mldsa65_rsa3072_pkcs15::Signature::try_from(test8.sWithContext.as_slice()).unwrap()).unwrap();
}

#[test]
fn test_with_embedded_json2() {
    let vector: TestVector = serde_json::from_str(RAW_JSON).expect("Failed to parse test vector JSON");

    let test9 = &vector.tests[9];
    assert_eq!(test9.tcId, "id-MLDSA65-RSA4096-PSS-SHA512");
    let verifier = mldsa65_rsa4096_pss::VerifyingKey::new_from_slice(test9.pk.as_slice()).unwrap();
    let signature = mldsa65_rsa4096_pss::Signature::try_from(test9.s.as_slice()).unwrap();
    assert_eq!(signature.to_bytes().as_slice(), test9.s.as_slice());

    verifier.verify(vector.m.as_slice(), &signature).unwrap();
    verifier.multipart_verify(&[&[], vector.m.as_slice()], &signature).unwrap();
    let signing_key = mldsa65_rsa4096_pss::SigningKey::new_from_slice(test9.sk.as_slice()).unwrap();
    assert_eq!(signing_key.to_bytes().as_slice(), &test9.sk);
    assert_eq!(signing_key.verifying_key(), verifier);
    assert_eq!(signing_key.verifying_key().to_bytes().as_ref(), test9.pk);
    let signing_key2 = mldsa65_rsa4096_pss::SigningKey::generate();
    let signature = signing_key2.try_sign(&vector.m).unwrap();
    signing_key2.verifying_key().verify(&vector.m, &signature).unwrap();
    let signer_pkcs8 = mldsa65_rsa4096_pss::SigningKey::from_pkcs8_der(test9.sk_pkcs8.as_slice()).unwrap();
    assert_eq!(signer_pkcs8.to_pkcs8_der().unwrap().as_bytes(), test9.sk_pkcs8.as_slice());

    assert_eq!(signer_pkcs8.verifying_key(), verifier);
    let x509 = x509_cert::Certificate::from_der(&test9.x5c).unwrap();
    assert_eq!(x509.tbs_certificate().subject_public_key_info().subject_public_key.as_bytes().unwrap(), verifier.to_bytes().as_ref());
    assert_eq!(x509.tbs_certificate().subject_public_key_info().to_der().unwrap(), verifier.to_public_key_der().unwrap().as_bytes());
    assert_eq!(mldsa65_rsa4096_pss::VerifyingKey::from_public_key_der(&x509.tbs_certificate().subject_public_key_info().to_der().unwrap()).unwrap(), verifier);
    assert_eq!(x509.tbs_certificate().subject_public_key_info().algorithm, AlgorithmIdentifier { oid: ID_MLDSA65_RSA4096_PSS_SHA512, parameters: None });
    verifier.verify(&x509.tbs_certificate().to_der().unwrap(), &mldsa65_rsa4096_pss::Signature::try_from(x509.signature().raw_bytes()).unwrap()).unwrap();

    let test10 = &vector.tests[10];
    assert_eq!(test10.tcId, "id-MLDSA65-RSA4096-PKCS15-SHA512");
    let verifier = mldsa65_rsa4096_pkcs15::VerifyingKey::new_from_slice(test10.pk.as_slice()).unwrap();
    let signature = mldsa65_rsa4096_pkcs15::Signature::try_from(test10.s.as_slice()).unwrap();
    assert_eq!(signature.to_bytes().as_slice(), test10.s.as_slice());

    verifier.verify(vector.m.as_slice(), &signature).unwrap();
    verifier.multipart_verify(&[&[], vector.m.as_slice()], &signature).unwrap();
    let signing_key = mldsa65_rsa4096_pkcs15::SigningKey::new_from_slice(test10.sk.as_slice()).unwrap();
    assert_eq!(signing_key.to_bytes().as_slice(), &test10.sk);
    assert_eq!(signing_key.verifying_key(), verifier);
    assert_eq!(signing_key.verifying_key().to_bytes().as_ref(), test10.pk);
    let signing_key2 = mldsa65_rsa4096_pkcs15::SigningKey::generate();
    let signature = signing_key2.try_sign(&vector.m).unwrap();
    signing_key2.verifying_key().verify(&vector.m, &signature).unwrap();
    let signer_pkcs8 = mldsa65_rsa4096_pkcs15::SigningKey::from_pkcs8_der(test10.sk_pkcs8.as_slice()).unwrap();
    assert_eq!(signer_pkcs8.to_pkcs8_der().unwrap().as_bytes(), test10.sk_pkcs8.as_slice());

    assert_eq!(signer_pkcs8.verifying_key(), verifier);
    let x509 = x509_cert::Certificate::from_der(&test10.x5c).unwrap();
    assert_eq!(x509.tbs_certificate().subject_public_key_info().subject_public_key.as_bytes().unwrap(), verifier.to_bytes().as_ref());
    assert_eq!(x509.tbs_certificate().subject_public_key_info().to_der().unwrap(), verifier.to_public_key_der().unwrap().as_bytes());
    assert_eq!(mldsa65_rsa4096_pkcs15::VerifyingKey::from_public_key_der(&x509.tbs_certificate().subject_public_key_info().to_der().unwrap()).unwrap(), verifier);
    assert_eq!(
        x509.tbs_certificate().subject_public_key_info().algorithm,
        AlgorithmIdentifier {
            oid: ID_MLDSA65_RSA4096_PKCS15_SHA512,
            parameters: None
        }
    );
    verifier.verify(&x509.tbs_certificate().to_der().unwrap(), &mldsa65_rsa4096_pkcs15::Signature::try_from(x509.signature().raw_bytes()).unwrap()).unwrap();

    let test11 = &vector.tests[11];
    assert_eq!(test11.tcId, "id-MLDSA65-ECDSA-P256-SHA512");
    let verifier = mldsa65_p256::VerifyingKey::new_from_slice(test11.pk.as_slice()).unwrap();
    let signature = mldsa65_p256::Signature::try_from(test11.s.as_slice()).unwrap();
    assert_eq!(signature.to_bytes().as_ref(), test11.s.as_slice());

    verifier.verify(vector.m.as_slice(), &signature).unwrap();
    verifier.multipart_verify(&[&[], vector.m.as_slice()], &signature).unwrap();
    let signing_key = mldsa65_p256::SigningKey::new_from_slice(test11.sk.as_slice()).unwrap();
    assert_eq!(signing_key.to_bytes().as_slice(), &test11.sk);
    assert_eq!(signing_key.verifying_key(), verifier);
    assert_eq!(signing_key.verifying_key().to_bytes().as_ref(), test11.pk);
    let signing_key2 = mldsa65_p256::SigningKey::generate();
    let signature = signing_key2.try_sign(&vector.m).unwrap();
    signing_key2.verifying_key().verify(&vector.m, &signature).unwrap();
    let signer_pkcs8 = mldsa65_p256::SigningKey::from_pkcs8_der(test11.sk_pkcs8.as_slice()).unwrap();
    assert_eq!(signer_pkcs8.to_pkcs8_der().unwrap().as_bytes(), test11.sk_pkcs8.as_slice());

    assert_eq!(signer_pkcs8.verifying_key(), verifier);
    let x509 = x509_cert::Certificate::from_der(&test11.x5c).unwrap();
    assert_eq!(x509.tbs_certificate().subject_public_key_info().subject_public_key.as_bytes().unwrap(), verifier.to_bytes().as_slice());
    assert_eq!(x509.tbs_certificate().subject_public_key_info().to_der().unwrap(), verifier.to_public_key_der().unwrap().as_bytes());
    assert_eq!(mldsa65_p256::VerifyingKey::from_public_key_der(&x509.tbs_certificate().subject_public_key_info().to_der().unwrap()).unwrap(), verifier);
    assert_eq!(x509.tbs_certificate().subject_public_key_info().algorithm, AlgorithmIdentifier { oid: ID_MLDSA65_ECDSA_P256_SHA512, parameters: None });
    verifier.verify(&x509.tbs_certificate().to_der().unwrap(), &mldsa65_p256::Signature::try_from(x509.signature().raw_bytes()).unwrap()).unwrap();

    let test12 = &vector.tests[12];
    assert_eq!(test12.tcId, "id-MLDSA65-ECDSA-P384-SHA512");
    let verifier = mldsa65_p384::VerifyingKey::new_from_slice(test12.pk.as_slice()).unwrap();
    let signature = mldsa65_p384::Signature::try_from(test12.s.as_slice()).unwrap();
    assert_eq!(signature.to_bytes().as_ref(), test12.s.as_slice());

    verifier.verify(vector.m.as_slice(), &signature).unwrap();
    verifier.multipart_verify(&[&[], vector.m.as_slice()], &signature).unwrap();
    let signing_key = mldsa65_p384::SigningKey::new_from_slice(test12.sk.as_slice()).unwrap();
    assert_eq!(signing_key.to_bytes().as_slice(), &test12.sk);
    assert_eq!(signing_key.verifying_key(), verifier);
    assert_eq!(signing_key.verifying_key().to_bytes().as_ref(), test12.pk);
    let signing_key2 = mldsa65_p384::SigningKey::generate();
    let signature = signing_key2.try_sign(&vector.m).unwrap();
    signing_key2.verifying_key().verify(&vector.m, &signature).unwrap();
    let signer_pkcs8 = mldsa65_p384::SigningKey::from_pkcs8_der(test12.sk_pkcs8.as_slice()).unwrap();
    assert_eq!(signer_pkcs8.to_pkcs8_der().unwrap().as_bytes(), test12.sk_pkcs8.as_slice());

    assert_eq!(signer_pkcs8.verifying_key(), verifier);
    let x509 = x509_cert::Certificate::from_der(&test12.x5c).unwrap();
    assert_eq!(x509.tbs_certificate().subject_public_key_info().subject_public_key.as_bytes().unwrap(), verifier.to_bytes().as_slice());
    assert_eq!(x509.tbs_certificate().subject_public_key_info().to_der().unwrap(), verifier.to_public_key_der().unwrap().as_bytes());
    assert_eq!(mldsa65_p384::VerifyingKey::from_public_key_der(&x509.tbs_certificate().subject_public_key_info().to_der().unwrap()).unwrap(), verifier);
    assert_eq!(x509.tbs_certificate().subject_public_key_info().algorithm, AlgorithmIdentifier { oid: ID_MLDSA65_ECDSA_P384_SHA512, parameters: None });
    verifier.verify(&x509.tbs_certificate().to_der().unwrap(), &mldsa65_p384::Signature::try_from(x509.signature().raw_bytes()).unwrap()).unwrap();

    let test13 = &vector.tests[13];
    assert_eq!(test13.tcId, "id-MLDSA65-ECDSA-brainpoolP256r1-SHA512");
    let verifier = mldsa65_bp256::VerifyingKey::new_from_slice(test13.pk.as_slice()).unwrap();
    let signature = mldsa65_bp256::Signature::try_from(test13.s.as_slice()).unwrap();
    assert_eq!(signature.to_bytes().as_ref(), test13.s.as_slice());

    //let signature = test13.s.as_slice().try_into().unwrap();
    verifier.verify(vector.m.as_slice(), &signature).unwrap();
    verifier.multipart_verify(&[&[], vector.m.as_slice()], &signature).unwrap();
    let signing_key = mldsa65_bp256::SigningKey::new_from_slice(test13.sk.as_slice()).unwrap();
    assert_eq!(signing_key.to_bytes().as_slice(), &test13.sk);
    assert_eq!(signing_key.verifying_key(), verifier);
    assert_eq!(signing_key.verifying_key().to_bytes().as_ref(), test13.pk);
    let signing_key2 = mldsa65_bp256::SigningKey::generate();
    let signature = signing_key2.try_sign(&vector.m).unwrap();
    signing_key2.verifying_key().verify(&vector.m, &signature).unwrap();
    let signer_pkcs8 = mldsa65_bp256::SigningKey::from_pkcs8_der(test13.sk_pkcs8.as_slice()).unwrap();
    assert_eq!(signer_pkcs8.to_pkcs8_der().unwrap().as_bytes(), test13.sk_pkcs8.as_slice());

    assert_eq!(signer_pkcs8.verifying_key(), verifier);
    let x509 = x509_cert::Certificate::from_der(&test13.x5c).unwrap();
    assert_eq!(x509.tbs_certificate().subject_public_key_info().subject_public_key.as_bytes().unwrap(), verifier.to_bytes().as_slice());
    assert_eq!(x509.tbs_certificate().subject_public_key_info().to_der().unwrap(), verifier.to_public_key_der().unwrap().as_bytes());
    assert_eq!(mldsa65_bp256::VerifyingKey::from_public_key_der(&x509.tbs_certificate().subject_public_key_info().to_der().unwrap()).unwrap(), verifier);
    assert_eq!(x509.tbs_certificate().subject_public_key_info().algorithm, AlgorithmIdentifier { oid: ID_MLDSA65_ECDSA_BP256_SHA512, parameters: None });
    verifier.verify(&x509.tbs_certificate().to_der().unwrap(), &mldsa65_bp256::Signature::try_from(x509.signature().raw_bytes()).unwrap()).unwrap();
}

#[test]
fn test_with_embedded_json3() {
    let vector: TestVector = serde_json::from_str(RAW_JSON).expect("Failed to parse test vector JSON");

    let test14 = &vector.tests[14];
    assert_eq!(test14.tcId, "id-MLDSA65-Ed25519-SHA512");
    let verifier = mldsa65_ed25519::VerifyingKey::new_from_slice(test14.pk.as_slice()).unwrap();
    let signature = mldsa65_ed25519::Signature::try_from(test14.s.as_slice()).unwrap();
    assert_eq!(signature.to_bytes().as_slice(), test14.s.as_slice());

    verifier.verify(vector.m.as_slice(), &signature).unwrap();
    verifier.multipart_verify(&[&[], vector.m.as_slice()], &signature).unwrap();
    let signing_key = mldsa65_ed25519::SigningKey::new_from_slice(test14.sk.as_slice()).unwrap();
    assert_eq!(signing_key.to_bytes().as_slice(), &test14.sk);
    assert_eq!(signing_key.verifying_key(), verifier);
    assert_eq!(signing_key.verifying_key().to_bytes().as_ref(), test14.pk);
    let signing_key2 = mldsa65_ed25519::SigningKey::generate();
    let signature = signing_key2.try_sign(&vector.m).unwrap();
    signing_key2.verifying_key().verify(&vector.m, &signature).unwrap();
    let signer_pkcs8 = mldsa65_ed25519::SigningKey::from_pkcs8_der(test14.sk_pkcs8.as_slice()).unwrap();
    assert_eq!(signer_pkcs8.to_pkcs8_der().unwrap().as_bytes(), test14.sk_pkcs8.as_slice());

    assert_eq!(signer_pkcs8.verifying_key(), verifier);
    let x509 = x509_cert::Certificate::from_der(&test14.x5c).unwrap();
    assert_eq!(x509.tbs_certificate().subject_public_key_info().subject_public_key.as_bytes().unwrap(), verifier.to_bytes().as_slice());
    assert_eq!(x509.tbs_certificate().subject_public_key_info().to_der().unwrap(), verifier.to_public_key_der().unwrap().as_bytes());
    assert_eq!(mldsa65_ed25519::VerifyingKey::from_public_key_der(&x509.tbs_certificate().subject_public_key_info().to_der().unwrap()).unwrap(), verifier);
    assert_eq!(x509.tbs_certificate().subject_public_key_info().algorithm, AlgorithmIdentifier { oid: ID_MLDSA65_ED25519_SHA512, parameters: None });
    verifier.verify(&x509.tbs_certificate().to_der().unwrap(), &mldsa65_ed25519::Signature::try_from(x509.signature().raw_bytes()).unwrap()).unwrap();

    let test15 = &vector.tests[15];
    assert_eq!(test15.tcId, "id-MLDSA87-ECDSA-P384-SHA512");
    let verifier = mldsa87_p384::VerifyingKey::new_from_slice(test15.pk.as_slice()).unwrap();
    let signature = mldsa87_p384::Signature::try_from(test15.s.as_slice()).unwrap();
    assert_eq!(signature.to_bytes().as_ref(), test15.s.as_slice());
    verifier.verify(vector.m.as_slice(), &signature).unwrap();
    verifier.multipart_verify(&[&[], vector.m.as_slice()], &signature).unwrap();
    let signing_key = mldsa87_p384::SigningKey::new_from_slice(test15.sk.as_slice()).unwrap();
    assert_eq!(signing_key.to_bytes().as_slice(), &test15.sk);
    assert_eq!(signing_key.verifying_key(), verifier);
    assert_eq!(signing_key.verifying_key().to_bytes().as_ref(), test15.pk);
    let signing_key2 = mldsa87_p384::SigningKey::generate();
    let signature = signing_key2.try_sign(&vector.m).unwrap();
    signing_key2.verifying_key().verify(&vector.m, &signature).unwrap();
    let signer_pkcs8 = mldsa87_p384::SigningKey::from_pkcs8_der(test15.sk_pkcs8.as_slice()).unwrap();
    assert_eq!(signer_pkcs8.to_pkcs8_der().unwrap().as_bytes(), test15.sk_pkcs8.as_slice());

    assert_eq!(signer_pkcs8.verifying_key(), verifier);
    let x509 = x509_cert::Certificate::from_der(&test15.x5c).unwrap();
    assert_eq!(x509.tbs_certificate().subject_public_key_info().subject_public_key.as_bytes().unwrap(), verifier.to_bytes().as_slice());
    assert_eq!(x509.tbs_certificate().subject_public_key_info().to_der().unwrap(), verifier.to_public_key_der().unwrap().as_bytes());
    assert_eq!(mldsa87_p384::VerifyingKey::from_public_key_der(&x509.tbs_certificate().subject_public_key_info().to_der().unwrap()).unwrap(), verifier);
    assert_eq!(x509.tbs_certificate().subject_public_key_info().algorithm, AlgorithmIdentifier { oid: ID_MLDSA87_ECDSA_P384_SHA512, parameters: None });
    verifier.verify(&x509.tbs_certificate().to_der().unwrap(), &mldsa87_p384::Signature::try_from(x509.signature().raw_bytes()).unwrap()).unwrap();
}

#[test]
fn test_with_embedded_json4() {
    let vector: TestVector = serde_json::from_str(RAW_JSON).expect("Failed to parse test vector JSON");

    let test16 = &vector.tests[16];
    assert_eq!(test16.tcId, "id-MLDSA87-ECDSA-brainpoolP384r1-SHA512");
    let verifier = mldsa87_bp384::VerifyingKey::new_from_slice(test16.pk.as_slice()).unwrap();
    let signature = mldsa87_bp384::Signature::try_from(test16.s.as_slice()).unwrap();
    assert_eq!(signature.to_bytes().as_ref(), test16.s.as_slice());

    verifier.verify(vector.m.as_slice(), &signature).unwrap();
    verifier.multipart_verify(&[&[], vector.m.as_slice()], &signature).unwrap();
    let signing_key = mldsa87_bp384::SigningKey::new_from_slice(test16.sk.as_slice()).unwrap();
    assert_eq!(signing_key.to_bytes().as_slice(), &test16.sk);
    assert_eq!(signing_key.verifying_key(), verifier);
    assert_eq!(signing_key.verifying_key().to_bytes().as_ref(), test16.pk);
    let signing_key2 = mldsa87_bp384::SigningKey::generate();
    let signature = signing_key2.try_sign(&vector.m).unwrap();
    signing_key2.verifying_key().verify(&vector.m, &signature).unwrap();
    let signer_pkcs8 = mldsa87_bp384::SigningKey::from_pkcs8_der(test16.sk_pkcs8.as_slice()).unwrap();
    assert_eq!(signer_pkcs8.to_pkcs8_der().unwrap().as_bytes(), test16.sk_pkcs8.as_slice());
    assert_eq!(signer_pkcs8.verifying_key(), verifier);
    let x509 = x509_cert::Certificate::from_der(&test16.x5c).unwrap();
    assert_eq!(x509.tbs_certificate().subject_public_key_info().subject_public_key.as_bytes().unwrap(), verifier.to_bytes().as_slice());
    assert_eq!(x509.tbs_certificate().subject_public_key_info().to_der().unwrap(), verifier.to_public_key_der().unwrap().as_bytes());
    assert_eq!(mldsa87_bp384::VerifyingKey::from_public_key_der(&x509.tbs_certificate().subject_public_key_info().to_der().unwrap()).unwrap(), verifier);
    assert_eq!(x509.tbs_certificate().subject_public_key_info().algorithm, AlgorithmIdentifier { oid: ID_MLDSA87_ECDSA_BP384_SHA512, parameters: None });
    verifier.verify(&x509.tbs_certificate().to_der().unwrap(), &mldsa87_bp384::Signature::try_from(x509.signature().raw_bytes()).unwrap()).unwrap();

    let test17 = &vector.tests[17];
    assert_eq!(test17.tcId, "id-MLDSA87-Ed448-SHAKE256");
    let verifier = mldsa87_ed448::VerifyingKey::new_from_slice(test17.pk.as_slice()).unwrap();
    let signature = mldsa87_ed448::Signature::try_from(test17.s.as_slice()).unwrap();
    assert_eq!(signature.to_bytes().as_slice(), test17.s.as_slice());

    verifier.verify(vector.m.as_slice(), &signature).unwrap();
    //verifier.multipart_verify(&[&[],vector.m.as_slice()], &signature).unwrap();
    let signing_key = mldsa87_ed448::SigningKey::new_from_slice(test17.sk.as_slice()).unwrap();
    assert_eq!(signing_key.to_bytes().as_slice(), &test17.sk);
    assert_eq!(signing_key.verifying_key(), verifier);
    assert_eq!(signing_key.verifying_key().to_bytes().as_ref(), test17.pk);
    let signing_key2 = mldsa87_ed448::SigningKey::generate();
    let signature = signing_key2.try_sign(&vector.m).unwrap();
    signing_key2.verifying_key().verify(&vector.m, &signature).unwrap();
    let signer_pkcs8 = mldsa87_ed448::SigningKey::from_pkcs8_der(test17.sk_pkcs8.as_slice()).unwrap();
    assert_eq!(signer_pkcs8.to_pkcs8_der().unwrap().as_bytes(), test17.sk_pkcs8.as_slice());
    assert_eq!(signer_pkcs8.verifying_key(), verifier);
    let x509 = x509_cert::Certificate::from_der(&test17.x5c).unwrap();
    assert_eq!(x509.tbs_certificate().subject_public_key_info().subject_public_key.as_bytes().unwrap(), verifier.to_bytes().as_slice());
    assert_eq!(x509.tbs_certificate().subject_public_key_info().to_der().unwrap(), verifier.to_public_key_der().unwrap().as_bytes());
    assert_eq!(mldsa87_ed448::VerifyingKey::from_public_key_der(&x509.tbs_certificate().subject_public_key_info().to_der().unwrap()).unwrap(), verifier);
    assert_eq!(x509.tbs_certificate().subject_public_key_info().algorithm, AlgorithmIdentifier { oid: ID_MLDSA87_ED448_SHAKE256, parameters: None });
    verifier.verify(&x509.tbs_certificate().to_der().unwrap(), &mldsa87_ed448::Signature::try_from(x509.signature().raw_bytes()).unwrap()).unwrap();
}

#[test]
fn test_with_embedded_json5() {
    let vector: TestVector = serde_json::from_str(RAW_JSON).expect("Failed to parse test vector JSON");

    let test18 = &vector.tests[18];
    assert_eq!(test18.tcId, "id-MLDSA87-RSA3072-PSS-SHA512");
    let verifier = mldsa87_rsa3072_pss::VerifyingKey::new_from_slice(test18.pk.as_slice()).unwrap();
    let signature = mldsa87_rsa3072_pss::Signature::try_from(test18.s.as_slice()).unwrap();
    assert_eq!(signature.to_bytes().as_slice(), test18.s.as_slice());

    verifier.verify(vector.m.as_slice(), &signature).unwrap();
    verifier.multipart_verify(&[&[], vector.m.as_slice()], &signature).unwrap();
    let signing_key = mldsa87_rsa3072_pss::SigningKey::new_from_slice(test18.sk.as_slice()).unwrap();
    assert_eq!(signing_key.to_bytes().as_slice(), &test18.sk);
    assert_eq!(signing_key.verifying_key(), verifier);
    assert_eq!(signing_key.verifying_key().to_bytes().as_ref(), test18.pk);
    let signing_key2 = mldsa87_rsa3072_pss::SigningKey::generate();
    let signature = signing_key2.try_sign(&vector.m).unwrap();
    signing_key2.verifying_key().verify(&vector.m, &signature).unwrap();
    let signer_pkcs8 = mldsa87_rsa3072_pss::SigningKey::from_pkcs8_der(test18.sk_pkcs8.as_slice()).unwrap();
    assert_eq!(signer_pkcs8.to_pkcs8_der().unwrap().as_bytes(), test18.sk_pkcs8.as_slice());
    assert_eq!(signer_pkcs8.verifying_key(), verifier);
    let x509 = x509_cert::Certificate::from_der(&test18.x5c).unwrap();
    assert_eq!(x509.tbs_certificate().subject_public_key_info().subject_public_key.as_bytes().unwrap(), verifier.to_bytes().as_ref());
    assert_eq!(x509.tbs_certificate().subject_public_key_info().to_der().unwrap(), verifier.to_public_key_der().unwrap().as_bytes());
    assert_eq!(mldsa87_rsa3072_pss::VerifyingKey::from_public_key_der(&x509.tbs_certificate().subject_public_key_info().to_der().unwrap()).unwrap(), verifier);
    assert_eq!(x509.tbs_certificate().subject_public_key_info().algorithm, AlgorithmIdentifier { oid: ID_MLDSA87_RSA3072_PSS_SHA512, parameters: None });
    verifier.verify(&x509.tbs_certificate().to_der().unwrap(), &mldsa87_rsa3072_pss::Signature::try_from(x509.signature().raw_bytes()).unwrap()).unwrap();

    let test19 = &vector.tests[19];
    assert_eq!(test19.tcId, "id-MLDSA87-RSA4096-PSS-SHA512");
    let verifier = mldsa87_rsa4096_pss::VerifyingKey::new_from_slice(test19.pk.as_slice()).unwrap();
    let signature = mldsa87_rsa4096_pss::Signature::try_from(test19.s.as_slice()).unwrap();
    assert_eq!(signature.to_bytes().as_slice(), test19.s.as_slice());

    verifier.verify(vector.m.as_slice(), &signature).unwrap();
    verifier.multipart_verify(&[&[], vector.m.as_slice()], &signature).unwrap();
    let signing_key = mldsa87_rsa4096_pss::SigningKey::new_from_slice(test19.sk.as_slice()).unwrap();
    assert_eq!(signing_key.to_bytes().as_slice(), &test19.sk);
    assert_eq!(signing_key.verifying_key(), verifier);
    assert_eq!(signing_key.verifying_key().to_bytes().as_ref(), test19.pk);
    let signing_key2 = mldsa87_rsa4096_pss::SigningKey::generate();
    let signature = signing_key2.try_sign(&vector.m).unwrap();
    signing_key2.verifying_key().verify(&vector.m, &signature).unwrap();
    let signer_pkcs8 = mldsa87_rsa4096_pss::SigningKey::from_pkcs8_der(test19.sk_pkcs8.as_slice()).unwrap();
    assert_eq!(signer_pkcs8.to_pkcs8_der().unwrap().as_bytes(), test19.sk_pkcs8.as_slice());
    assert_eq!(signer_pkcs8.verifying_key(), verifier);
    let x509 = x509_cert::Certificate::from_der(&test19.x5c).unwrap();
    assert_eq!(x509.tbs_certificate().subject_public_key_info().subject_public_key.as_bytes().unwrap(), verifier.to_bytes().as_ref());
    assert_eq!(x509.tbs_certificate().subject_public_key_info().to_der().unwrap(), verifier.to_public_key_der().unwrap().as_bytes());
    assert_eq!(mldsa87_rsa4096_pss::VerifyingKey::from_public_key_der(&x509.tbs_certificate().subject_public_key_info().to_der().unwrap()).unwrap(), verifier);
    assert_eq!(x509.tbs_certificate().subject_public_key_info().algorithm, AlgorithmIdentifier { oid: ID_MLDSA87_RSA4096_PSS_SHA512, parameters: None });
    verifier.verify(&x509.tbs_certificate().to_der().unwrap(), &mldsa87_rsa4096_pss::Signature::try_from(x509.signature().raw_bytes()).unwrap()).unwrap();
}

#[test]
fn test_with_embedded_json6() {
    let vector: TestVector = serde_json::from_str(RAW_JSON).expect("Failed to parse test vector JSON");

    let test20 = &vector.tests[20];
    assert_eq!(test20.tcId, "id-MLDSA87-ECDSA-P521-SHA512");
    let verifier = mldsa87_p521::VerifyingKey::new_from_slice(test20.pk.as_slice()).unwrap();
    let signature = mldsa87_p521::Signature::try_from(test20.s.as_slice()).unwrap();
    assert_eq!(signature.to_bytes().as_ref(), test20.s.as_slice());

    verifier.verify(vector.m.as_slice(), &signature).unwrap();
    let signing_key = mldsa87_p521::SigningKey::new_from_slice(test20.sk.as_slice()).unwrap();
    assert_eq!(signing_key.to_bytes().as_slice(), &test20.sk);
    assert_eq!(signing_key.verifying_key(), verifier);
    assert_eq!(signing_key.verifying_key().to_bytes().as_ref(), test20.pk);
    let signing_key2 = mldsa87_p521::SigningKey::generate();
    let signature = signing_key2.try_sign(&vector.m).unwrap();
    //assert_eq!(signature.encoded_len(), test20.s.len()); // not deterministic length
    signing_key2.verifying_key().verify(&vector.m, &signature).unwrap();
    let signer_pkcs8 = mldsa87_p521::SigningKey::from_pkcs8_der(test20.sk_pkcs8.as_slice()).unwrap();
    assert_eq!(signer_pkcs8.to_pkcs8_der().unwrap().as_bytes(), test20.sk_pkcs8.as_slice());
    assert_eq!(signer_pkcs8.verifying_key(), verifier);
    let x509 = x509_cert::Certificate::from_der(&test20.x5c).unwrap();
    assert_eq!(x509.tbs_certificate().subject_public_key_info().subject_public_key.as_bytes().unwrap(), verifier.to_bytes().as_slice());
    assert_eq!(x509.tbs_certificate().subject_public_key_info().to_der().unwrap(), verifier.to_public_key_der().unwrap().as_bytes());
    assert_eq!(mldsa87_p521::VerifyingKey::from_public_key_der(&x509.tbs_certificate().subject_public_key_info().to_der().unwrap()).unwrap(), verifier);
    assert_eq!(x509.tbs_certificate().subject_public_key_info().algorithm, AlgorithmIdentifier { oid: ID_MLDSA87_ECDSA_P521_SHA512, parameters: None });
    verifier.verify(&x509.tbs_certificate().to_der().unwrap(), &mldsa87_p521::Signature::try_from(x509.signature().raw_bytes()).unwrap()).unwrap();
}
