use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use composite_signatures::{mldsa44_ed25519, mldsa44_p256, mldsa65_ed25519, mldsa65_p256, mldsa65_p384, mldsa87_ed448, mldsa87_p384};
use json::object;
use ml_dsa::Keypair;
use serde::{Deserialize, Serialize};
use serde_with::{
    base64::{Base64, UrlSafe},
    hex::Hex,
    serde_as,
};
use sha2::{Digest, Sha256};
use signature::Verifier;

#[serde_as]
#[derive(Deserialize, Debug, PartialEq)]
struct TestVector {
    #[serde_as(as = "Base64<UrlSafe>")]
    mldsa_seed: Vec<u8>,
    jwk: Jwk,
    //#[serde_as(as = "Base64<UrlSafe>")]
    jws: String,
    #[serde_as(as = "Hex")]
    raw_to_be_signed: Vec<u8>,
    #[serde_as(as = "Hex")]
    raw_message_representative: Vec<u8>,
    #[serde_as(as = "Hex")]
    raw_composite_signature: Vec<u8>,
    #[serde_as(as = "Hex")]
    raw_composite_public_key: Vec<u8>,
}
#[serde_as]
#[derive(Deserialize, Debug, PartialEq)]
struct Jwk {
    kid: String,
    kty: String,
    alg: String,
    #[serde_as(as = "Base64<UrlSafe>")]
    #[serde(rename = "pub")]
    pub2: Vec<u8>,
    #[serde_as(as = "Base64<UrlSafe>")]
    #[serde(rename = "priv")]
    priv2: Option<Vec<u8>>,
}
#[serde_as]
#[derive(Deserialize, Serialize, Debug, PartialEq)]
struct JwsHeader {
    alg: String,
    kid: String,
    //kty: String,
}
impl Jwk {
    fn get_jws_header(&self) -> JwsHeader {
        JwsHeader {
            kid: self.kid.clone(),
            //kty: self.kty.clone(),
            alg: self.alg.clone(),
        }
    }
}
fn calc_key_akp(algorithm: &str, public_key_bytes: &[u8]) -> String {
    let input_json = object! {
        "alg":algorithm, //"ML-KEM-768", //jwk.parameter("alg").unwrap().to_string(),
        "kty":"AKP",
        "pub":URL_SAFE_NO_PAD.encode(public_key_bytes),
    };

    URL_SAFE_NO_PAD.encode(Sha256::digest(input_json.to_string()))
}
#[test]
fn test_jose_mldsa44_p256() {
    let test_vector: TestVector = serde_json::from_str(include_str!("ML-DSA-44-ES256.jose.json")).expect("Failed to parse test vector JSON");

    let jwk = test_vector.jwk;
    assert_eq!(jwk.kty, "AKP");
    assert_eq!(jwk.alg, "ML-DSA-44-ES256");
    assert_eq!(jwk.pub2, test_vector.raw_composite_public_key);
    assert_eq!(jwk.kid, calc_key_akp(&jwk.alg, &jwk.pub2));

    let verifying_key = mldsa44_p256::VerifyingKey::new_from_slice(&jwk.pub2).unwrap();
    verifying_key.verify(&test_vector.raw_to_be_signed, &test_vector.raw_composite_signature.as_slice().try_into().unwrap()).unwrap();

    let signing_key = mldsa44_p256::SigningKey::new_from_slice(jwk.priv2.as_ref().unwrap()).unwrap();
    assert_eq!(signing_key.verifying_key(), verifying_key);

    let mut split_jws = test_vector.jws.split('.');
    let header_base64 = split_jws.next().unwrap();
    let payload_base64 = split_jws.next().unwrap();
    let signature_base64 = split_jws.next().unwrap();

    let header = URL_SAFE_NO_PAD.decode(header_base64).unwrap();
    let payload = URL_SAFE_NO_PAD.decode(payload_base64).unwrap();
    let signature = URL_SAFE_NO_PAD.decode(signature_base64).unwrap();

    assert_eq!(String::from_utf8(header).unwrap(), serde_json::to_string(&jwk.get_jws_header()).unwrap());
    assert_eq!(payload, b"It's a dangerous business, Frodo, going out your door.");
    //println!( "msgre={}", String::from_utf8(test_vector.raw_message_representative).unwrap());
    //assert_eq!(payload, test_vector.raw_message_representative);
    assert_eq!(signature, test_vector.raw_composite_signature);

    assert_eq!([header_base64, ".", payload_base64].concat().as_bytes(), test_vector.raw_to_be_signed);
}

#[test]
fn test_jose_mldsa44_ed25519() {
    let test_vector: TestVector = serde_json::from_str(include_str!("ML-DSA-44-Ed25519.jose.json")).expect("Failed to parse test vector JSON");

    let jwk = test_vector.jwk;
    assert_eq!(jwk.kty, "AKP");
    assert_eq!(jwk.alg, "ML-DSA-44-Ed25519");
    assert_eq!(jwk.kid, calc_key_akp(&jwk.alg, &jwk.pub2));
    assert_eq!(jwk.pub2, test_vector.raw_composite_public_key);

    let verifying_key = mldsa44_ed25519::VerifyingKey::try_from(jwk.pub2.as_slice()).unwrap();
    verifying_key.verify(&test_vector.raw_to_be_signed, &test_vector.raw_composite_signature.as_slice().try_into().unwrap()).unwrap();

    let signing_key = mldsa44_ed25519::SigningKey::new_from_slice(jwk.priv2.as_ref().unwrap()).unwrap();
    assert_eq!(signing_key.verifying_key(), verifying_key);

    let mut split_jws = test_vector.jws.split('.');
    let header_base64 = split_jws.next().unwrap();
    let payload_base64 = split_jws.next().unwrap();
    let signature_base64 = split_jws.next().unwrap();

    let header = URL_SAFE_NO_PAD.decode(header_base64).unwrap();
    let payload = URL_SAFE_NO_PAD.decode(payload_base64).unwrap();
    let signature = URL_SAFE_NO_PAD.decode(signature_base64).unwrap();

    assert_eq!(String::from_utf8(header).unwrap(), serde_json::to_string(&jwk.get_jws_header()).unwrap());

    assert_eq!(payload, b"It's a dangerous business, Frodo, going out your door.");
    //println!( "msgre={}", String::from_utf8(test_vector.raw_message_representative).unwrap());
    //assert_eq!(payload, test_vector.raw_message_representative);
    assert_eq!(signature, test_vector.raw_composite_signature);

    assert_eq!([header_base64, ".", payload_base64].concat().as_bytes(), test_vector.raw_to_be_signed);
}

#[test]
fn test_jose_mldsa65_p256() {
    let test_vector: TestVector = serde_json::from_str(include_str!("ML-DSA-65-ES256.jose.json")).expect("Failed to parse test vector JSON");

    let jwk = test_vector.jwk;
    assert_eq!(jwk.kid, calc_key_akp(&jwk.alg, &jwk.pub2));
    assert_eq!(jwk.kty, "AKP");
    assert_eq!(jwk.alg, "ML-DSA-65-ES256");
    assert_eq!(jwk.pub2, test_vector.raw_composite_public_key);

    let verifying_key = mldsa65_p256::VerifyingKey::new_from_slice(&jwk.pub2).unwrap();
    verifying_key.verify(&test_vector.raw_to_be_signed, &test_vector.raw_composite_signature.as_slice().try_into().unwrap()).unwrap();

    let signing_key = mldsa65_p256::SigningKey::new_from_slice(jwk.priv2.as_ref().unwrap()).unwrap();
    assert_eq!(signing_key.verifying_key(), verifying_key);

    let mut split_jws = test_vector.jws.split('.');
    let header_base64 = split_jws.next().unwrap();
    let payload_base64 = split_jws.next().unwrap();
    let signature_base64 = split_jws.next().unwrap();

    let header = URL_SAFE_NO_PAD.decode(header_base64).unwrap();
    let payload = URL_SAFE_NO_PAD.decode(payload_base64).unwrap();
    let signature = URL_SAFE_NO_PAD.decode(signature_base64).unwrap();

    assert_eq!(String::from_utf8(header).unwrap(), serde_json::to_string(&jwk.get_jws_header()).unwrap());
    assert_eq!(payload, b"It's a dangerous business, Frodo, going out your door.");
    //println!( "msgre={}", String::from_utf8(test_vector.raw_message_representative).unwrap());
    //assert_eq!(payload, test_vector.raw_message_representative);
    assert_eq!(signature, test_vector.raw_composite_signature);

    assert_eq!([header_base64, ".", payload_base64].concat().as_bytes(), test_vector.raw_to_be_signed);
}

#[test]
fn test_jose_mldsa65_ed25519() {
    let test_vector: TestVector = serde_json::from_str(include_str!("ML-DSA-65-Ed25519.jose.json")).expect("Failed to parse test vector JSON");

    let jwk = test_vector.jwk;
    assert_eq!(jwk.kid, calc_key_akp(&jwk.alg, &jwk.pub2));
    assert_eq!(jwk.kty, "AKP");
    assert_eq!(jwk.alg, "ML-DSA-65-Ed25519");
    assert_eq!(jwk.pub2, test_vector.raw_composite_public_key);

    let verifying_key = mldsa65_ed25519::VerifyingKey::new_from_slice(&jwk.pub2).unwrap();
    verifying_key.verify(&test_vector.raw_to_be_signed, &test_vector.raw_composite_signature.as_slice().try_into().unwrap()).unwrap();

    let signing_key = mldsa65_ed25519::SigningKey::new_from_slice(jwk.priv2.as_ref().unwrap()).unwrap();
    assert_eq!(signing_key.verifying_key(), verifying_key);

    let mut split_jws = test_vector.jws.split('.');
    let header_base64 = split_jws.next().unwrap();
    let payload_base64 = split_jws.next().unwrap();
    let signature_base64 = split_jws.next().unwrap();

    let header = URL_SAFE_NO_PAD.decode(header_base64).unwrap();
    let payload = URL_SAFE_NO_PAD.decode(payload_base64).unwrap();
    let signature = URL_SAFE_NO_PAD.decode(signature_base64).unwrap();

    assert_eq!(String::from_utf8(header).unwrap(), serde_json::to_string(&jwk.get_jws_header()).unwrap());
    assert_eq!(payload, b"It's a dangerous business, Frodo, going out your door.");
    //println!( "msgre={}", String::from_utf8(test_vector.raw_message_representative).unwrap());
    //assert_eq!(payload, test_vector.raw_message_representative);
    assert_eq!(signature, test_vector.raw_composite_signature);

    assert_eq!([header_base64, ".", payload_base64].concat().as_bytes(), test_vector.raw_to_be_signed);
}

#[test]
fn test_jose_mldsa65_p384() {
    let test_vector: TestVector = serde_json::from_str(include_str!("ML-DSA-65-ES384.jose.json")).expect("Failed to parse test vector JSON");

    let jwk = test_vector.jwk;
    assert_eq!(jwk.kid, calc_key_akp(&jwk.alg, &jwk.pub2));
    assert_eq!(jwk.kty, "AKP");
    assert_eq!(jwk.alg, "ML-DSA-65-ES384");
    assert_eq!(jwk.pub2, test_vector.raw_composite_public_key);

    let verifying_key = mldsa65_p384::VerifyingKey::new_from_slice(&jwk.pub2).unwrap();
    verifying_key.verify(&test_vector.raw_to_be_signed, &test_vector.raw_composite_signature.as_slice().try_into().unwrap()).unwrap();

    let signing_key = mldsa65_p384::SigningKey::new_from_slice(jwk.priv2.as_ref().unwrap()).unwrap();
    assert_eq!(signing_key.verifying_key(), verifying_key);

    let mut split_jws = test_vector.jws.split('.');
    let header_base64 = split_jws.next().unwrap();
    let payload_base64 = split_jws.next().unwrap();
    let signature_base64 = split_jws.next().unwrap();

    let header = URL_SAFE_NO_PAD.decode(header_base64).unwrap();
    let payload = URL_SAFE_NO_PAD.decode(payload_base64).unwrap();
    let signature = URL_SAFE_NO_PAD.decode(signature_base64).unwrap();

    assert_eq!(String::from_utf8(header).unwrap(), serde_json::to_string(&jwk.get_jws_header()).unwrap());
    assert_eq!(payload, b"It's a dangerous business, Frodo, going out your door.");
    //println!( "msgre={}", String::from_utf8(test_vector.raw_message_representative).unwrap());
    //assert_eq!(payload, test_vector.raw_message_representative);
    assert_eq!(signature, test_vector.raw_composite_signature);

    assert_eq!([header_base64, ".", payload_base64].concat().as_bytes(), test_vector.raw_to_be_signed);
}

#[test]
fn test_jose_mldsa87_p384() {
    let test_vector: TestVector = serde_json::from_str(include_str!("ML-DSA-87-ES384.jose.json")).expect("Failed to parse test vector JSON");

    let jwk = test_vector.jwk;
    assert_eq!(jwk.kid, calc_key_akp(&jwk.alg, &jwk.pub2));
    assert_eq!(jwk.kty, "AKP");
    assert_eq!(jwk.alg, "ML-DSA-87-ES384");
    assert_eq!(jwk.pub2, test_vector.raw_composite_public_key);

    let verifying_key = mldsa87_p384::VerifyingKey::new_from_slice(&jwk.pub2).unwrap();
    verifying_key.verify(&test_vector.raw_to_be_signed, &test_vector.raw_composite_signature.as_slice().try_into().unwrap()).unwrap();

    let signing_key = mldsa87_p384::SigningKey::new_from_slice(jwk.priv2.as_ref().unwrap()).unwrap();
    assert_eq!(signing_key.verifying_key(), verifying_key);

    let mut split_jws = test_vector.jws.split('.');
    let header_base64 = split_jws.next().unwrap();
    let payload_base64 = split_jws.next().unwrap();
    let signature_base64 = split_jws.next().unwrap();

    let header = URL_SAFE_NO_PAD.decode(header_base64).unwrap();
    let payload = URL_SAFE_NO_PAD.decode(payload_base64).unwrap();
    let signature = URL_SAFE_NO_PAD.decode(signature_base64).unwrap();

    assert_eq!(String::from_utf8(header).unwrap(), serde_json::to_string(&jwk.get_jws_header()).unwrap());
    assert_eq!(payload, b"It's a dangerous business, Frodo, going out your door.");
    //println!( "msgre={}", String::from_utf8(test_vector.raw_message_representative).unwrap());
    //assert_eq!(payload, test_vector.raw_message_representative);
    assert_eq!(signature, test_vector.raw_composite_signature);

    assert_eq!([header_base64, ".", payload_base64].concat().as_bytes(), test_vector.raw_to_be_signed);
}

#[test]
fn test_jose_mldsa87_ed448() {
    let test_vector: TestVector = serde_json::from_str(include_str!("ML-DSA-87-Ed448.jose.json")).expect("Failed to parse test vector JSON");

    let jwk = test_vector.jwk;
    assert_eq!(jwk.kid, calc_key_akp(&jwk.alg, &jwk.pub2));
    assert_eq!(jwk.kty, "AKP");
    assert_eq!(jwk.alg, "ML-DSA-87-Ed448");
    assert_eq!(jwk.pub2, test_vector.raw_composite_public_key);

    let verifying_key = mldsa87_ed448::VerifyingKey::new_from_slice(&jwk.pub2).unwrap();
    verifying_key.verify(&test_vector.raw_to_be_signed, &test_vector.raw_composite_signature.as_slice().try_into().unwrap()).unwrap();

    let signing_key = mldsa87_ed448::SigningKey::new_from_slice(jwk.priv2.as_ref().unwrap()).unwrap();
    assert_eq!(signing_key.verifying_key(), verifying_key);

    let mut split_jws = test_vector.jws.split('.');
    let header_base64 = split_jws.next().unwrap();
    let payload_base64 = split_jws.next().unwrap();
    let signature_base64 = split_jws.next().unwrap();

    let header = URL_SAFE_NO_PAD.decode(header_base64).unwrap();
    let payload = URL_SAFE_NO_PAD.decode(payload_base64).unwrap();
    let signature = URL_SAFE_NO_PAD.decode(signature_base64).unwrap();

    assert_eq!(String::from_utf8(header).unwrap(), serde_json::to_string(&jwk.get_jws_header()).unwrap());
    assert_eq!(payload, b"It's a dangerous business, Frodo, going out your door.");
    //println!( "msgre={}", String::from_utf8(test_vector.raw_message_representative).unwrap());
    //assert_eq!(payload, test_vector.raw_message_representative);
    assert_eq!(signature, test_vector.raw_composite_signature);

    assert_eq!([header_base64, ".", payload_base64].concat().as_bytes(), test_vector.raw_to_be_signed);
}
