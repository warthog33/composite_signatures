use std::{array::TryFromSliceError, marker::PhantomData};

use cipher::common::{Generate, InvalidKey};
use hybrid_array::{Array, ArraySize};
use rand::TryCryptoRng;
use rsa::{
    RsaPrivateKey, RsaPublicKey,
    pkcs1::{DecodeRsaPrivateKey, DecodeRsaPublicKey, EncodeRsaPrivateKey, EncodeRsaPublicKey},
    rand_core::UnwrapErr,
    traits::PublicKeyParts,
};
use sec1::der::oid::AssociatedOid;
use signature::{
    DigestVerifier, Keypair, MultipartSigner, MultipartVerifier, RandomizedMultipartSigner, SignatureEncoding,
    digest::{Digest, FixedOutput, FixedOutputReset, HashMarker},
};

use crate::{SignatureSizeUser, ToBytes};

///
/// An RSA signing-key wrapper with a known modulus size.
/// `L` determines the modulus size used when generating a key.
///
#[derive(Clone, Debug, PartialEq)]
pub struct SigningKey<R, L>(R, PhantomData<L>);

impl<R, L> SigningKey<R, L> {
    /// Wraps an RSA private key with the modulus-size marker `L`.
    fn new(value: R) -> Self {
        Self(value, PhantomData)
    }
}

///
/// An RSA public-key wrapper.
/// `R` is the PSS or PKCS#1 v1.5 verifying-key implementation.
///
#[derive(Clone, Debug, PartialEq)]
pub struct VerifyingKey<R>(pub R);

impl<R> From<R> for VerifyingKey<R> {
    /// Wraps an RSA public-key implementation.
    fn from(value: R) -> Self {
        Self(value)
    }
}

///
/// A fixed-size RSA signature wrapper.
/// L is used to set the size of HybridArray for the signature
///
#[derive(Clone, Debug, PartialEq)]
pub struct Signature<R, L>(R, PhantomData<L>);

impl<R, L> Signature<R, L> {
    /// Wraps an RSA signature with the fixed-size marker `L`.
    fn new(value: R) -> Self {
        Self(value, PhantomData)
    }
}

impl<R, L> AsRef<R> for Signature<R, L> {
    /// Returns the underlying RSA signature.
    fn as_ref(&self) -> &R {
        &self.0
    }
}

impl<R, L: ArraySize> TryFrom<Signature<R, L>> for Array<u8, L>
where
    R: SignatureEncoding,
{
    type Error = TryFromSliceError;

    /// Converts this fixed-size signature wrapper into a byte array.
    fn try_from(value: Signature<R, L>) -> Result<Self, Self::Error> {
        value.0.to_bytes().as_ref().try_into()
    }
}

impl<R, L> SignatureSizeUser for Signature<R, L>
where
    L: ArraySize,
{
    type SignatureSize = L;
}

impl<R, L: ArraySize> SignatureEncoding for Signature<R, L>
where
    R: SignatureEncoding,
{
    type Repr = Array<u8, L>;
}

impl<R, L> TryFrom<&[u8]> for Signature<R, L>
where
    R: for<'a> TryFrom<&'a [u8]>,
    L: ArraySize,
{
    type Error = InvalidKey;
    /// Parses a fixed-size RSA signature from encoded bytes.
    ///
    /// # Errors
    /// Returns [`InvalidKey`] if `value` cannot be parsed as an RSA signature.
    fn try_from(value: &[u8]) -> Result<Self, InvalidKey>
    where
        Self: Sized,
    {
        R::try_from(value).map(|rsa_signature| Self::new(rsa_signature)).map_err(|_| InvalidKey)
    }
}

impl<R2, L: ArraySize> Generate for SigningKey<R2, L>
where
    R2: From<RsaPrivateKey>,
{
    /// Generates an RSA private key with the modulus size selected by `L`.
    ///
    /// # Panics
    /// Panics if the random number generator fails or RSA key generation fails.
    fn try_generate_from_rng<R: TryCryptoRng + ?Sized>(rng: &mut R) -> Result<Self, R::Error> {
        let key = RsaPrivateKey::new(&mut UnwrapErr(rng), L::USIZE * 8).unwrap();
        Ok(SigningKey::new(key.into()))
    }
}

///
/// Construct a `SigningKey<R, L>` from a PKCS#1 DER-encoded private key.
///
impl<R, L> TryFrom<&[u8]> for SigningKey<R, L>
where
    L: ArraySize,
    R: From<RsaPrivateKey>,
{
    type Error = InvalidKey;

    /// Parses a PKCS#1 DER RSA private key and validates its modulus size.
    ///
    /// # Errors
    /// Returns [`InvalidKey`] if the key is malformed or its modulus does not
    /// have the size selected by `L`.
    fn try_from(value: &[u8]) -> Result<Self, InvalidKey>
    where
        Self: Sized,
    {
        let sk2 = RsaPrivateKey::from_pkcs1_der(value).map_err(|_| InvalidKey)?;
        if sk2.n().bits() != L::U32 * 8 {
            return Err(InvalidKey);
        }
        Ok(SigningKey::new(sk2.into()))
    }
}

impl<R, L> ToBytes for SigningKey<R, L>
where
    R: AsRef<RsaPrivateKey>,
{
    type Repr = sec1::der::zeroize::Zeroizing<Vec<u8>>;
    /// Encodes this private key in PKCS#1 DER format.
    fn to_bytes(&self) -> Self::Repr {
        self.0.as_ref().to_pkcs1_der().unwrap().to_bytes()
    }
}

///
/// Implements key-pair derivation for `SigningKey<R, L>`.
///
impl<R, L> Keypair for SigningKey<R, L>
where
    R: Keypair,
{
    type VerifyingKey = VerifyingKey<R::VerifyingKey>;
    /// Returns the public verification key corresponding to this signing key.
    fn verifying_key(&self) -> Self::VerifyingKey {
        self.0.verifying_key().into()
    }
}

///
/// Implements multipart signing for `SigningKey<R, L>`.
///
impl<SG, SK, L> MultipartSigner<Signature<SG, L>> for SigningKey<SK, L>
where
    SK: MultipartSigner<SG>,
{
    /// Signs every multipart message component and wraps the RSA signature.
    ///
    /// # Errors
    /// Returns an error if the underlying RSA signer fails.
    fn try_multipart_sign(&self, msgs: &[&[u8]]) -> Result<Signature<SG, L>, ml_dsa::Error> {
        self.0.try_multipart_sign(msgs).map(|sig| Signature::new(sig))
    }
}

///
/// Implements multipart signing for `SigningKey<R, L>`.
///
impl<SG, SK, L> RandomizedMultipartSigner<Signature<SG, L>> for SigningKey<SK, L>
where
    SK: RandomizedMultipartSigner<SG>,
{
    /// Signs every multipart message component and wraps the RSA signature.
    ///
    /// # Errors
    /// Returns an error if the random number generator or underlying RSA signer fails.
    fn try_multipart_sign_with_rng<R: TryCryptoRng + ?Sized>(&self, rng: &mut R, msg: &[&[u8]]) -> Result<Signature<SG, L>, signature::Error> {
        self.0.try_multipart_sign_with_rng(rng, msg).map(|sig| Signature::new(sig))
    }
}

impl<R> ToBytes for VerifyingKey<R>
where
    R: AsRef<RsaPublicKey>,
{
    type Repr = Box<[u8]>;
    /// Encodes this public key in PKCS#1 DER format.
    fn to_bytes(&self) -> Self::Repr {
        let keybytes = self.0.as_ref().to_pkcs1_der().unwrap();
        keybytes.into_vec().into()
    }
}

///
/// Construct an RSA-PSS `VerifyingKey<R>` from a PKCS#1 DER-encoded public key.
///
impl<D: Digest> TryFrom<&[u8]> for VerifyingKey<rsa::pss::VerifyingKey<D>> {
    type Error = InvalidKey;

    /// Parses a PKCS#1 DER RSA PSS public key.
    ///
    /// # Errors
    /// Returns [`InvalidKey`] if `value` is not a valid RSA public key.
    fn try_from(value: &[u8]) -> Result<Self, InvalidKey>
    where
        Self: Sized,
    {
        RsaPublicKey::from_pkcs1_der(value).map_err(|_| InvalidKey).map(|pk| rsa::pss::VerifyingKey::from(pk).into())
    }
}
///
/// Construct an RSA PKCS#1 v1.5 `VerifyingKey<R>` from a PKCS#1 DER-encoded public key.
///
impl<D: Digest + AssociatedOid> TryFrom<&[u8]> for VerifyingKey<rsa::pkcs1v15::VerifyingKey<D>> {
    type Error = InvalidKey;

    /// Parses a PKCS#1 DER RSA PKCS#1 v1.5 public key.
    ///
    /// # Errors
    /// Returns [`InvalidKey`] if `value` is not a valid RSA public key.
    fn try_from(value: &[u8]) -> Result<Self, InvalidKey>
    where
        Self: Sized,
    {
        RsaPublicKey::from_pkcs1_der(value).map_err(|_| InvalidKey).map(|pk| rsa::pkcs1v15::VerifyingKey::from(pk).into())
    }
}

impl<D: Digest + FixedOutputReset, L> MultipartVerifier<Signature<rsa::pss::Signature, L>> for VerifyingKey<rsa::pss::VerifyingKey<D>> {
    /// Verifies an RSA-PSS signature over all multipart message components.
    ///
    /// # Errors
    /// Returns an error if verification fails.
    fn multipart_verify(&self, msg: &[&[u8]], signature: &Signature<rsa::pss::Signature, L>) -> Result<(), signature::Error> {
        // RSA implements verify_digest, but not multipart_verify. Use a callback which includes all parts of the message into the hash calculation
        DigestVerifier::verify_digest(
            &self.0,
            |d| {
                for m in msg {
                    Digest::update(d, m)
                    //d.update(m)
                }
                Ok(())
            },
            &signature.0,
        )
    }
}

impl<D, L> MultipartVerifier<Signature<rsa::pkcs1v15::Signature, L>> for VerifyingKey<rsa::pkcs1v15::VerifyingKey<D>>
where
    D: Default + FixedOutput + HashMarker,
{
    /// Verifies an RSA PKCS#1 v1.5 signature over all multipart message components.
    ///
    /// # Errors
    /// Returns an error if verification fails.
    fn multipart_verify(&self, msg: &[&[u8]], signature: &Signature<rsa::pkcs1v15::Signature, L>) -> Result<(), signature::Error> {
        // RSA implements verify_digest, but not multipart_verify. Use a callback which includes all parts of the message into the hash calculation
        DigestVerifier::verify_digest(
            &self.0,
            |d| {
                for m in msg {
                    Digest::update(d, m);
                }
                Ok(())
            },
            &signature.0,
        )
    }
}
