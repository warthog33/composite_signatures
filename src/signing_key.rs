use cipher::common::{Generate, InvalidKey, TryKeyInit};
use cipher::{Key, KeyInit, KeySizeUser};
use hybrid_array::ArraySize;
use hybrid_array::typenum::{Diff, Sum, Unsigned};
use pkcs8::spki::SignatureAlgorithmIdentifier;
use pkcs8::{DecodePrivateKey, EncodePrivateKey, PrivateKeyInfoRef};
use rand::TryCryptoRng;
use sec1::der::{AnyRef, asn1::OctetStringRef};
use signature::hazmat::{PrehashSigner, RandomizedPrehashSigner};
use signature::{Keypair, Signer};
use signature::{MultipartSigner, RandomizedMultipartSigner, RandomizedSigner};
use std::{
    marker::PhantomData,
    ops::{Add, Sub},
};

use crate::{CompositeSignature, CompositeSigningKey, CompositeVerifyingKey, Label, MultiPartSignerWithContext, SignerWithContext, ToBytes, context_length};
use crate::{MyDigest, RandomizedMultiPartSignerWithContext};

///
/// Implements PKCS#8 private-key encoding for composite signing keys with a
/// byte representation and an associated algorithm identifier.
///
impl<SK1, SK2, S> EncodePrivateKey for CompositeSigningKey<SK1, SK2, S>
where
    S: SignatureAlgorithmIdentifier<Params = AnyRef<'static>>,
    Self: ToBytes,
{
    fn to_pkcs8_der(&self) -> pkcs8::Result<pkcs8::SecretDocument> {
        let private_key_bytes = self.to_bytes();

        let private_key_info = PrivateKeyInfoRef {
            algorithm: S::SIGNATURE_ALGORITHM_IDENTIFIER,
            private_key: OctetStringRef::new(private_key_bytes.as_ref())?,
            public_key: None,
        };
        pkcs8::SecretDocument::encode_msg(&private_key_info).map_err(pkcs8::Error::Asn1)
    }
}

///
/// Implements PKCS#8 private-key decoding for composite signing keys that can
/// be parsed from bytes and have an associated algorithm identifier.
///
impl<SK1, SK2, S> DecodePrivateKey for CompositeSigningKey<SK1, SK2, S>
where
    S: SignatureAlgorithmIdentifier<Params = sec1::der::AnyRef<'static>>,
    Self: for<'a> TryFrom<&'a [u8]>,
{
    fn from_pkcs8_der(bytes: &[u8]) -> Result<Self, pkcs8::Error> {
        let pkcs8 = PrivateKeyInfoRef::try_from(bytes)?;
        if pkcs8.algorithm != S::SIGNATURE_ALGORITHM_IDENTIFIER {
            return Err(pkcs8::Error::ParametersMalformed);
        }
        Self::try_from(pkcs8.private_key.as_bytes()).map_err(|_| pkcs8::Error::ParametersMalformed)
    }
}

///
/// Construction of a composite signing key from a byte slice
/// Splits the byte slice into the fixed first-component size and the remaining second-component bytes.
///
impl<SK1, SK2, D> CompositeSigningKey<SK1, SK2, D>
where
    SK1: KeyInit,
    SK2: for<'a> TryFrom<&'a [u8]>,
{
    /// Creates a composite signing key by splitting encoded key bytes between
    /// the first and second signing-key components.
    ///
    /// # Errors
    /// Returns [`InvalidKey`] if the input is too short or either component
    /// cannot be parsed.
    pub fn new_from_slice(key: &[u8]) -> Result<Self, InvalidKey> {
        let (key1, key2) = key.split_at_checked(SK1::KeySize::USIZE).ok_or(InvalidKey)?;
        let signer1 = SK1::new_from_slice(key1).map_err(|_| InvalidKey)?; //SK1::try_from(key1)?;
        let signer2 = SK2::try_from(key2).map_err(|_| InvalidKey)?;

        Ok(Self {
            signing_key1: signer1,
            signing_key2: signer2,
            phantom: PhantomData,
        })
    }
}

impl<SK1, SK2, D2> TryFrom<&[u8]> for CompositeSigningKey<SK1, SK2, D2>
where
    SK1: KeyInit,
    SK2: for<'a> TryFrom<&'a [u8]>,
{
    type Error = InvalidKey;
    fn try_from(value: &[u8]) -> Result<Self, Self::Error> {
        Self::new_from_slice(value)
    }
}

impl<SK1, SK2, D2> ToBytes for CompositeSigningKey<SK1, SK2, D2>
where
    SK1: ToBytes,
    SK2: ToBytes,
{
    type Repr = Vec<u8>;
    fn to_bytes(&self) -> Self::Repr {
        //Box<[u8]> {
        let key1 = self.signing_key1.to_bytes();
        let key2 = self.signing_key2.to_bytes();
        [key1.as_ref(), key2.as_ref()].concat()
    }
}

///
/// Fixed-size signing-key components produce a composite key whose size is their sum.
///
impl<SK1, SK2, S> KeySizeUser for CompositeSigningKey<SK1, SK2, S>
where
    SK1: KeySizeUser,
    SK2: KeySizeUser,
    SK1::KeySize: Add<SK2::KeySize>,
    Sum<SK1::KeySize, SK2::KeySize>: ArraySize,
{
    type KeySize = Sum<SK1::KeySize, SK2::KeySize>;
}

///
/// Implementation of TryKeyInit for fixed size signing keys
///
impl<SK1, SK2, D2> TryKeyInit for CompositeSigningKey<SK1, SK2, D2>
where
    SK1: KeySizeUser + KeyInit,
    SK2: KeySizeUser + for<'a> TryFrom<&'a [u8]>,
    SK1::KeySize: Add<SK2::KeySize>,
    Sum<SK1::KeySize, SK2::KeySize>: ArraySize + Sub<SK1::KeySize>,
    Diff<Sum<SK1::KeySize, SK2::KeySize>, SK1::KeySize>: ArraySize,
{
    fn new(key: &Key<Self>) -> Result<Self, InvalidKey> {
        let (key1, key2) = key.split_ref::<SK1::KeySize>();
        let signer1 = SK1::new_from_slice(key1).map_err(|_| InvalidKey)?;
        let signer2 = SK2::try_from(key2).map_err(|_| InvalidKey)?;

        Ok(Self {
            signing_key1: signer1,
            signing_key2: signer2,
            phantom: PhantomData,
        })
    }
}

///
/// Implementation of Generate trait for CompositeSigningKey
///
impl<SK1, SK2, SG1, SG2, D> Generate for CompositeSigningKey<SK1, SK2, CompositeSignature<SG1, SG2, D>>
where
    SK1: Generate,
    SK2: Generate,
{
    fn try_generate_from_rng<R: TryCryptoRng + ?Sized>(rng: &mut R) -> Result<Self, R::Error> {
        let signer1 = SK1::try_generate_from_rng(rng)?;
        let signer2 = SK2::try_generate_from_rng(rng)?;
        Ok(Self {
            signing_key1: signer1,
            signing_key2: signer2,
            phantom: PhantomData,
        })
    }
}

impl<SK1, SK2, S> Keypair for CompositeSigningKey<SK1, SK2, S>
where
    S: Clone,
    SK1: Keypair,
    SK2: Keypair,
    SK1::VerifyingKey: Clone,
    SK2::VerifyingKey: Clone,
{
    type VerifyingKey = CompositeVerifyingKey<SK1::VerifyingKey, SK2::VerifyingKey, S>;
    fn verifying_key(&self) -> CompositeVerifyingKey<SK1::VerifyingKey, SK2::VerifyingKey, S> {
        CompositeVerifyingKey {
            verifying_key1: self.signing_key1.verifying_key(),
            verifying_key2: self.signing_key2.verifying_key(),
            digest: PhantomData,
        }
    }
}

impl<SK1, SK2, SG1, SG2, D> Signer<CompositeSignature<SG1, SG2, D>> for CompositeSigningKey<SK1, SK2, CompositeSignature<SG1, SG2, D>>
where
    Self: MultiPartSignerWithContext<CompositeSignature<SG1, SG2, D>>,
{
    fn try_sign(&self, msg: &[u8]) -> Result<CompositeSignature<SG1, SG2, D>, signature::Error> {
        self.try_multipart_signer_with_context(&[msg], &[])
    }
}

///
/// Implements context-aware single-message signing for `CompositeSigningKey`.
/// The first signer must support context, but the second does not.
///
impl<SK1, SK2, SG1, SG2, D> SignerWithContext<CompositeSignature<SG1, SG2, D>> for CompositeSigningKey<SK1, SK2, CompositeSignature<SG1, SG2, D>>
where
    Self: MultiPartSignerWithContext<CompositeSignature<SG1, SG2, D>>,
{
    fn try_sign_with_context(&self, msg: &[u8], context: &[u8]) -> Result<CompositeSignature<SG1, SG2, D>, signature::Error> {
        self.try_multipart_signer_with_context(&[msg], context)
    }
}

///
/// Implements context-aware multipart signing for `CompositeSigningKey`.
/// The first signer receives the context directly; the second signs the
/// domain-separated payload containing it.
///
impl<SK1, SK2, SG1, SG2, D> MultiPartSignerWithContext<CompositeSignature<SG1, SG2, D>> for CompositeSigningKey<SK1, SK2, CompositeSignature<SG1, SG2, D>>
where
    CompositeSignature<SG1, SG2, D>: Label,
    SK1: MultiPartSignerWithContext<SG1>,
    SK2: MultipartSigner<SG2>,
    D: MyDigest,
{
    fn try_multipart_signer_with_context(&self, msgs: &[&[u8]], context: &[u8]) -> Result<CompositeSignature<SG1, SG2, D>, signature::Error> {
        self.sign_prehash_with_context(&D::digest(msgs), context)
    }
}

///
/// Implements prehash signing for `CompositeSigningKey`.
///
impl<SK1, SK2, SG1, SG2, D> PrehashSigner<CompositeSignature<SG1, SG2, D>> for CompositeSigningKey<SK1, SK2, CompositeSignature<SG1, SG2, D>>
where
    CompositeSignature<SG1, SG2, D>: Label,
    SK1: MultiPartSignerWithContext<SG1>,
    SK2: MultipartSigner<SG2>,
{
    fn sign_prehash(&self, prehash: &[u8]) -> Result<CompositeSignature<SG1, SG2, D>, signature::Error> {
        self.sign_prehash_with_context(prehash, &[])
    }
}

impl<SK1, SK2, SG1, SG2, D> CompositeSigningKey<SK1, SK2, CompositeSignature<SG1, SG2, D>>
where
    CompositeSignature<SG1, SG2, D>: Label,
    SK1: MultiPartSignerWithContext<SG1>,
    SK2: MultipartSigner<SG2>,
{
    fn sign_prehash_with_context(&self, prehash: &[u8], context: &[u8]) -> Result<CompositeSignature<SG1, SG2, D>, signature::Error> {
        let context_length = context_length(context)?;
        let payload = [b"CompositeAlgorithmSignatures2025".as_slice(), CompositeSignature::<SG1, SG2, D>::LABEL, &context_length, context, prehash];

        let signature1 = self.signing_key1.try_multipart_signer_with_context(&payload, CompositeSignature::<SG1, SG2, D>::LABEL)?;
        let signature2 = self.signing_key2.multipart_sign(&payload);

        Ok(CompositeSignature { signature1, signature2, phantom: PhantomData })
    }
}

///
/// Implements randomized single-message signing for `CompositeSigningKey`.
///
impl<SK1, SK2, SG1, SG2, D> RandomizedSigner<CompositeSignature<SG1, SG2, D>> for CompositeSigningKey<SK1, SK2, CompositeSignature<SG1, SG2, D>>
where
    Self: RandomizedMultiPartSignerWithContext<CompositeSignature<SG1, SG2, D>>,
{
    /// Signs `msg` using randomness from `rng` and an empty context.
    ///
    /// # Errors
    /// Returns an error if either signature component cannot be created.
    fn try_sign_with_rng<R: TryCryptoRng + ?Sized>(&self, rng: &mut R, msg: &[u8]) -> Result<CompositeSignature<SG1, SG2, D>, signature::Error> {
        self.try_multipart_signer_with_context_and_rng(rng, &[msg], &[])
    }
}

///
/// Implements randomized multipart signing for `CompositeSigningKey`.
///
impl<SK1, SK2, SG1, SG2, D> RandomizedMultipartSigner<CompositeSignature<SG1, SG2, D>> for CompositeSigningKey<SK1, SK2, CompositeSignature<SG1, SG2, D>>
where
    Self: RandomizedMultiPartSignerWithContext<CompositeSignature<SG1, SG2, D>>,
{
    /// Signs each message part using randomness from `rng` and an empty context.
    ///
    /// # Errors
    /// Returns an error if either signature component cannot be created.
    fn try_multipart_sign_with_rng<R: TryCryptoRng + ?Sized>(&self, rng: &mut R, msg: &[&[u8]]) -> Result<CompositeSignature<SG1, SG2, D>, signature::Error> {
        self.try_multipart_signer_with_context_and_rng(rng, msg, &[])
    }
}
///
/// Implements context-aware randomized multipart signing for `CompositeSigningKey`.
///
impl<SK1, SK2, SG1, SG2, D> RandomizedMultiPartSignerWithContext<CompositeSignature<SG1, SG2, D>> for CompositeSigningKey<SK1, SK2, CompositeSignature<SG1, SG2, D>>
where
    CompositeSignature<SG1, SG2, D>: Label,
    SK1: RandomizedMultiPartSignerWithContext<SG1>,
    SK2: RandomizedMultipartSigner<SG2>,
    D: MyDigest,
{
    /// Signs multipart input after digesting its parts and binding the context.
    ///
    /// # Errors
    /// Returns an error if `context` exceeds 255 bytes or digesting or either
    /// component signature fails.
    fn try_multipart_signer_with_context_and_rng<R: TryCryptoRng + ?Sized>(&self, rng: &mut R, msgs: &[&[u8]], context: &[u8]) -> Result<CompositeSignature<SG1, SG2, D>, signature::Error> {
        self.sign_prehash_with_context_and_rng(rng, &D::digest(msgs), context)
    }
}

///
/// Implements randomized prehash signing for `CompositeSigningKey`.
///
impl<SK1, SK2, SG1, SG2, D> RandomizedPrehashSigner<CompositeSignature<SG1, SG2, D>> for CompositeSigningKey<SK1, SK2, CompositeSignature<SG1, SG2, D>>
where
    CompositeSignature<SG1, SG2, D>: Label,
    SK1: RandomizedMultiPartSignerWithContext<SG1>,
    SK2: RandomizedMultipartSigner<SG2>,
{
    /// Signs a precomputed digest using randomness from `rng` and an empty context.
    ///
    /// # Errors
    /// Returns an error if either signature component cannot be created.
    fn sign_prehash_with_rng<R: TryCryptoRng + ?Sized>(&self, rng: &mut R, prehash: &[u8]) -> Result<CompositeSignature<SG1, SG2, D>, signature::Error> {
        self.sign_prehash_with_context_and_rng(rng, prehash, &[])
    }
}

///
/// Signs a precomputed digest with a context, passing the composed payload to
/// both component signers.
///
impl<SK1, SK2, SG1, SG2, D> CompositeSigningKey<SK1, SK2, CompositeSignature<SG1, SG2, D>>
where
    CompositeSignature<SG1, SG2, D>: Label,
    SK1: RandomizedMultiPartSignerWithContext<SG1>,
    SK2: RandomizedMultipartSigner<SG2>,
{
    /// Signs a precomputed digest while binding an application-specific context.
    ///
    /// # Errors
    /// Returns an error if `context` exceeds 255 bytes or either signature
    /// component cannot be created.
    fn sign_prehash_with_context_and_rng<R: TryCryptoRng + ?Sized>(&self, rng: &mut R, prehash: &[u8], context: &[u8]) -> Result<CompositeSignature<SG1, SG2, D>, signature::Error> {
        let context_length = context_length(context)?;
        let payload = [b"CompositeAlgorithmSignatures2025".as_slice(), CompositeSignature::<SG1, SG2, D>::LABEL, &context_length, context, prehash];

        let signature1 = self.signing_key1.try_multipart_signer_with_context_and_rng(rng, &payload, CompositeSignature::<SG1, SG2, D>::LABEL)?;
        let signature2 = self.signing_key2.try_multipart_sign_with_rng(rng, &payload)?;

        Ok(CompositeSignature { signature1, signature2, phantom: PhantomData })
    }
}
