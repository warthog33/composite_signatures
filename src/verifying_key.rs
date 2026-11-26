use cipher::array::typenum::{Sum, Unsigned};
use cipher::array::{Array, ArraySize};
use cipher::common::{InvalidKey, KeyExport, TryKeyInit};
use cipher::{Key, KeyInit, KeySizeUser};

use pkcs8::{DecodePublicKey, EncodePublicKey, spki, spki::SignatureAlgorithmIdentifier};
use sec1::der::{AnyRef, Decode};
use signature::hazmat::PrehashVerifier;
use signature::{MultipartVerifier, Verifier};
use std::{
    marker::PhantomData,
    ops::{Add, Sub},
};

use crate::MyDigest;
use crate::{CompositeSignature, CompositeVerifyingKey, Label, MultiPartVerifierWithContext, ToBytes, VerifierWithContext, context_length};

///
/// Implementation of EncodePublicKey for composite verifying keys
///
impl<VK1, VK2, S> EncodePublicKey for CompositeVerifyingKey<VK1, VK2, S>
where
    S: SignatureAlgorithmIdentifier<Params = AnyRef<'static>>,
    Self: ToBytes,
{
    fn to_public_key_der(&self) -> spki::Result<pkcs8::Document> {
        let subject_public_key = self.to_bytes();

        pkcs8::SubjectPublicKeyInfoRef {
            algorithm: S::SIGNATURE_ALGORITHM_IDENTIFIER,
            subject_public_key: pkcs8::der::asn1::BitStringRef::new(0, subject_public_key.as_ref())?,
        }
        .try_into()
    }
}

///
/// Implementation of DecodePublicKey for composite verifying keys
///
impl<VK1, VK2, S> DecodePublicKey for CompositeVerifyingKey<VK1, VK2, S>
where
    S: SignatureAlgorithmIdentifier<Params = AnyRef<'static>>,
    Self: for<'a> TryFrom<&'a [u8]>,
{
    fn from_public_key_der(bytes: &[u8]) -> pkcs8::spki::Result<Self> {
        let spki = pkcs8::SubjectPublicKeyInfoRef::from_der(bytes)?;
        if spki.algorithm != S::SIGNATURE_ALGORITHM_IDENTIFIER {
            return Err(pkcs8::spki::Error::KeyMalformed);
        }
        let Some(bytes) = spki.subject_public_key.as_bytes() else {
            return Err(pkcs8::spki::Error::KeyMalformed);
        };
        Self::try_from(bytes).map_err(|_| pkcs8::spki::Error::KeyMalformed)
    }
}

impl<VK1, VK2, S> CompositeVerifyingKey<VK1, VK2, S>
where
    Self: for<'a> TryFrom<&'a [u8]>,
{
    /// Creates a composite verifying key from its encoded byte representation.
    ///
    /// # Errors
    /// Returns [`InvalidKey`] if the byte representation is malformed or does
    /// not contain valid key components.
    pub fn new_from_slice(value: &[u8]) -> Result<Self, InvalidKey> {
        Self::try_from(value).map_err(|_| InvalidKey)
    }
}

impl<VK1, VK2, D> PartialEq for CompositeVerifyingKey<VK1, VK2, D>
where
    VK1: PartialEq,
    VK2: PartialEq,
{
    fn eq(&self, other: &Self) -> bool {
        self.verifying_key1 == other.verifying_key1 && self.verifying_key2 == other.verifying_key2 && self.digest == other.digest
    }
}

///
/// Implements byte serialization for composite verifying keys whose second
/// component is an RSA public-key wrapper.
///
/// Would like it to be fully generic over VK2, but compiler can't distinguish between Repr of VK2 and throws a coherence issue
///
#[cfg(feature = "rustcrypto-rsa")]
impl<VK1, VK2, D2> ToBytes for CompositeVerifyingKey<VK1, crate::rsa_for_composite::VerifyingKey<VK2>, D2>
where
    VK1: KeyExport,
    crate::rsa_for_composite::VerifyingKey<VK2>: ToBytes<Repr = Box<[u8]>>,
{
    type Repr = Box<[u8]>;
    fn to_bytes(&self) -> Self::Repr {
        //Box<[u8]> {
        let keybytes1 = self.verifying_key1.to_bytes(); // VK1::to_bytes(&self.verifier1);
        let keybytes2 = self.verifying_key2.to_bytes(); //rsa_for_composite::VerifyingKey::<VK2>::to_bytes(&self.verifier2);
        [keybytes1.as_ref(), keybytes2.as_ref()].concat().into_boxed_slice()
    }
}

///
/// Standard case where both verification keys are of fixed size and implement KeyExport
///
impl<VK1, VK2, D2> ToBytes for CompositeVerifyingKey<VK1, VK2, D2>
where
    VK1: KeyExport,
    VK2: KeyExport + ToBytes<Repr = Array<u8, VK2::KeySize>>,
    VK1::KeySize: Add<VK2::KeySize>,
    Sum<VK1::KeySize, VK2::KeySize>: ArraySize,
{
    type Repr = Array<u8, Sum<VK1::KeySize, VK2::KeySize>>;
    fn to_bytes(&self) -> Self::Repr {
        KeyExport::to_bytes(self)
    }
}

///
/// Implementation of KeyExport for composite verifying keys, of which both components
/// are also KeyExport. The key size is the sum of the two component key sizes.
///
impl<VK1, VK2, D2> KeyExport for CompositeVerifyingKey<VK1, VK2, D2>
where
    VK1: KeyExport,
    VK2: KeyExport,
    VK1::KeySize: Add<VK2::KeySize>,
    Sum<VK1::KeySize, VK2::KeySize>: ArraySize,
{
    fn to_bytes(&self) -> Key<Self> {
        let keybytes1 = VK1::to_bytes(&self.verifying_key1);
        let keybytes2 = VK2::to_bytes(&self.verifying_key2);
        keybytes1.concat(keybytes2)
    }
}

///
/// For fixed-size composite verifying-key components, the key size is the sum
/// of the two component key sizes.
///
impl<VK1, VK2, S> KeySizeUser for CompositeVerifyingKey<VK1, VK2, S>
where
    VK1: KeySizeUser,
    VK2: KeySizeUser,
    VK1::KeySize: Add<VK2::KeySize>,
    Sum<VK1::KeySize, VK2::KeySize>: ArraySize,
{
    type KeySize = Sum<VK1::KeySize, VK2::KeySize>;
}

impl<VK1, VK2, S> TryKeyInit for CompositeVerifyingKey<VK1, VK2, S>
where
    VK1: KeyInit,
    VK2: TryKeyInit,
    VK1::KeySize: Add<VK2::KeySize>,
    Sum<VK1::KeySize, VK2::KeySize>: Sub<VK1::KeySize, Output = VK2::KeySize> + ArraySize,
{
    fn new(key: &Key<Self>) -> Result<CompositeVerifyingKey<VK1, VK2, S>, InvalidKey> {
        let (key1, key2) = key.split_ref::<VK1::KeySize>();
        let verifier1 = VK1::new(key1);
        let verifier2 = VK2::new(key2)?;
        Ok(Self {
            verifying_key1: verifier1,
            verifying_key2: verifier2,
            digest: PhantomData,
        })
    }
}

///
/// Implements import for composite verifying keys whose components are fixed-size and implement `TryKeyInit`.
///
impl<VK1, VK2, D2> TryFrom<&[u8]> for CompositeVerifyingKey<VK1, VK2, D2>
where
    VK1: KeyInit,
    VK2: TryKeyInit,
    VK1::KeySize: Add<VK2::KeySize>,
    Sum<VK1::KeySize, VK2::KeySize>: Sub<VK1::KeySize, Output = VK2::KeySize> + ArraySize,
{
    type Error = InvalidKey;
    fn try_from(key: &[u8]) -> Result<Self, Self::Error> {
        TryKeyInit::new_from_slice(key)
    }
}

#[cfg(feature = "rustcrypto-rsa")]
impl<VK1, VK2, D2> TryFrom<&[u8]> for CompositeVerifyingKey<VK1, crate::rsa_for_composite::VerifyingKey<VK2>, D2>
where
    VK1: KeyInit,
    crate::rsa_for_composite::VerifyingKey<VK2>: for<'a> TryFrom<&'a [u8]>,
{
    type Error = InvalidKey;
    /// Rebuilds a composite verifying key from its fixed-size first component
    /// and a PKCS#1-encoded RSA public key.
    fn try_from(key: &[u8]) -> Result<Self, InvalidKey> {
        let (key1, key2) = key.split_at_checked(VK1::KeySize::USIZE).ok_or(InvalidKey)?;
        let verifier1 = VK1::new(key1.try_into().map_err(|_| InvalidKey)?);
        let verifier2 = key2.try_into().map_err(|_| InvalidKey)?;

        Ok(Self {
            verifying_key1: verifier1,
            verifying_key2: verifier2,
            digest: PhantomData,
        })
    }
}

impl<VK1, VK2, SG1, SG2, D> Verifier<CompositeSignature<SG1, SG2, D>> for CompositeVerifyingKey<VK1, VK2, CompositeSignature<SG1, SG2, D>>
where
    Self: MultiPartVerifierWithContext<CompositeSignature<SG1, SG2, D>>,
{
    fn verify(&self, msg: &[u8], signature: &CompositeSignature<SG1, SG2, D>) -> Result<(), signature::Error> {
        self.multipart_verify_with_context(&[msg], &[], signature)
    }
}

impl<VK1, VK2, SG1, SG2, D> VerifierWithContext<CompositeSignature<SG1, SG2, D>> for CompositeVerifyingKey<VK1, VK2, CompositeSignature<SG1, SG2, D>>
where
    Self: MultiPartVerifierWithContext<CompositeSignature<SG1, SG2, D>>,
{
    fn verify_with_context(&self, msg: &[u8], context: &[u8], signature: &CompositeSignature<SG1, SG2, D>) -> Result<(), signature::Error> {
        self.multipart_verify_with_context(&[msg], context, signature)
    }
}

impl<VK1, VK2, SG1, SG2, D> MultipartVerifier<CompositeSignature<SG1, SG2, D>> for CompositeVerifyingKey<VK1, VK2, CompositeSignature<SG1, SG2, D>>
where
    Self: MultiPartVerifierWithContext<CompositeSignature<SG1, SG2, D>>,
{
    fn multipart_verify(&self, msg: &[&[u8]], signature: &CompositeSignature<SG1, SG2, D>) -> Result<(), signature::Error> {
        self.multipart_verify_with_context(msg, &[], signature)
    }
}

impl<VK1, VK2, SG1, SG2, D> MultiPartVerifierWithContext<CompositeSignature<SG1, SG2, D>> for CompositeVerifyingKey<VK1, VK2, CompositeSignature<SG1, SG2, D>>
where
    CompositeSignature<SG1, SG2, D>: Label,
    VK1: MultiPartVerifierWithContext<SG1>,
    VK2: MultipartVerifier<SG2>,
    D: MyDigest,
{
    fn multipart_verify_with_context(&self, msgs: &[&[u8]], ctx: &[u8], signature: &CompositeSignature<SG1, SG2, D>) -> Result<(), signature::Error> {
        self.verify_prehash_with_context(&D::digest(msgs), ctx, signature)
    }
}

impl<VK1, VK2, SG1, SG2, D> PrehashVerifier<CompositeSignature<SG1, SG2, D>> for CompositeVerifyingKey<VK1, VK2, CompositeSignature<SG1, SG2, D>>
where
    CompositeSignature<SG1, SG2, D>: Label,
    VK1: MultiPartVerifierWithContext<SG1>,
    VK2: MultipartVerifier<SG2>,
{
    fn verify_prehash(&self, prehash: &[u8], signature: &CompositeSignature<SG1, SG2, D>) -> Result<(), signature::Error> {
        self.verify_prehash_with_context(prehash, &[], signature)
    }
}

impl<VK1, VK2, SG1, SG2, D> CompositeVerifyingKey<VK1, VK2, CompositeSignature<SG1, SG2, D>>
where
    CompositeSignature<SG1, SG2, D>: Label,
    VK1: MultiPartVerifierWithContext<SG1>,
    VK2: MultipartVerifier<SG2>,
{
    fn verify_prehash_with_context(&self, prehash: &[u8], context: &[u8], signature: &CompositeSignature<SG1, SG2, D>) -> Result<(), signature::Error> {
        let context_length = context_length(context)?;
        let payload = [b"CompositeAlgorithmSignatures2025".as_slice(), CompositeSignature::<SG1, SG2, D>::LABEL, &context_length, context, prehash];

        self.verifying_key1.multipart_verify_with_context(&payload, CompositeSignature::<SG1, SG2, D>::LABEL, &signature.signature1)?;
        self.verifying_key2.multipart_verify(&payload, &signature.signature2)
    }
}
