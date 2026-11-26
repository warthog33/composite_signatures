use std::convert::Infallible;
use std::ops::Add;

use ecdsa::der::{MaxOverhead, MaxSize};
use ecdsa::elliptic_curve::ops::Invert;
use ecdsa::elliptic_curve::sec1::{FromSec1Point, ToSec1Point, UncompressedPointSize};
use ecdsa::elliptic_curve::subtle::CtOption;
use ecdsa::elliptic_curve::{AffinePoint, CurveArithmetic, DecodeError, FieldBytesSize, Scalar, SecretKey};
use ecdsa::{DigestAlgorithm, EcdsaCurve, SignatureEncoding};

use cipher::common::{Generate, InvalidKey, KeyExport, KeySizeUser, TryKeyInit};
use hybrid_array::{Array, ArraySize, typenum::U32};
use rand::TryCryptoRng;
use sec1::{
    EcPrivateKey,
    der::{Encode, oid::AssociatedOid},
    point::ModulusSize,
};
use signature::{Keypair, MultipartSigner, MultipartVerifier, RandomizedMultipartSigner};

use crate::ToBytes;

/// An ECDSA signature used as one component of a composite signature.
#[derive(Clone, Debug, PartialEq)]
pub struct Signature<C: EcdsaCurve>(pub ecdsa::Signature<C>);

/// An ECDSA signing key used as one component of a composite signing key.
#[derive(Debug, PartialEq)]
pub struct SigningKey<C: EcdsaCurve + CurveArithmetic>(ecdsa::SigningKey<C>);

/// An ECDSA verifying key used as one component of a composite verifying key.
#[derive(Clone, Debug, PartialEq)]
pub struct VerifyingKey<C: EcdsaCurve + CurveArithmetic>(ecdsa::VerifyingKey<C>);

impl<C: EcdsaCurve> From<ecdsa::Signature<C>> for Signature<C> {
    /// Wraps an existing ECDSA signature.
    fn from(value: ecdsa::Signature<C>) -> Self {
        Self(value)
    }
}
impl<C: EcdsaCurve + CurveArithmetic> From<ecdsa::SigningKey<C>> for SigningKey<C> {
    /// Wraps an existing ECDSA signing key.
    fn from(value: ecdsa::SigningKey<C>) -> Self {
        Self(value)
    }
}
impl<C: EcdsaCurve + CurveArithmetic> From<ecdsa::VerifyingKey<C>> for VerifyingKey<C> {
    /// Wraps an existing ECDSA verifying key.
    fn from(value: ecdsa::VerifyingKey<C>) -> Self {
        Self(value)
    }
}

impl<C: EcdsaCurve + CurveArithmetic> TryFrom<&[u8]> for Signature<C>
where
    <C::FieldBytesSize as Add>::Output: Add<U32> + Add<MaxOverhead> + ArraySize,
    MaxSize<C>: ArraySize,
{
    type Error = ecdsa::Error;
    /// Parses a DER-encoded ECDSA signature.
    ///
    /// # Errors
    /// Returns an ECDSA error if `value` is not a valid DER signature.
    fn try_from(value: &[u8]) -> Result<Self, Self::Error>
    where
        Self: Sized,
    {
        ecdsa::Signature::<C>::from_der(value).map(|v| v.into())
    }
}

impl<C: EcdsaCurve> TryInto<Box<[u8]>> for Signature<C>
where
    <C::FieldBytesSize as Add>::Output: Add<U32> + Add<MaxOverhead> + ArraySize,
    MaxSize<C>: ArraySize,
{
    type Error = Infallible;

    /// Encodes this signature as a DER byte buffer.
    fn try_into(self) -> Result<Box<[u8]>, Self::Error> {
        Ok(self.0.to_der().into())
    }
}

impl<C: EcdsaCurve + CurveArithmetic> SignatureEncoding for Signature<C>
where
    <C::FieldBytesSize as Add>::Output: Add<U32> + Add<MaxOverhead> + ArraySize,
    MaxSize<C>: ArraySize,
{
    type Repr = Box<[u8]>;
}

///
/// Construction of an ecdsa signing key for a byte array in sec1 der format.
///
impl<C> TryFrom<&[u8]> for SigningKey<C>
where
    C: EcdsaCurve + CurveArithmetic + AssociatedOid,
    AffinePoint<C>: FromSec1Point<C> + ToSec1Point<C>,
    FieldBytesSize<C>: ModulusSize,
{
    type Error = DecodeError;
    /// Parses an SEC1 DER-encoded ECDSA signing key.
    ///
    /// # Errors
    /// Returns a decoding error if `value` is not a valid SEC1 private key.
    fn try_from(value: &[u8]) -> Result<Self, Self::Error>
    where
        Self: Sized,
    {
        let sk = SecretKey::<C>::from_sec1_der(value)?;
        Ok(ecdsa::SigningKey::<C>::from(sk).into())
    }
}

///
/// Convert to sec1 der encoded private key, with the optional parameters field set to the curve and without the public key
///
impl<C> ToBytes for SigningKey<C>
where
    C: EcdsaCurve + CurveArithmetic + AssociatedOid,
    AffinePoint<C>: FromSec1Point<C> + ToSec1Point<C>,
    FieldBytesSize<C>: ModulusSize,
{
    type Repr = Box<[u8]>;
    /// Encodes this signing key as SEC1 DER bytes.
    fn to_bytes(&self) -> Self::Repr {
        //Box<[u8]> {
        let sk = self.0.to_bytes();
        let ec_private_key = EcPrivateKey {
            private_key: &sk,
            parameters: Some(C::OID.into()),
            public_key: None,
        };
        ec_private_key.to_der().unwrap().into()
    }
}

///
/// Implements key-pair derivation for an ECDSA signing key.
///
impl<C> Keypair for SigningKey<C>
where
    C: EcdsaCurve + CurveArithmetic,
{
    type VerifyingKey = VerifyingKey<C>;
    /// Returns the public verification key corresponding to this signing key.
    fn verifying_key(&self) -> Self::VerifyingKey {
        (*self.0.verifying_key()).into()
    }
}

impl<C: EcdsaCurve + CurveArithmetic> Generate for SigningKey<C> {
    /// Generates an ECDSA signing key using `rng`.
    ///
    /// # Errors
    /// Returns the random number generator's error if key generation fails.
    fn try_generate_from_rng<R: TryCryptoRng + ?Sized>(rng: &mut R) -> Result<Self, R::Error> {
        let sk: ecdsa::SigningKey<C> = Generate::try_generate_from_rng(rng)?;
        Ok(sk.into())
    }
}

impl<C> MultipartSigner<Signature<C>> for SigningKey<C>
where
    C: EcdsaCurve + CurveArithmetic + DigestAlgorithm,
    Scalar<C>: Invert<Output = CtOption<Scalar<C>>>,
{
    /// Signs the multipart message and returns an ECDSA signature.
    ///
    /// # Errors
    /// Returns an ECDSA error if signing fails.
    fn try_multipart_sign(&self, msg: &[&[u8]]) -> Result<Signature<C>, ecdsa::Error> {
        self.0.try_multipart_sign(msg).map(|sig: ecdsa::Signature<C>| sig.into())
    }
}

impl<C> RandomizedMultipartSigner<Signature<C>> for SigningKey<C>
where
    C: EcdsaCurve + CurveArithmetic + DigestAlgorithm,
    Scalar<C>: Invert<Output = CtOption<Scalar<C>>>,
{
    /// Signs the multipart message and returns an ECDSA signature.
    ///
    /// # Errors
    /// Returns an ECDSA error if signing fails.
    fn try_multipart_sign_with_rng<R: TryCryptoRng + ?Sized>(&self, rng: &mut R, msg: &[&[u8]]) -> Result<Signature<C>, ecdsa::Error> {
        self.0.try_multipart_sign_with_rng(rng, msg).map(|sig: ecdsa::Signature<C>| sig.into())
    }
}

/////////////////// Ecdsa Verifying Key //////////////////////

impl<C> KeySizeUser for VerifyingKey<C>
where
    C: EcdsaCurve + CurveArithmetic,
    C::AffinePoint: FromSec1Point<C> + ToSec1Point<C>,
    C::FieldBytesSize: ModulusSize,
{
    type KeySize = UncompressedPointSize<C>;
}

impl<C> TryKeyInit for VerifyingKey<C>
where
    C: EcdsaCurve + CurveArithmetic,
    C::AffinePoint: FromSec1Point<C> + ToSec1Point<C>,
    C::FieldBytesSize: ModulusSize,
{
    /// Initializes a verifying key from its uncompressed SEC1 point encoding.
    ///
    /// # Errors
    /// Returns [`InvalidKey`] if `bytes` does not encode a valid point.
    fn new(bytes: &Array<u8, Self::KeySize>) -> Result<Self, InvalidKey>
    where
        Self: Sized,
    {
        ecdsa::VerifyingKey::<C>::from_sec1_bytes(bytes.as_slice()).map_err(|_| InvalidKey).map(|v| v.into())
    }
}

impl<C> KeyExport for VerifyingKey<C>
where
    C: EcdsaCurve + CurveArithmetic,
    C::AffinePoint: FromSec1Point<C> + ToSec1Point<C>,
    C::FieldBytesSize: ModulusSize,
{
    /// Exports this verifying key as an uncompressed SEC1 point.
    fn to_bytes(&self) -> Array<u8, Self::KeySize>
    where
        Self: Sized,
    {
        self.0.to_sec1_point(false).as_bytes().try_into().unwrap()
    }
}

impl<C> ToBytes for VerifyingKey<C>
where
    Self: KeyExport,
    C: EcdsaCurve + CurveArithmetic,
{
    type Repr = Array<u8, <Self as KeySizeUser>::KeySize>;
    /// Exports this verifying key as fixed-size public-key bytes.
    fn to_bytes(&self) -> Array<u8, <VerifyingKey<C> as KeySizeUser>::KeySize>
    where
        Self: Sized,
    {
        KeyExport::to_bytes(self)
    }
}

impl<C: EcdsaCurve + CurveArithmetic + DigestAlgorithm> MultipartVerifier<Signature<C>> for VerifyingKey<C> {
    /// Verifies an ECDSA signature over a multipart message.
    ///
    /// # Errors
    /// Returns an error if the signature is invalid.
    fn multipart_verify(&self, msg: &[&[u8]], signature: &Signature<C>) -> Result<(), signature::Error> {
        self.0.multipart_verify(msg, &signature.0)
    }
}
