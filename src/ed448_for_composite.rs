use ed448_goldilocks_plus::SigningError;
use hybrid_array::Array;

use cipher::common::{Generate, InvalidKey, KeyExport, KeySizeUser, TryKeyInit};
use rand::TryCryptoRng;
use sec1::consts::{U57, U114};
use signature::{Keypair, MultipartSigner, MultipartVerifier, SignatureEncoding, Signer, Verifier};

use crate::{SignatureSizeUser, ToBytes};

#[derive(Clone, Debug, PartialEq)]
/// An Ed448 signature used as a component of a composite signature.
pub struct Signature(ed448_goldilocks_plus::Signature);

#[derive(Clone, Debug, PartialEq)]
/// An Ed448 signing key used as a component of a composite signing key.
pub struct SigningKey(ed448_goldilocks_plus::SigningKey);

#[derive(Clone, Debug, PartialEq)]
/// An Ed448 verifying key used as a component of a composite verifying key.
pub struct VerifyingKey(ed448_goldilocks_plus::VerifyingKey);

impl From<ed448_goldilocks_plus::Signature> for Signature {
    fn from(value: ed448_goldilocks_plus::Signature) -> Self {
        Self(value)
    }
}
impl From<ed448_goldilocks_plus::SigningKey> for SigningKey {
    fn from(value: ed448_goldilocks_plus::SigningKey) -> Self {
        Self(value)
    }
}
impl From<ed448_goldilocks_plus::VerifyingKey> for VerifyingKey {
    fn from(value: ed448_goldilocks_plus::VerifyingKey) -> Self {
        Self(value)
    }
}

impl SignatureSizeUser for Signature {
    type SignatureSize = U114;
}

impl TryFrom<&[u8]> for Signature {
    type Error = SigningError;
    fn try_from(value: &[u8]) -> Result<Self, SigningError>
    where
        Self: Sized,
    {
        value.try_into().map(|inner: ed448_goldilocks_plus::Signature| inner.into())
    }
}

impl TryInto<Array<u8, U114>> for Signature {
    type Error = InvalidKey;

    fn try_into(self) -> Result<Array<u8, U114>, Self::Error> {
        Ok(self.0.to_bytes().into())
    }
}
impl SignatureEncoding for Signature {
    type Repr = Array<u8, U114>;
}

///
/// Implements signing for the Ed448 signing key.
/// Ed448 doesn't have a multipart signing function, so we have to concatenate all fields first
///
impl MultipartSigner<Signature> for SigningKey {
    fn try_multipart_sign(&self, msg: &[&[u8]]) -> Result<Signature, signature::Error> {
        let msg: Vec<u8> = msg.iter().flat_map(|part| part.iter()).copied().collect();
        self.0.try_sign(&msg).map(|sig| sig.into())
    }
}

impl KeySizeUser for SigningKey {
    type KeySize = U57;
}

impl Generate for SigningKey {
    fn try_generate_from_rng<R: TryCryptoRng + ?Sized>(rng: &mut R) -> Result<Self, R::Error> {
        //Ok(Self{inner: ed448_goldilocks_plus::SigningKey::generate(&mut UnwrapErr(rng))})
        //Ok(ed448_goldilocks_plus::SigningKey::generate(&mut UnwrapErr(rng)).into())
        let mut secret_scalar = ed448_goldilocks_plus::SecretKey::default();
        rng.try_fill_bytes(secret_scalar.as_mut())?;
        Ok(ed448_goldilocks_plus::SigningKey::from(&secret_scalar).into())
    }
}

impl TryFrom<&[u8]> for SigningKey {
    type Error = InvalidKey;
    fn try_from(value: &[u8]) -> Result<Self, InvalidKey>
    where
        Self: Sized,
    {
        let value = Array::try_from(value).map_err(|_| InvalidKey)?;
        Ok(ed448_goldilocks_plus::SigningKey::from_bytes(&value).into())
    }
}

impl ToBytes for SigningKey {
    type Repr = Array<u8, U57>;
    fn to_bytes(&self) -> Self::Repr {
        // shake::digest::Key<Self> {
        *self.0.as_bytes()
    }
}
///
/// Implements key-pair derivation for the Ed448 signing key.
///
impl Keypair for SigningKey {
    type VerifyingKey = VerifyingKey;
    fn verifying_key(&self) -> Self::VerifyingKey {
        self.0.verifying_key().into()
    }
}

impl KeySizeUser for VerifyingKey {
    type KeySize = U57;
}
impl KeyExport for VerifyingKey {
    fn to_bytes(&self) -> Array<u8, Self::KeySize>
    where
        Self: Sized,
    {
        self.0.to_bytes().into()
    }
}
impl ToBytes for VerifyingKey
where
    Self: KeyExport,
{
    type Repr = Array<u8, <Self as KeySizeUser>::KeySize>;
    fn to_bytes(&self) -> Array<u8, <VerifyingKey as KeySizeUser>::KeySize>
    where
        Self: Sized,
    {
        KeyExport::to_bytes(self)
    }
}

impl TryKeyInit for VerifyingKey {
    fn new(bytes: &Array<u8, Self::KeySize>) -> Result<Self, InvalidKey>
    where
        Self: Sized,
    {
        ed448_goldilocks_plus::VerifyingKey::from_bytes(&bytes.0).map_err(|_| InvalidKey).map(|v| v.into())
    }
}
impl MultipartVerifier<Signature> for VerifyingKey {
    fn multipart_verify(&self, msg: &[&[u8]], signature: &Signature) -> Result<(), signature::Error> {
        let msg: Vec<u8> = msg.iter().flat_map(|part| part.iter()).copied().collect();
        self.0.verify(&msg, &signature.0)
    }
}
