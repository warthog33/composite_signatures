use cipher::common::{Generate, InvalidKey, KeyExport, KeySizeUser, TryKeyInit};
use hybrid_array::{
    Array,
    typenum::{U32, U64},
};
use rand::TryCryptoRng;
use signature::{Keypair, MultipartSigner, MultipartVerifier, SignatureEncoding};

use crate::{SignatureSizeUser, ToBytes};

#[derive(Clone, Debug, PartialEq)]
/// An Ed25519 signature used as a component of a composite signature.
pub struct Signature(ed25519_dalek::Signature);

#[derive(Clone, Debug, PartialEq)]
/// An Ed25519 signing key used as a component of a composite signing key.
pub struct SigningKey(ed25519_dalek::SigningKey);

#[derive(Clone, Debug, PartialEq)]
/// An Ed25519 verifying key used as a component of a composite verifying key.
pub struct VerifyingKey(ed25519_dalek::VerifyingKey);

impl From<ed25519_dalek::Signature> for Signature {
    fn from(value: ed25519_dalek::Signature) -> Self {
        Self(value)
    }
}
impl From<ed25519_dalek::SigningKey> for SigningKey {
    fn from(value: ed25519_dalek::SigningKey) -> Self {
        Self(value)
    }
}
impl From<ed25519_dalek::VerifyingKey> for VerifyingKey {
    fn from(value: ed25519_dalek::VerifyingKey) -> Self {
        Self(value)
    }
}

///
/// Ed25519 is R||S, where both are 32 byte arrays
///
impl SignatureSizeUser for Signature {
    type SignatureSize = U64;
}

impl TryFrom<&[u8]> for Signature {
    type Error = InvalidKey;
    fn try_from(value: &[u8]) -> Result<Self, InvalidKey>
    where
        Self: Sized,
    {
        let sig: ed25519_dalek::Signature = value.try_into().map_err(|_| InvalidKey)?;
        Ok(sig.into())
    }
}

impl TryInto<Array<u8, U64>> for Signature {
    type Error = InvalidKey;

    fn try_into(self) -> Result<Array<u8, U64>, Self::Error> {
        Ok(self.to_bytes())
    }
}
impl SignatureEncoding for Signature {
    type Repr = Array<u8, U64>;

    fn to_bytes(&self) -> Self::Repr {
        self.0.to_bytes().into()
    }
}

impl KeySizeUser for SigningKey {
    type KeySize = U32;
}

impl Generate for SigningKey {
    /// Generates a 32-byte Ed25519 secret from `rng`.
    ///
    /// # Errors
    /// Propagates an error if the random number generator cannot provide the secret bytes.
    fn try_generate_from_rng<R: TryCryptoRng + ?Sized>(rng: &mut R) -> Result<Self, R::Error> {
        let mut secret = ed25519_dalek::SecretKey::default();
        rng.try_fill_bytes(&mut secret)?;
        Ok(ed25519_dalek::SigningKey::from_bytes(&secret).into())
    }
}
///
/// Construct an Ed25519 key from a slice representing the raw scalar private key
///
impl TryFrom<&[u8]> for SigningKey {
    type Error = InvalidKey;
    fn try_from(value: &[u8]) -> Result<Self, InvalidKey>
    where
        Self: Sized,
    {
        Ok(ed25519_dalek::SigningKey::new_from_slice(value)?.into())
    }
}

impl ToBytes for SigningKey {
    type Repr = Array<u8, U32>;
    fn to_bytes(&self) -> Self::Repr {
        // shake::digest::Key<Self> {
        (*self.0.as_bytes()).into()
    }
}

///
/// Implements key-pair derivation for the Ed25519 signing key.
///
impl Keypair for SigningKey {
    type VerifyingKey = VerifyingKey;
    fn verifying_key(&self) -> Self::VerifyingKey {
        self.0.verifying_key().into()
    }
}

///
/// Implements multipart signing for the Ed25519 `SigningKey`.
///
impl MultipartSigner<Signature> for SigningKey {
    fn try_multipart_sign(&self, msgs: &[&[u8]]) -> Result<Signature, signature::Error> {
        Ok(self.0.multipart_sign(msgs).into())
    }
}

//////////////// Verify Key ////////////////////

impl KeySizeUser for VerifyingKey {
    type KeySize = U32;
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
        ed25519_dalek::VerifyingKey::from_bytes(&bytes.0).map_err(|_| InvalidKey).map(|v| v.into())
    }
}

impl MultipartVerifier<Signature> for VerifyingKey {
    fn multipart_verify(&self, msgs: &[&[u8]], signature: &Signature) -> Result<(), signature::Error> {
        self.0.multipart_verify(msgs, &signature.0)
    }
}
