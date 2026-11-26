//! Composite digital-signature types and implementations combining a primary
//! signature scheme with a secondary scheme.

use std::marker::PhantomData;

use cipher::Array;
use hybrid_array::ArraySize;

use pkcs8::ObjectIdentifier;
use pkcs8::spki::{AlgorithmIdentifier, SignatureAlgorithmIdentifier};

use rand::TryCryptoRng;
use sec1::consts::{U32, U64};
use sec1::der::AnyRef;
use sec1::der::oid::AssociatedOid;
#[cfg(feature = "rustcrypto-sha2")]
use sha2::{Digest, Sha256, Sha384, Sha512};
#[cfg(feature = "rustcrypto-shake")]
use shake::{ExtendableOutput, Shake256};

/// Signature-related traits and encodings for composite signatures.
pub mod signature;
/// Composite signing-key types and signing implementations.
pub mod signing_key;
/// Composite verifying-key types and verification implementations.
pub mod verifying_key;

#[cfg(feature = "rustcrypto-ecdsa")]
/// ECDSA component types for composite signatures.
pub mod ecdsa_for_composite;
#[cfg(feature = "rustcrypto-ed25519")]
/// Ed25519 component types for composite signatures.
pub mod ed25519_for_composite;
#[cfg(feature = "rustcrypto-ed448")]
/// Ed448 component types for composite signatures.
pub mod ed448_for_composite;
#[cfg(feature = "rustcrypto-ml-dsa")]
/// ML-DSA context-aware signing and verification implementations.
pub mod ml_dsa_for_composite;
#[cfg(feature = "rustcrypto-rsa")]
/// RSA component types for composite signatures.
pub mod rsa_for_composite;
#[cfg(feature = "rustcrypto-ml-dsa")]
use ml_dsa::{MlDsa44, MlDsa65, MlDsa87};

/// Message-digest implementation used by a composite signature variant.
pub trait MyDigest {
    /// Fixed size of the digest output.
    type OutputSize: ArraySize;

    /// Hashes message parts in order as one concatenated message.
    fn digest(msgs: &[&[u8]]) -> Array<u8, Self::OutputSize>;
}

pub(crate) fn context_length(context: &[u8]) -> Result<[u8; 1], ::signature::Error> {
    let length = u8::try_from(context.len()).map_err(|_| ::signature::Error::new())?;
    Ok([length])
}

#[cfg(feature = "rustcrypto-sha2")]
impl MyDigest for Sha256 {
    type OutputSize = U32;
    fn digest(msgs: &[&[u8]]) -> Array<u8, Self::OutputSize> {
        let mut hasher = Sha256::default();
        for msg in msgs {
            hasher.update(msg)
        }
        hasher.finalize()
    }
}
#[cfg(feature = "rustcrypto-sha2")]
impl MyDigest for Sha512 {
    type OutputSize = U64;
    fn digest(msgs: &[&[u8]]) -> Array<u8, Self::OutputSize> {
        let mut hasher = Sha512::default();
        for msg in msgs {
            hasher.update(msg)
        }
        hasher.finalize()
    }
}
#[cfg(feature = "rustcrypto-shake")]
impl MyDigest for Shake256 {
    type OutputSize = U64;
    fn digest(msgs: &[&[u8]]) -> Array<u8, Self::OutputSize> {
        let mut hasher = Shake256::default();
        for msg in msgs {
            shake::Update::update(&mut hasher, msg);
        }
        let mut out = Array::default();
        hasher.finalize_xof_into(out.as_mut_slice());
        out
    }
}
/// Describes context-aware verification for a composite public key.
pub trait VerifierWithContext<S> {
    /// Verifies that `signature` authenticates `msg` for this verifier under a
    /// protocol-specific `context`.
    ///
    /// The context is included in the domain-separated input. Use a distinct,
    /// consistent context for each application or protocol purpose. The
    /// context length is encoded in one byte, so keep contexts within 255 bytes.
    ///
    /// # Returns
    /// Returns `Ok(())` when the signature is valid for the supplied message and context.
    ///
    /// # Errors
    /// Returns an error when the signature does not verify or the context
    /// exceeds 255 bytes.
    fn verify_with_context(&self, msg: &[u8], context: &[u8], signature: &S) -> Result<(), ::signature::Error>;
}

/// Describes context-aware verification for a composite public key.
pub trait MultiPartVerifierWithContext<S> {
    /// Verifies that `signature` authenticates `msg` for this verifier under a
    /// protocol-specific `context`.
    ///
    /// The context is included in the domain-separated input. Use a distinct,
    /// consistent context for each application or protocol purpose. The
    /// context length is encoded in one byte, so keep contexts within 255 bytes.
    ///
    /// # Returns
    /// Returns `Ok(())` when the signature is valid for the supplied message and context.
    ///
    /// # Errors
    /// Returns an error when the signature does not verify or the context
    /// exceeds 255 bytes.
    fn multipart_verify_with_context(&self, msgs: &[&[u8]], context: &[u8], signature: &S) -> Result<(), ::signature::Error>;
}

///
/// Describes signing with a composite key while binding a domain-specific context.
///
pub trait SignerWithContext<S> {
    /// Produces a composite signature for `msg` under an application-specific `context`.
    ///
    /// The context is included in the domain-separated input. Use a distinct,
    /// consistent context for each application or protocol purpose. The
    /// context length is encoded in one byte, so keep contexts within 255 bytes.
    ///
    /// # Returns
    /// Returns the composed signature when signing succeeds.
    ///
    /// # Errors
    /// Returns an error if signing fails or the context exceeds 255 bytes.
    fn try_sign_with_context(&self, msg: &[u8], context: &[u8]) -> Result<S, ::signature::Error>;
}

///
/// Describes signing with a composite key while binding a domain-specific context.
///
pub trait MultiPartSignerWithContext<S> {
    /// Produces a composite signature for `msgs` under an application-specific `context`.
    ///
    /// The context is included in the domain-separated input. Use a distinct,
    /// consistent context for each application or protocol purpose. The
    /// context length is encoded in one byte, so keep contexts within 255 bytes.
    ///
    /// # Returns
    /// Returns the composed signature when signing succeeds.
    ///
    /// # Errors
    /// Returns an error if signing fails or the context exceeds 255 bytes.
    fn try_multipart_signer_with_context(&self, msgs: &[&[u8]], context: &[u8]) -> Result<S, ::signature::Error>;
}

///
/// Describes signing with a composite key while binding a domain-specific context.
///
pub trait RandomizedMultiPartSignerWithContext<S> {
    /// Produces a composite signature for `msgs` under an application-specific `context`.
    ///
    /// The context is included in the domain-separated input. Use a distinct,
    /// consistent context for each application or protocol purpose. The
    /// context length is encoded in one byte, so keep contexts within 255 bytes.
    ///
    /// # Returns
    /// Returns the composed signature when signing succeeds.
    ///
    /// # Errors
    /// Returns an error if signing fails or the context exceeds 255 bytes.
    fn try_multipart_signer_with_context_and_rng<R: TryCryptoRng + ?Sized>(&self, rng: &mut R, msgs: &[&[u8]], context: &[u8]) -> Result<S, ::signature::Error>;
}

/// Provides the encoded size of a fixed-size signature.
pub trait SignatureSizeUser {
    /// Number of bytes in the encoded signature.
    type SignatureSize: ArraySize;
}

/// Provides a canonical byte representation for a composite key or equivalent value.
pub trait ToBytes {
    /// Byte container returned by [`ToBytes::to_bytes`].
    type Repr: AsRef<[u8]>;

    /// Serializes the value into a byte container that can be stored or encoded.
    fn to_bytes(&self) -> Self::Repr;
}

/// A composite public key containing two verifying-key components.
#[derive(Debug, Clone)]
pub struct CompositeVerifyingKey<V1, V2, D> {
    verifying_key1: V1,
    verifying_key2: V2,
    digest: PhantomData<D>,
}

/// A composite private key containing a first signing-key component and a second signer.
#[derive(Debug)]
pub struct CompositeSigningKey<S1, S2, D> {
    signing_key1: S1,
    signing_key2: S2,
    phantom: PhantomData<D>,
}

/// A combined signature holding both the first and second signature components.
#[derive(Debug, Clone, PartialEq)]
pub struct CompositeSignature<S1, S2, D> {
    signature1: S1,
    signature2: S2,
    phantom: PhantomData<D>,
}

/// Identifies the algorithm family represented by a composite signature type.
pub trait Label {
    /// A fixed label uniquely identifying the composite signature variant.
    const LABEL: &'static [u8];
}

/// Algorithm identifier for ML-DSA-44 with RSA-2048 PSS and SHA-256.
pub const ID_MLDSA44_RSA2048_PSS_SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.6.37");
/// Algorithm identifier for ML-DSA-44 with RSA-2048 PKCS#1 v1.5 and SHA-256.
pub const ID_MLDSA44_RSA2048_PKCS15_SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.6.38");
/// Algorithm identifier for ML-DSA-44 with Ed25519 and SHA-512.
pub const ID_MLDSA44_ED25519_SHA512: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.6.39");
/// Algorithm identifier for ML-DSA-44 with ECDSA P-256 and SHA-256.
pub const ID_MLDSA44_ECDSA_P256_SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.6.40");
/// Algorithm identifier for ML-DSA-65 with RSA-3072 PSS and SHA-512.
pub const ID_MLDSA65_RSA3072_PSS_SHA512: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.6.41");
/// Algorithm identifier for ML-DSA-65 with RSA-3072 PKCS#1 v1.5 and SHA-512.
pub const ID_MLDSA65_RSA3072_PKCS15_SHA512: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.6.42");
/// Algorithm identifier for ML-DSA-65 with RSA-4096 PSS and SHA-512.
pub const ID_MLDSA65_RSA4096_PSS_SHA512: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.6.43");
/// Algorithm identifier for ML-DSA-65 with RSA-4096 PKCS#1 v1.5 and SHA-512.
pub const ID_MLDSA65_RSA4096_PKCS15_SHA512: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.6.44");
/// Algorithm identifier for ML-DSA-65 with ECDSA P-256 and SHA-512.
pub const ID_MLDSA65_ECDSA_P256_SHA512: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.6.45");
/// Algorithm identifier for ML-DSA-65 with ECDSA P-384 and SHA-512.
pub const ID_MLDSA65_ECDSA_P384_SHA512: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.6.46");
/// Algorithm identifier for ML-DSA-65 with ECDSA brainpoolP256r1 and SHA-512.
pub const ID_MLDSA65_ECDSA_BP256_SHA512: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.6.47");
/// Algorithm identifier for ML-DSA-65 with Ed25519 and SHA-512.
pub const ID_MLDSA65_ED25519_SHA512: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.6.48");
/// Algorithm identifier for ML-DSA-87 with ECDSA P-384 and SHA-512.
pub const ID_MLDSA87_ECDSA_P384_SHA512: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.6.49");
/// Algorithm identifier for ML-DSA-87 with ECDSA brainpoolP384r1 and SHA-512.
pub const ID_MLDSA87_ECDSA_BP384_SHA512: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.6.50");
/// Algorithm identifier for ML-DSA-87 with Ed448 and SHAKE256.
pub const ID_MLDSA87_ED448_SHAKE256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.6.51");
/// Algorithm identifier for ML-DSA-87 with RSA-3072 PSS and SHA-512.
pub const ID_MLDSA87_RSA3072_PSS_SHA512: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.6.52");
/// Algorithm identifier for ML-DSA-87 with RSA-4096 PSS and SHA-512.
pub const ID_MLDSA87_RSA4096_PSS_SHA512: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.6.53");
/// Algorithm identifier for ML-DSA-87 with ECDSA P-521 and SHA-512.
pub const ID_MLDSA87_ECDSA_P521_SHA512: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.6.54");

#[cfg(all(feature = "rustcrypto-rsa", feature = "rustcrypto-sha2"))]
/// ML-DSA-44 combined with RSA-2048 PSS, using SHA-256 for the composite digest.
pub mod mldsa44_rsa2048_pss {
    use super::*;
    use hybrid_array::typenum::U256;

    /// Signature type for this composite algorithm.
    pub type Signature = super::CompositeSignature<ml_dsa::Signature<MlDsa44>, rsa_for_composite::Signature<rsa::pss::Signature, U256>, Sha256>;
    impl Label for Signature {
        const LABEL: &'static [u8] = b"COMPSIG-MLDSA44-RSA2048-PSS-SHA256";
    }
    impl AssociatedOid for Signature {
        const OID: ObjectIdentifier = ID_MLDSA44_RSA2048_PSS_SHA256;
    }
    impl SignatureAlgorithmIdentifier for Signature {
        type Params = AnyRef<'static>;
        const SIGNATURE_ALGORITHM_IDENTIFIER: AlgorithmIdentifier<Self::Params> = AlgorithmIdentifier { oid: ID_MLDSA44_RSA2048_PSS_SHA256, parameters: None };
    }
    /// Verifying-key type for this composite algorithm.
    pub type VerifyingKey = super::CompositeVerifyingKey<ml_dsa::VerifyingKey<MlDsa44>, rsa_for_composite::VerifyingKey<rsa::pss::VerifyingKey<Sha256>>, Signature>;
    /// Signing-key type for this composite algorithm.
    pub type SigningKey = super::CompositeSigningKey<ml_dsa::SigningKey<MlDsa44>, rsa_for_composite::SigningKey<rsa::pss::SigningKey<Sha256>, U256>, Signature>;
}

#[cfg(all(feature = "rustcrypto-rsa", feature = "rustcrypto-ml-dsa"))]
/// ML-DSA-44 combined with RSA-2048 PKCS#1 v1.5, using SHA-256 for the composite digest.
pub mod mldsa44_rsa2048_pkcs15 {
    use super::*;
    use hybrid_array::typenum::U256;

    /// Signature type for this composite algorithm.
    pub type Signature = super::CompositeSignature<ml_dsa::Signature<MlDsa44>, rsa_for_composite::Signature<rsa::pkcs1v15::Signature, U256>, Sha256>;
    impl Label for Signature {
        const LABEL: &'static [u8] = b"COMPSIG-MLDSA44-RSA2048-PKCS15-SHA256";
    }
    impl SignatureAlgorithmIdentifier for Signature {
        type Params = AnyRef<'static>;
        const SIGNATURE_ALGORITHM_IDENTIFIER: AlgorithmIdentifier<Self::Params> = AlgorithmIdentifier {
            oid: ID_MLDSA44_RSA2048_PKCS15_SHA256,
            parameters: None,
        };
    }
    /// Verifying-key type for this composite algorithm.
    pub type VerifyingKey = super::CompositeVerifyingKey<ml_dsa::VerifyingKey<MlDsa44>, rsa_for_composite::VerifyingKey<rsa::pkcs1v15::VerifyingKey<Sha256>>, Signature>;
    /// Signing-key type for this composite algorithm.
    pub type SigningKey = super::CompositeSigningKey<ml_dsa::SigningKey<MlDsa44>, rsa_for_composite::SigningKey<rsa::pkcs1v15::SigningKey<Sha256>, U256>, Signature>;
}

#[cfg(feature = "rustcrypto-rsa")]
/// ML-DSA-65 combined with RSA-3072 PSS, using SHA-512 for the composite digest.
pub mod mldsa65_rsa3072_pss {
    use super::*;
    use hybrid_array::typenum::U384;

    /// Signature type for this composite algorithm.
    pub type Signature = super::CompositeSignature<ml_dsa::Signature<MlDsa65>, rsa_for_composite::Signature<rsa::pss::Signature, U384>, Sha512>;
    impl Label for Signature {
        const LABEL: &'static [u8] = b"COMPSIG-MLDSA65-RSA3072-PSS-SHA512";
    }
    impl SignatureAlgorithmIdentifier for Signature {
        type Params = AnyRef<'static>;
        const SIGNATURE_ALGORITHM_IDENTIFIER: AlgorithmIdentifier<Self::Params> = AlgorithmIdentifier { oid: ID_MLDSA65_RSA3072_PSS_SHA512, parameters: None };
    }
    /// Verifying-key type for this composite algorithm.
    pub type VerifyingKey = super::CompositeVerifyingKey<ml_dsa::VerifyingKey<MlDsa65>, rsa_for_composite::VerifyingKey<rsa::pss::VerifyingKey<Sha256>>, Signature>;
    /// Signing-key type for this composite algorithm.
    pub type SigningKey = super::CompositeSigningKey<ml_dsa::SigningKey<MlDsa65>, rsa_for_composite::SigningKey<rsa::pss::SigningKey<Sha256>, U384>, Signature>;
}
#[cfg(feature = "rustcrypto-rsa")]
/// ML-DSA-87 combined with RSA-3072 PSS, using SHA-512 for the composite digest.
pub mod mldsa87_rsa3072_pss {
    use super::*;
    use hybrid_array::typenum::U384;

    /// Signature type for this composite algorithm.
    pub type Signature = super::CompositeSignature<ml_dsa::Signature<MlDsa87>, rsa_for_composite::Signature<rsa::pss::Signature, U384>, Sha512>;
    impl Label for Signature {
        const LABEL: &'static [u8] = b"COMPSIG-MLDSA87-RSA3072-PSS-SHA512";
    }
    impl SignatureAlgorithmIdentifier for Signature {
        type Params = AnyRef<'static>;
        const SIGNATURE_ALGORITHM_IDENTIFIER: AlgorithmIdentifier<Self::Params> = AlgorithmIdentifier { oid: ID_MLDSA87_RSA3072_PSS_SHA512, parameters: None };
    }
    /// Verifying-key type for this composite algorithm.
    pub type VerifyingKey = super::CompositeVerifyingKey<ml_dsa::VerifyingKey<MlDsa87>, rsa_for_composite::VerifyingKey<rsa::pss::VerifyingKey<Sha256>>, Signature>;
    /// Signing-key type for this composite algorithm.
    pub type SigningKey = super::CompositeSigningKey<ml_dsa::SigningKey<MlDsa87>, rsa_for_composite::SigningKey<rsa::pss::SigningKey<Sha256>, U384>, Signature>;
}

#[cfg(feature = "rustcrypto-rsa")]
/// ML-DSA-65 combined with RSA-4096 PSS, using SHA-512 for the composite digest.
pub mod mldsa65_rsa4096_pss {
    use super::*;
    use hybrid_array::typenum::U512;

    /// Signature type for this composite algorithm.
    pub type Signature = super::CompositeSignature<ml_dsa::Signature<MlDsa65>, rsa_for_composite::Signature<rsa::pss::Signature, U512>, Sha512>;
    impl Label for Signature {
        const LABEL: &'static [u8] = b"COMPSIG-MLDSA65-RSA4096-PSS-SHA512";
    }
    impl SignatureAlgorithmIdentifier for Signature {
        type Params = AnyRef<'static>;
        const SIGNATURE_ALGORITHM_IDENTIFIER: AlgorithmIdentifier<Self::Params> = AlgorithmIdentifier { oid: ID_MLDSA65_RSA4096_PSS_SHA512, parameters: None };
    }
    /// Verifying-key type for this composite algorithm.
    pub type VerifyingKey = super::CompositeVerifyingKey<ml_dsa::VerifyingKey<MlDsa65>, rsa_for_composite::VerifyingKey<rsa::pss::VerifyingKey<Sha384>>, Signature>;
    /// Signing-key type for this composite algorithm.
    pub type SigningKey = super::CompositeSigningKey<ml_dsa::SigningKey<MlDsa65>, rsa_for_composite::SigningKey<rsa::pss::SigningKey<Sha384>, U512>, Signature>;
}

#[cfg(feature = "rustcrypto-rsa")]
/// ML-DSA-87 combined with RSA-4096 PSS, using SHA-512 for the composite digest.
pub mod mldsa87_rsa4096_pss {
    use super::*;
    use hybrid_array::typenum::U512;

    /// Signature type for this composite algorithm.
    pub type Signature = super::CompositeSignature<ml_dsa::Signature<MlDsa87>, rsa_for_composite::Signature<rsa::pss::Signature, U512>, Sha512>;
    impl Label for Signature {
        const LABEL: &'static [u8] = b"COMPSIG-MLDSA87-RSA4096-PSS-SHA512";
    }
    impl SignatureAlgorithmIdentifier for Signature {
        type Params = AnyRef<'static>;
        const SIGNATURE_ALGORITHM_IDENTIFIER: AlgorithmIdentifier<Self::Params> = AlgorithmIdentifier { oid: ID_MLDSA87_RSA4096_PSS_SHA512, parameters: None };
    }
    /// Verifying-key type for this composite algorithm.
    pub type VerifyingKey = super::CompositeVerifyingKey<ml_dsa::VerifyingKey<MlDsa87>, rsa_for_composite::VerifyingKey<rsa::pss::VerifyingKey<Sha384>>, Signature>;
    /// Signing-key type for this composite algorithm.
    pub type SigningKey = super::CompositeSigningKey<ml_dsa::SigningKey<MlDsa87>, rsa_for_composite::SigningKey<rsa::pss::SigningKey<Sha384>, U512>, Signature>;
}

#[cfg(feature = "rustcrypto-rsa")]
/// ML-DSA-65 combined with RSA-3072 PKCS#1 v1.5, using SHA-512 for the composite digest.
pub mod mldsa65_rsa3072_pkcs15 {
    use super::*;
    use hybrid_array::typenum::U384;

    /// Signature type for this composite algorithm.
    pub type Signature = CompositeSignature<ml_dsa::Signature<MlDsa65>, rsa_for_composite::Signature<rsa::pkcs1v15::Signature, U384>, Sha512>;
    impl Label for Signature {
        const LABEL: &'static [u8] = b"COMPSIG-MLDSA65-RSA3072-PKCS15-SHA512";
    }
    impl SignatureAlgorithmIdentifier for Signature {
        type Params = AnyRef<'static>;
        const SIGNATURE_ALGORITHM_IDENTIFIER: AlgorithmIdentifier<Self::Params> = AlgorithmIdentifier {
            oid: ID_MLDSA65_RSA3072_PKCS15_SHA512,
            parameters: None,
        };
    }
    /// Verifying-key type for this composite algorithm.
    pub type VerifyingKey = super::CompositeVerifyingKey<ml_dsa::VerifyingKey<MlDsa65>, rsa_for_composite::VerifyingKey<rsa::pkcs1v15::VerifyingKey<Sha256>>, Signature>;
    /// Signing-key type for this composite algorithm.
    pub type SigningKey = super::CompositeSigningKey<ml_dsa::SigningKey<MlDsa65>, rsa_for_composite::SigningKey<rsa::pkcs1v15::SigningKey<Sha256>, U384>, Signature>;
}
#[cfg(feature = "rustcrypto-rsa")]
/// ML-DSA-65 combined with RSA-4096 PKCS#1 v1.5, using SHA-512 for the composite digest.
pub mod mldsa65_rsa4096_pkcs15 {
    use super::*;
    use hybrid_array::typenum::U512;

    /// Signature type for this composite algorithm.
    pub type Signature = super::CompositeSignature<ml_dsa::Signature<MlDsa65>, rsa_for_composite::Signature<rsa::pkcs1v15::Signature, U512>, Sha512>;
    impl Label for Signature {
        const LABEL: &'static [u8] = b"COMPSIG-MLDSA65-RSA4096-PKCS15-SHA512";
    }
    impl SignatureAlgorithmIdentifier for Signature {
        type Params = AnyRef<'static>;
        const SIGNATURE_ALGORITHM_IDENTIFIER: AlgorithmIdentifier<Self::Params> = AlgorithmIdentifier {
            oid: ID_MLDSA65_RSA4096_PKCS15_SHA512,
            parameters: None,
        };
    }
    /// Verifying-key type for this composite algorithm.
    pub type VerifyingKey = super::CompositeVerifyingKey<ml_dsa::VerifyingKey<MlDsa65>, rsa_for_composite::VerifyingKey<rsa::pkcs1v15::VerifyingKey<Sha384>>, Signature>;
    /// Signing-key type for this composite algorithm.
    pub type SigningKey = super::CompositeSigningKey<ml_dsa::SigningKey<MlDsa65>, rsa_for_composite::SigningKey<rsa::pkcs1v15::SigningKey<Sha384>, U512>, Signature>;
}
#[cfg(feature = "rustcrypto-p384")]
/// ML-DSA-87 combined with ECDSA P-384, using SHA-512 for the composite digest.
pub mod mldsa87_p384 {
    use super::*;
    use p384::NistP384;

    /// Signature type for this composite algorithm.
    pub type Signature = super::CompositeSignature<ml_dsa::Signature<MlDsa87>, ecdsa_for_composite::Signature<NistP384>, Sha512>;
    impl Label for Signature {
        const LABEL: &'static [u8] = b"COMPSIG-MLDSA87-ECDSA-P384-SHA512";
    }
    impl SignatureAlgorithmIdentifier for Signature {
        type Params = AnyRef<'static>;
        const SIGNATURE_ALGORITHM_IDENTIFIER: AlgorithmIdentifier<Self::Params> = AlgorithmIdentifier { oid: ID_MLDSA87_ECDSA_P384_SHA512, parameters: None };
    }
    /// Verifying-key type for this composite algorithm.
    pub type VerifyingKey = super::CompositeVerifyingKey<ml_dsa::VerifyingKey<MlDsa87>, ecdsa_for_composite::VerifyingKey<NistP384>, Signature>;
    /// Signing-key type for this composite algorithm.
    pub type SigningKey = super::CompositeSigningKey<ml_dsa::SigningKey<MlDsa87>, ecdsa_for_composite::SigningKey<NistP384>, Signature>;
}
#[cfg(feature = "rustcrypto-p384")]
/// ML-DSA-65 combined with ECDSA P-384, using SHA-512 for the composite digest.
pub mod mldsa65_p384 {
    use super::*;
    use p384::NistP384;

    /// Signature type for this composite algorithm.
    pub type Signature = super::CompositeSignature<ml_dsa::Signature<MlDsa65>, ecdsa_for_composite::Signature<NistP384>, Sha512>;
    impl Label for Signature {
        const LABEL: &'static [u8] = b"COMPSIG-MLDSA65-ECDSA-P384-SHA512";
    }
    impl SignatureAlgorithmIdentifier for Signature {
        type Params = AnyRef<'static>;
        const SIGNATURE_ALGORITHM_IDENTIFIER: AlgorithmIdentifier<Self::Params> = AlgorithmIdentifier { oid: ID_MLDSA65_ECDSA_P384_SHA512, parameters: None };
    }
    /// Verifying-key type for this composite algorithm.
    pub type VerifyingKey = super::CompositeVerifyingKey<ml_dsa::VerifyingKey<MlDsa65>, ecdsa_for_composite::VerifyingKey<NistP384>, Signature>;
    /// Signing-key type for this composite algorithm.
    pub type SigningKey = super::CompositeSigningKey<ml_dsa::SigningKey<MlDsa65>, ecdsa_for_composite::SigningKey<NistP384>, Signature>;
}
#[cfg(feature = "rustcrypto-p521")]
/// ML-DSA-87 combined with ECDSA P-521, using SHA-512 for the composite digest.
pub mod mldsa87_p521 {
    use super::*;
    use p521::NistP521;
    /// Signature type for this composite algorithm.
    pub type Signature = CompositeSignature<ml_dsa::Signature<MlDsa87>, ecdsa_for_composite::Signature<NistP521>, Sha512>;
    impl Label for Signature {
        const LABEL: &'static [u8] = b"COMPSIG-MLDSA87-ECDSA-P521-SHA512";
    }
    impl SignatureAlgorithmIdentifier for Signature {
        type Params = AnyRef<'static>;
        const SIGNATURE_ALGORITHM_IDENTIFIER: AlgorithmIdentifier<Self::Params> = AlgorithmIdentifier { oid: ID_MLDSA87_ECDSA_P521_SHA512, parameters: None };
    }
    /// Verifying-key type for this composite algorithm.
    pub type VerifyingKey = super::CompositeVerifyingKey<ml_dsa::VerifyingKey<MlDsa87>, ecdsa_for_composite::VerifyingKey<NistP521>, Signature>;
    /// Signing-key type for this composite algorithm.
    pub type SigningKey = super::CompositeSigningKey<ml_dsa::SigningKey<MlDsa87>, ecdsa_for_composite::SigningKey<NistP521>, Signature>;
}
#[cfg(feature = "rustcrypto-p256")]
/// ML-DSA-65 combined with ECDSA P-256, using SHA-512 for the composite digest.
pub mod mldsa65_p256 {
    use super::*;
    use p256::NistP256;

    /// Signature type for this composite algorithm.
    pub type Signature = super::CompositeSignature<ml_dsa::Signature<MlDsa65>, ecdsa_for_composite::Signature<NistP256>, Sha512>;
    impl Label for Signature {
        const LABEL: &'static [u8] = b"COMPSIG-MLDSA65-ECDSA-P256-SHA512";
    }
    impl SignatureAlgorithmIdentifier for Signature {
        type Params = AnyRef<'static>;
        const SIGNATURE_ALGORITHM_IDENTIFIER: AlgorithmIdentifier<Self::Params> = AlgorithmIdentifier { oid: ID_MLDSA65_ECDSA_P256_SHA512, parameters: None };
    }
    /// Verifying-key type for this composite algorithm.
    pub type VerifyingKey = super::CompositeVerifyingKey<ml_dsa::VerifyingKey<MlDsa65>, ecdsa_for_composite::VerifyingKey<NistP256>, Signature>;
    /// Signing-key type for this composite algorithm.
    pub type SigningKey = super::CompositeSigningKey<ml_dsa::SigningKey<MlDsa65>, ecdsa_for_composite::SigningKey<NistP256>, Signature>;
}
#[cfg(feature = "rustcrypto-p256")]
/// ML-DSA-44 combined with ECDSA P-256, using SHA-256 for the composite digest.
pub mod mldsa44_p256 {
    use super::*;
    use p256::NistP256;

    /// Signature type for this composite algorithm.
    pub type Signature = super::CompositeSignature<ml_dsa::Signature<MlDsa44>, ecdsa_for_composite::Signature<NistP256>, Sha256>;
    impl Label for Signature {
        const LABEL: &'static [u8] = b"COMPSIG-MLDSA44-ECDSA-P256-SHA256";
    }
    impl SignatureAlgorithmIdentifier for Signature {
        type Params = AnyRef<'static>;
        const SIGNATURE_ALGORITHM_IDENTIFIER: AlgorithmIdentifier<Self::Params> = AlgorithmIdentifier { oid: ID_MLDSA44_ECDSA_P256_SHA256, parameters: None };
    }
    /// Verifying-key type for this composite algorithm.
    pub type VerifyingKey = super::CompositeVerifyingKey<ml_dsa::VerifyingKey<MlDsa44>, ecdsa_for_composite::VerifyingKey<NistP256>, Signature>;
    /// Signing-key type for this composite algorithm.
    pub type SigningKey = super::CompositeSigningKey<ml_dsa::SigningKey<MlDsa44>, ecdsa_for_composite::SigningKey<NistP256>, Signature>;
}
#[cfg(feature = "rustcrypto-bp256")]
/// ML-DSA-65 combined with ECDSA brainpoolP256r1, using SHA-512 for the composite digest.
pub mod mldsa65_bp256 {
    use super::*;
    use bp256::BrainpoolP256r1;
    /// Signature type for this composite algorithm.
    pub type Signature = super::CompositeSignature<ml_dsa::Signature<MlDsa65>, ecdsa_for_composite::Signature<BrainpoolP256r1>, Sha512>;
    impl Label for Signature {
        const LABEL: &'static [u8] = b"COMPSIG-MLDSA65-ECDSA-BP256-SHA512";
    }
    impl SignatureAlgorithmIdentifier for Signature {
        type Params = AnyRef<'static>;
        const SIGNATURE_ALGORITHM_IDENTIFIER: AlgorithmIdentifier<Self::Params> = AlgorithmIdentifier { oid: ID_MLDSA65_ECDSA_BP256_SHA512, parameters: None };
    }
    /// Verifying-key type for this composite algorithm.
    pub type VerifyingKey = super::CompositeVerifyingKey<ml_dsa::VerifyingKey<MlDsa65>, ecdsa_for_composite::VerifyingKey<BrainpoolP256r1>, Signature>;
    /// Signing-key type for this composite algorithm.
    pub type SigningKey = super::CompositeSigningKey<ml_dsa::SigningKey<MlDsa65>, ecdsa_for_composite::SigningKey<BrainpoolP256r1>, Signature>;
}
#[cfg(feature = "rustcrypto-bp384")]
/// ML-DSA-87 combined with ECDSA brainpoolP384r1, using SHA-512 for the composite digest.
pub mod mldsa87_bp384 {
    use super::*;
    use bp384::BrainpoolP384r1;
    /// Signature type for this composite algorithm.
    pub type Signature = super::CompositeSignature<ml_dsa::Signature<MlDsa87>, ecdsa_for_composite::Signature<BrainpoolP384r1>, Sha512>;
    impl Label for Signature {
        const LABEL: &'static [u8] = b"COMPSIG-MLDSA87-ECDSA-BP384-SHA512";
    }
    impl SignatureAlgorithmIdentifier for Signature {
        type Params = AnyRef<'static>;
        const SIGNATURE_ALGORITHM_IDENTIFIER: AlgorithmIdentifier<Self::Params> = AlgorithmIdentifier { oid: ID_MLDSA87_ECDSA_BP384_SHA512, parameters: None };
    }
    /// Verifying-key type for this composite algorithm.
    pub type VerifyingKey = super::CompositeVerifyingKey<ml_dsa::VerifyingKey<MlDsa87>, ecdsa_for_composite::VerifyingKey<BrainpoolP384r1>, Signature>;
    /// Signing-key type for this composite algorithm.
    pub type SigningKey = super::CompositeSigningKey<ml_dsa::SigningKey<MlDsa87>, ecdsa_for_composite::SigningKey<BrainpoolP384r1>, Signature>;
}
#[cfg(feature = "rustcrypto-ed448")]
/// ML-DSA-87 combined with Ed448, using SHAKE256 for the composite digest.
pub mod mldsa87_ed448 {
    use super::*;
    /// Signature type for this composite algorithm.
    pub type Signature = super::CompositeSignature<ml_dsa::Signature<MlDsa87>, ed448_for_composite::Signature, Shake256>;
    impl Label for Signature {
        const LABEL: &'static [u8] = b"COMPSIG-MLDSA87-Ed448-SHAKE256";
    }
    impl SignatureAlgorithmIdentifier for Signature {
        type Params = AnyRef<'static>;
        const SIGNATURE_ALGORITHM_IDENTIFIER: AlgorithmIdentifier<Self::Params> = AlgorithmIdentifier { oid: ID_MLDSA87_ED448_SHAKE256, parameters: None };
    }
    /// Verifying-key type for this composite algorithm.
    pub type VerifyingKey = super::CompositeVerifyingKey<ml_dsa::VerifyingKey<MlDsa87>, ed448_for_composite::VerifyingKey, Signature>;
    /// Signing-key type for this composite algorithm.
    pub type SigningKey = super::CompositeSigningKey<ml_dsa::SigningKey<MlDsa87>, ed448_for_composite::SigningKey, Signature>;
}
#[cfg(feature = "rustcrypto-ed25519")]
/// ML-DSA-65 combined with Ed25519, using SHA-512 for the composite digest.
pub mod mldsa65_ed25519 {
    use super::*;
    /// Signature type for this composite algorithm.
    pub type Signature = super::CompositeSignature<ml_dsa::Signature<MlDsa65>, ed25519_for_composite::Signature, Sha512>;
    impl Label for Signature {
        const LABEL: &'static [u8] = b"COMPSIG-MLDSA65-Ed25519-SHA512";
    }
    impl SignatureAlgorithmIdentifier for Signature {
        type Params = AnyRef<'static>;
        const SIGNATURE_ALGORITHM_IDENTIFIER: AlgorithmIdentifier<Self::Params> = AlgorithmIdentifier { oid: ID_MLDSA65_ED25519_SHA512, parameters: None };
    }
    /// Verifying-key type for this composite algorithm.
    pub type VerifyingKey = super::CompositeVerifyingKey<ml_dsa::VerifyingKey<MlDsa65>, ed25519_for_composite::VerifyingKey, Signature>;
    /// Signing-key type for this composite algorithm.
    pub type SigningKey = super::CompositeSigningKey<ml_dsa::SigningKey<MlDsa65>, ed25519_for_composite::SigningKey, Signature>;
}

#[cfg(feature = "rustcrypto-ed25519")]
/// ML-DSA-44 combined with Ed25519, using SHA-512 for the composite digest.
pub mod mldsa44_ed25519 {
    use super::*;
    /// Signature type for this composite algorithm.
    pub type Signature = super::CompositeSignature<ml_dsa::Signature<MlDsa44>, ed25519_for_composite::Signature, Sha512>;
    impl Label for Signature {
        const LABEL: &'static [u8] = b"COMPSIG-MLDSA44-Ed25519-SHA512";
    }
    impl SignatureAlgorithmIdentifier for Signature {
        type Params = AnyRef<'static>;
        const SIGNATURE_ALGORITHM_IDENTIFIER: AlgorithmIdentifier<Self::Params> = AlgorithmIdentifier { oid: ID_MLDSA44_ED25519_SHA512, parameters: None };
    }
    /// Verifying-key type for this composite algorithm.
    pub type VerifyingKey = super::CompositeVerifyingKey<ml_dsa::VerifyingKey<MlDsa44>, ed25519_for_composite::VerifyingKey, Signature>;
    /// Signing-key type for this composite algorithm.
    pub type SigningKey = super::CompositeSigningKey<ml_dsa::SigningKey<MlDsa44>, ed25519_for_composite::SigningKey, Signature>;
}
