use std::{
    array::TryFromSliceError,
    marker::PhantomData,
    ops::{Add, Sub},
};

#[cfg(feature = "rustcrypto-ecdsa")]
use crate::ecdsa_for_composite;
use crate::{CompositeSignature, SignatureSizeUser};
#[cfg(feature = "rustcrypto-ecdsa")]
use ecdsa::{
    EcdsaCurve, der,
    elliptic_curve::{CurveArithmetic, FieldBytesSize},
};
#[cfg(feature = "rustcrypto-ecdsa")]
use hybrid_array::typenum::U32;
use hybrid_array::{
    Array, ArraySize,
    typenum::{Sum, Unsigned},
};

use signature::SignatureEncoding;

/// Parses a composite signature whose first component has a fixed encoded size.
impl<SG1, SG2, D> TryFrom<&[u8]> for CompositeSignature<SG1, SG2, D>
where
    SG1: for<'a> TryFrom<&'a [u8]> + SignatureSizeUser,
    SG2: for<'a> TryFrom<&'a [u8]>,
{
    type Error = signature::Error;
    fn try_from(value: &[u8]) -> Result<Self, Self::Error> {
        let (sig1, sig2) = value.split_at_checked(SG1::SignatureSize::USIZE).ok_or(Self::Error::new())?;

        let signature1 = SG1::try_from(sig1).map_err(|_| signature::Error::new())?;
        let signature2 = SG2::try_from(sig2).map_err(|_| signature::Error::new())?;

        Ok(Self { signature1, signature2, phantom: PhantomData })
    }
}

/// Concatenates two fixed-size signature components into a fixed-size byte array.
impl<SG1, SG2, D> TryFrom<CompositeSignature<SG1, SG2, D>> for Array<u8, Sum<SG1::SignatureSize, SG2::SignatureSize>>
where
    SG1: SignatureEncoding<Repr = Array<u8, SG1::SignatureSize>> + SignatureSizeUser,
    SG2: SignatureEncoding<Repr = Array<u8, SG2::SignatureSize>> + SignatureSizeUser,
    SG1::SignatureSize: Add<SG2::SignatureSize>,
    Sum<SG1::SignatureSize, SG2::SignatureSize>: ArraySize + Sub<SG1::SignatureSize, Output = SG2::SignatureSize>,
{
    type Error = TryFromSliceError;

    fn try_from(value: CompositeSignature<SG1, SG2, D>) -> Result<Self, Self::Error> {
        let sig1bytes = value.signature1.to_bytes();
        let sig2bytes = SignatureEncoding::to_bytes(&value.signature2);
        //let sig2bytes = Array::try_from(sig2bytes.as_ref())?;
        Ok(sig1bytes.concat(sig2bytes))
    }
}

/// Implements [`SignatureEncoding`] when both signature components are fixed-size.
impl<SG1, SG2, D> SignatureEncoding for CompositeSignature<SG1, SG2, D>
where
    D: Clone,
    SG1: SignatureSizeUser + Clone,
    SG2: SignatureSizeUser + Clone,
    SG1::SignatureSize: Add<SG2::SignatureSize>,
    Sum<SG1::SignatureSize, SG2::SignatureSize>: ArraySize + Sub<SG1::SignatureSize, Output = SG2::SignatureSize>,
    Array<u8, Sum<SG1::SignatureSize, SG2::SignatureSize>>: TryFrom<CompositeSignature<SG1, SG2, D>>,
    for<'a> CompositeSignature<SG1, SG2, D>: TryFrom<&'a [u8]>,
{
    type Repr = Array<u8, Sum<SG1::SignatureSize, SG2::SignatureSize>>;
}

// ECDSA signatures are DER-encoded and variable-length, so this composite uses
// a variable-length byte representation.
#[cfg(feature = "rustcrypto-ecdsa")]
impl<SG1, D, C> TryFrom<CompositeSignature<SG1, ecdsa_for_composite::Signature<C>, D>> for Box<[u8]>
where
    C: EcdsaCurve + CurveArithmetic,
    <C::FieldBytesSize as Add>::Output: Add<U32> + Add<der::MaxOverhead> + ArraySize,
    der::MaxSize<C>: ArraySize,
    SG1: SignatureEncoding,
{
    type Error = ();
    fn try_from(value: CompositeSignature<SG1, ecdsa_for_composite::Signature<C>, D>) -> Result<Self, Self::Error> {
        let sig1bytes = value.signature1.to_bytes();
        let sig2bytes = value.signature2.to_bytes(); //.0.to_der();
        Ok([sig1bytes.as_ref(), sig2bytes.as_ref()].concat().into())
    }
}

/// Implements [`SignatureEncoding`] for composite signatures with DER-encoded
/// variable-length ECDSA signatures.
#[cfg(feature = "rustcrypto-ecdsa")]
impl<SG1, D, C> SignatureEncoding for CompositeSignature<SG1, ecdsa_for_composite::Signature<C>, D>
where
    D: Clone,
    SG1: SignatureSizeUser + Clone,
    C: EcdsaCurve,
    der::MaxSize<C>: ArraySize,
    <C::FieldBytesSize as Add>::Output: Add<U32>,
    <FieldBytesSize<C> as Add>::Output: Add<der::MaxOverhead> + ArraySize,
    for<'a> CompositeSignature<SG1, ecdsa_for_composite::Signature<C>, D>: TryFrom<&'a [u8]>,
    Box<[u8]>: TryFrom<CompositeSignature<SG1, ecdsa_for_composite::Signature<C>, D>>,
{
    type Repr = Box<[u8]>;
}
