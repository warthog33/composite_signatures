use ml_dsa::{Keypair, MlDsaParams};
use rand::{TryCryptoRng, rngs::SysRng};
use signature::digest::Update;

use crate::{MultiPartSignerWithContext, MultiPartVerifierWithContext, RandomizedMultiPartSignerWithContext, SignatureSizeUser, ToBytes};

impl<P: MlDsaParams> SignatureSizeUser for ml_dsa::Signature<P> {
    type SignatureSize = P::SignatureSize;
}

impl<M: MlDsaParams> ToBytes for ml_dsa::SigningKey<M> {
    type Repr = ml_dsa::Seed;
    fn to_bytes(&self) -> Self::Repr {
        self.to_seed()
    }
}

///
/// Implementation of MultiPartSignerWithContext for mldsa
///
impl<P: MlDsaParams> MultiPartSignerWithContext<ml_dsa::Signature<P>> for ml_dsa::SigningKey<P> {
    fn try_multipart_signer_with_context(&self, msgs: &[&[u8]], context: &[u8]) -> Result<ml_dsa::Signature<P>, signature::Error> {
        let vk = Keypair::verifying_key(self);
        let mu = vk.compute_mu(
            |s| {
                msgs.iter().for_each(|msg| s.update(msg));
                Ok(())
            },
            context,
        )?;
        self.expanded_key().sign_mu_randomized(&mu, &mut SysRng)
    }
}

///
/// Implementation of RandomizedMultiPartSignerWithContext for mldsa
///
impl<P: MlDsaParams> RandomizedMultiPartSignerWithContext<ml_dsa::Signature<P>> for ml_dsa::SigningKey<P> {
    fn try_multipart_signer_with_context_and_rng<R: TryCryptoRng + ?Sized>(&self, rng: &mut R, msgs: &[&[u8]], context: &[u8]) -> Result<ml_dsa::Signature<P>, signature::Error> {
        let vk = Keypair::verifying_key(self);
        let mu = vk.compute_mu(
            |s| {
                msgs.iter().for_each(|msg| s.update(msg));
                Ok(())
            },
            context,
        )?;
        self.expanded_key().sign_mu_randomized(&mu, rng)
    }
}

impl<P: MlDsaParams> MultiPartVerifierWithContext<ml_dsa::Signature<P>> for ml_dsa::VerifyingKey<P> {
    fn multipart_verify_with_context(&self, msgs: &[&[u8]], context: &[u8], signature: &ml_dsa::Signature<P>) -> Result<(), signature::Error> {
        let mu = self.compute_mu(
            |s| {
                msgs.iter().for_each(|msg| s.update(msg));
                Ok(())
            },
            context,
        )?;

        match self.verify_mu(&mu, signature) {
            true => Ok(()),
            false => Err(ml_dsa::Error::new()),
        }
    }
}
