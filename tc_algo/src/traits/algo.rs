use crate::agreement::{AgreementProvider, EmptyAgreementProvider};
use crate::cipher::{CipherProvider, EmptyCipherProvider};
use crate::digest::{DigestProvider, EmptyDigestProvider};
use crate::drbg::{DrbgProvider, EmptyDrbgProvider};
use crate::generate::{
    EmptyKeyGeneratorProvider, EmptyKeyPairGeneratorProvider, EmptyParamsGeneratorProvider,
    KeyGeneratorProvider, KeyPairGeneratorProvider, ParamsGeneratorProvider,
};
use crate::kdf::{EmptyKdfProvider, KdfProvider};
use crate::kem::{EmptyKemProvider, KemProvider};
use crate::mac::{EmptyMacProvider, MacProvider};
use crate::pbe::{EmptyPbeProvider, PbeProvider};
use crate::signer::{EmptySignerProvider, SignerProvider};
use crate::wrap::{EmptyWrapperProvider, WrapperProvider};
use crate::xof::{EmptyXofProvider, XofProvider};

/// The root: one factory per family of algorithms, each found by name or OID.
///
/// Each method has a default that finds nothing, so an `Algo` of a few factories implements only
/// those. [`DefaultAlgoBuilder`](crate::DefaultAlgoBuilder) builds one with every row of the
/// features that are on.
pub trait Algo: Send + Sync {
    /// The digests; by default none. Variable time; it takes no secret.
    fn digest(&self) -> &dyn DigestProvider {
        &EmptyDigestProvider
    }

    /// The XOFs; by default none. Variable time; it takes no secret.
    fn xof(&self) -> &dyn XofProvider {
        &EmptyXofProvider
    }

    /// The MACs; by default none. Variable time; it takes no secret.
    fn mac(&self) -> &dyn MacProvider {
        &EmptyMacProvider
    }

    /// The ciphers; by default none. Variable time; it takes no secret.
    fn cipher(&self) -> &dyn CipherProvider {
        &EmptyCipherProvider
    }

    /// The key wraps; by default none. Variable time; it takes no secret.
    fn wrap(&self) -> &dyn WrapperProvider {
        &EmptyWrapperProvider
    }

    /// The key generators; by default none. Variable time; it takes no secret.
    fn key_generator(&self) -> &dyn KeyGeneratorProvider {
        &EmptyKeyGeneratorProvider
    }

    /// The key pair generators; by default none. Variable time; it takes no secret.
    fn key_pair_generator(&self) -> &dyn KeyPairGeneratorProvider {
        &EmptyKeyPairGeneratorProvider
    }

    /// The params generators; by default none. Variable time; it takes no secret.
    fn params_generator(&self) -> &dyn ParamsGeneratorProvider {
        &EmptyParamsGeneratorProvider
    }

    /// The key agreements; by default none. Variable time; it takes no secret.
    fn agreement(&self) -> &dyn AgreementProvider {
        &EmptyAgreementProvider
    }

    /// The signers; by default none. Variable time; it takes no secret.
    fn signer(&self) -> &dyn SignerProvider {
        &EmptySignerProvider
    }

    /// The KDFs; by default none. Variable time; it takes no secret.
    fn kdf(&self) -> &dyn KdfProvider {
        &EmptyKdfProvider
    }

    /// The PBE schemes; by default none. Variable time; it takes no secret.
    fn pbe(&self) -> &dyn PbeProvider {
        &EmptyPbeProvider
    }

    /// The KEMs; by default none. Variable time; it takes no secret.
    fn kem(&self) -> &dyn KemProvider {
        &EmptyKemProvider
    }

    /// The DRBGs; by default none. Variable time; it takes no secret.
    fn drbg(&self) -> &dyn DrbgProvider {
        &EmptyDrbgProvider
    }
}
