use tc_asn1::Asn1Oid;

use crate::generate::{KeyPair, KeyPairGenerator, KeyPairGeneratorEntry};
use crate::{AlgoError, Params};

/// The key pair generator rows of an [`Algo`](crate::Algo), found by name or OID: Bouncy Castle's
/// `GeneratorUtilities, for its key pair generators`.
///
/// A name is found in any case, and the rows of the features that are off are not there: such a
/// name is `UnknownGenerator`.
pub trait KeyPairGeneratorProvider: Send + Sync {
    /// The rows, each with its name, aliases and OIDs, but those a [`Policy`](crate::Policy) of
    /// [`DefaultAlgoBuilder`](crate::DefaultAlgoBuilder) leaves out; a lookup finds every row all
    /// the same.
    /// Variable time, only for public values: names and OIDs are public.
    fn algorithms(&self) -> Box<dyn Iterator<Item = &dyn KeyPairGeneratorEntry> + '_>;

    /// A new key pair generator of the row that `name` names, or `UnknownGenerator` when no row
    /// does.
    /// Variable time, only for public values: names and OIDs are public. What it gives keeps the
    /// timing of its row.
    fn get_by_name(&self, name: &str) -> Result<Box<dyn KeyPairGenerator>, AlgoError>;

    /// A new key pair generator of the row that `oid` names, or `UnknownGenerator` when no row
    /// does.
    /// Variable time, only for public values: names and OIDs are public. What it gives keeps the
    /// timing of its row.
    fn get_by_oid(&self, oid: &Asn1Oid) -> Result<Box<dyn KeyPairGenerator>, AlgoError>;

    /// A new pair by the generator `name` names, without params; a row that needs them, as most do,
    /// is `NotInitialized`.
    /// Constant time exactly when the row is; finding the row by its public name is not.
    fn generate_by_name(&self, name: &str) -> Result<KeyPair, AlgoError> {
        self.get_by_name(name)?.generate()
    }

    /// A new pair by the generator `oid` names, without params; a row that needs them, as most do,
    /// is `NotInitialized`.
    /// Constant time exactly when the row is; finding the row by its public OID is not.
    fn generate_by_oid(&self, oid: &Asn1Oid) -> Result<KeyPair, AlgoError> {
        self.get_by_oid(oid)?.generate()
    }

    /// A new pair by the generator `name` names, set first by `params`, such as the curve of an
    /// `EcKeyGenParams`.
    /// Constant time exactly when the row is; finding the row by its public name is not.
    fn generate_by_name_with(&self, name: &str, params: &dyn Params) -> Result<KeyPair, AlgoError> {
        generate_with(self.get_by_name(name)?, params)
    }

    /// A new pair by the generator `oid` names, set first by `params`, such as the curve of an
    /// `EcKeyGenParams`.
    /// Constant time exactly when the row is; finding the row by its public OID is not.
    fn generate_by_oid_with(
        &self,
        oid: &Asn1Oid,
        params: &dyn Params,
    ) -> Result<KeyPair, AlgoError> {
        generate_with(self.get_by_oid(oid)?, params)
    }
}

fn generate_with(
    mut generator: Box<dyn KeyPairGenerator>,
    params: &dyn Params,
) -> Result<KeyPair, AlgoError> {
    generator.init(params)?;
    generator.generate()
}
