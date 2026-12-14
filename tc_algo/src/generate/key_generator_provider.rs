use tc_asn1::Asn1Oid;

use crate::generate::{KeyGenerator, KeyGeneratorEntry};
use crate::{AlgoError, Params};

/// The key generator rows of an [`Algo`](crate::Algo), found by name or OID: Bouncy Castle's
/// `GeneratorUtilities, for its key generators`.
///
/// A name is found in any case, and the rows of the features that are off are not there: such a
/// name is `UnknownGenerator`.
pub trait KeyGeneratorProvider: Send + Sync {
    /// The rows, each with its name, aliases and OIDs, but those a [`Policy`](crate::Policy) of
    /// [`DefaultAlgoBuilder`](crate::DefaultAlgoBuilder) leaves out; a lookup finds every row all
    /// the same.
    /// Variable time, only for public values: names and OIDs are public.
    fn algorithms(&self) -> Box<dyn Iterator<Item = &dyn KeyGeneratorEntry> + '_>;

    /// A new key generator of the row that `name` names, or `UnknownGenerator` when no row does.
    /// Variable time, only for public values: names and OIDs are public. What it gives keeps the
    /// timing of its row.
    fn get_by_name(&self, name: &str) -> Result<Box<dyn KeyGenerator>, AlgoError>;

    /// A new key generator of the row that `oid` names, or `UnknownGenerator` when no row does.
    /// Variable time, only for public values: names and OIDs are public. What it gives keeps the
    /// timing of its row.
    fn get_by_oid(&self, oid: &Asn1Oid) -> Result<Box<dyn KeyGenerator>, AlgoError>;

    /// A new key by the generator `name` names, at its default length; a row with no default is
    /// `NotInitialized`.
    /// Constant time exactly when the row is; finding the row by its public name is not.
    fn generate_by_name(&self, name: &str) -> Result<Box<dyn Params>, AlgoError> {
        self.get_by_name(name)?.generate()
    }

    /// A new key by the generator `oid` names, at its default length; a row with no default is
    /// `NotInitialized`.
    /// Constant time exactly when the row is; finding the row by its public OID is not.
    fn generate_by_oid(&self, oid: &Asn1Oid) -> Result<Box<dyn Params>, AlgoError> {
        self.get_by_oid(oid)?.generate()
    }

    /// A new key by the generator `name` names, set first by `params`, such as a
    /// [`KeyLength`](crate::params::generate::KeyLength).
    /// Constant time exactly when the row is; finding the row by its public name is not.
    fn generate_by_name_with(
        &self,
        name: &str,
        params: &dyn Params,
    ) -> Result<Box<dyn Params>, AlgoError> {
        let mut generator = self.get_by_name(name)?;
        generator.init(params)?;
        generator.generate()
    }

    /// A new key by the generator `oid` names, set first by `params`, such as a
    /// [`KeyLength`](crate::params::generate::KeyLength).
    /// Constant time exactly when the row is; finding the row by its public OID is not.
    fn generate_by_oid_with(
        &self,
        oid: &Asn1Oid,
        params: &dyn Params,
    ) -> Result<Box<dyn Params>, AlgoError> {
        let mut generator = self.get_by_oid(oid)?;
        generator.init(params)?;
        generator.generate()
    }
}
