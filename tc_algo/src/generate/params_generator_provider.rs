use tc_asn1::Asn1Oid;

use crate::generate::{ParamsGenerator, ParamsGeneratorEntry};
use crate::{AlgoError, Params};

/// The params generator rows of an [`Algo`](crate::Algo), found by name or OID, which Bouncy Castle
/// has no utility class for.
///
/// A name is found in any case, and the rows of the features that are off are not there: such a
/// name is `UnknownParamsGenerator`.
pub trait ParamsGeneratorProvider: Send + Sync {
    /// The rows, each with its name, aliases and OIDs, but those a [`Policy`](crate::Policy) of
    /// [`DefaultAlgoBuilder`](crate::DefaultAlgoBuilder) leaves out; a lookup finds every row all
    /// the same.
    /// Variable time, only for public values: names and OIDs are public.
    fn algorithms(&self) -> Box<dyn Iterator<Item = &dyn ParamsGeneratorEntry> + '_>;

    /// A new params generator of the row that `name` names, or `UnknownParamsGenerator` when no row
    /// does.
    /// Variable time, only for public values: names and OIDs are public. What it gives keeps the
    /// timing of its row.
    fn get_by_name(&self, name: &str) -> Result<Box<dyn ParamsGenerator>, AlgoError>;

    /// A new params generator of the row that `oid` names, or `UnknownParamsGenerator` when no row
    /// does.
    /// Variable time, only for public values: names and OIDs are public. What it gives keeps the
    /// timing of its row.
    fn get_by_oid(&self, oid: &Asn1Oid) -> Result<Box<dyn ParamsGenerator>, AlgoError>;

    /// New params by the generator `name` names, at its defaults.
    /// Constant time exactly when the row is; finding the row by its public name is not.
    fn generate_by_name(&self, name: &str) -> Result<Box<dyn Params>, AlgoError> {
        self.get_by_name(name)?.generate()
    }

    /// New params by the generator `oid` names, at its defaults.
    /// Constant time exactly when the row is; finding the row by its public OID is not.
    fn generate_by_oid(&self, oid: &Asn1Oid) -> Result<Box<dyn Params>, AlgoError> {
        self.get_by_oid(oid)?.generate()
    }

    /// New params by the generator `name` names, set first by `params`, such as a size.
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

    /// New params by the generator `oid` names, set first by `params`, such as a size.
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
