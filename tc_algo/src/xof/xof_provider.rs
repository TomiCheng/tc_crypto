use tc_asn1::Asn1Oid;

use crate::xof::{Xof, XofEntry};
use crate::{AlgoError, Params};

/// The XOF rows of an [`Algo`](crate::Algo), found by name or OID: Bouncy Castle's
/// `DigestUtilities, for its XOFs`.
///
/// A name is found in any case, and the rows of the features that are off are not there: such a
/// name is `UnknownXof`.
pub trait XofProvider: Send + Sync {
    /// The rows, each with its name, aliases and OIDs, but those a [`Policy`](crate::Policy) of
    /// [`DefaultAlgoBuilder`](crate::DefaultAlgoBuilder) leaves out; a lookup finds every row all
    /// the same.
    /// Variable time, only for public values: names and OIDs are public.
    fn algorithms(&self) -> Box<dyn Iterator<Item = &dyn XofEntry> + '_>;

    /// A new XOF of the row that `name` names, or `UnknownXof` when no row does.
    /// Variable time, only for public values: names and OIDs are public. What it gives keeps the
    /// timing of its row.
    fn get_by_name(&self, name: &str) -> Result<Box<dyn Xof>, AlgoError>;

    /// A new XOF of the row that `oid` names, or `UnknownXof` when no row does.
    /// Variable time, only for public values: names and OIDs are public. What it gives keeps the
    /// timing of its row.
    fn get_by_oid(&self, oid: &Asn1Oid) -> Result<Box<dyn Xof>, AlgoError>;

    /// `len` bytes of output over `input` by the XOF `name` names, with its params unset.
    /// Constant time exactly when the row is; finding the row by its public name is not.
    fn calculate_by_name(
        &self,
        name: &str,
        input: &[u8],
        len: usize,
    ) -> Result<Vec<u8>, AlgoError> {
        calculate(self.get_by_name(name)?, None, input, len)
    }

    /// `len` bytes of output over `input` by the XOF `oid` names, with its params unset.
    /// Constant time exactly when the row is; finding the row by its public OID is not.
    fn calculate_by_oid(
        &self,
        oid: &Asn1Oid,
        input: &[u8],
        len: usize,
    ) -> Result<Vec<u8>, AlgoError> {
        calculate(self.get_by_oid(oid)?, None, input, len)
    }

    /// `len` bytes of output over `input` by the XOF `name` names, set first by `params`, such as a
    /// customization string.
    /// Constant time exactly when the row is; finding the row by its public name is not.
    fn calculate_by_name_with(
        &self,
        name: &str,
        params: &dyn Params,
        input: &[u8],
        len: usize,
    ) -> Result<Vec<u8>, AlgoError> {
        calculate(self.get_by_name(name)?, Some(params), input, len)
    }

    /// `len` bytes of output over `input` by the XOF `oid` names, set first by `params`, such as a
    /// customization string.
    /// Constant time exactly when the row is; finding the row by its public OID is not.
    fn calculate_by_oid_with(
        &self,
        oid: &Asn1Oid,
        params: &dyn Params,
        input: &[u8],
        len: usize,
    ) -> Result<Vec<u8>, AlgoError> {
        calculate(self.get_by_oid(oid)?, Some(params), input, len)
    }
}

fn calculate(
    mut xof: Box<dyn Xof>,
    params: Option<&dyn Params>,
    input: &[u8],
    len: usize,
) -> Result<Vec<u8>, AlgoError> {
    if let Some(params) = params {
        xof.init(params)?;
    }
    xof.try_update(input)?;
    xof.finalize_len(len)
}
