use tc_asn1::Asn1Oid;

use crate::wrap::{WrapDirection, Wrapper, WrapperEntry};
use crate::{AlgoError, Params};

/// The key wrap rows of an [`Algo`](crate::Algo), found by name or OID: Bouncy Castle's
/// `WrapperUtilities`.
///
/// A name is found in any case, and the rows of the features that are off are not there: such a
/// name is `UnknownWrapper`.
pub trait WrapperProvider: Send + Sync {
    /// The rows, each with its name, aliases and OIDs, but those a [`Policy`](crate::Policy) of
    /// [`DefaultAlgoBuilder`](crate::DefaultAlgoBuilder) leaves out; a lookup finds every row all
    /// the same.
    /// Variable time, only for public values: names and OIDs are public.
    fn algorithms(&self) -> Box<dyn Iterator<Item = &dyn WrapperEntry> + '_>;

    /// A new key wrap of the row that `name` names, or `UnknownWrapper` when no row does.
    /// Variable time, only for public values: names and OIDs are public. What it gives keeps the
    /// timing of its row.
    fn get_by_name(&self, name: &str) -> Result<Box<dyn Wrapper>, AlgoError>;

    /// A new key wrap of the row that `oid` names, or `UnknownWrapper` when no row does.
    /// Variable time, only for public values: names and OIDs are public. What it gives keeps the
    /// timing of its row.
    fn get_by_oid(&self, oid: &Asn1Oid) -> Result<Box<dyn Wrapper>, AlgoError>;

    /// `input`, a key, wrapped under the key in `params` by the wrap `name` names.
    /// Constant time exactly when the row is; finding the row by its public name is not.
    fn wrap_by_name(
        &self,
        name: &str,
        params: &dyn Params,
        input: &[u8],
    ) -> Result<Vec<u8>, AlgoError> {
        wrap(self.get_by_name(name)?, params, input)
    }

    /// `input`, a key, wrapped under the key in `params` by the wrap `oid` names.
    /// Constant time exactly when the row is; finding the row by its public OID is not.
    fn wrap_by_oid(
        &self,
        oid: &Asn1Oid,
        params: &dyn Params,
        input: &[u8],
    ) -> Result<Vec<u8>, AlgoError> {
        wrap(self.get_by_oid(oid)?, params, input)
    }

    /// The key wrapped in `input`, under the key in `params`, by the wrap `name` names; a wrong
    /// check is `InvalidCiphertext`, and no key is given.
    /// Constant time exactly when the row is; finding the row by its public name is not.
    fn unwrap_by_name(
        &self,
        name: &str,
        params: &dyn Params,
        input: &[u8],
    ) -> Result<Vec<u8>, AlgoError> {
        unwrap(self.get_by_name(name)?, params, input)
    }

    /// The key wrapped in `input`, under the key in `params`, by the wrap `oid` names; a wrong
    /// check is `InvalidCiphertext`, and no key is given.
    /// Constant time exactly when the row is; finding the row by its public OID is not.
    fn unwrap_by_oid(
        &self,
        oid: &Asn1Oid,
        params: &dyn Params,
        input: &[u8],
    ) -> Result<Vec<u8>, AlgoError> {
        unwrap(self.get_by_oid(oid)?, params, input)
    }
}

fn wrap(
    mut wrapper: Box<dyn Wrapper>,
    params: &dyn Params,
    input: &[u8],
) -> Result<Vec<u8>, AlgoError> {
    wrapper.init(WrapDirection::Wrap, params)?;
    wrapper.wrap(input)
}

fn unwrap(
    mut wrapper: Box<dyn Wrapper>,
    params: &dyn Params,
    input: &[u8],
) -> Result<Vec<u8>, AlgoError> {
    wrapper.init(WrapDirection::Unwrap, params)?;
    wrapper.unwrap(input)
}
