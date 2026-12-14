use tc_asn1::Asn1Oid;

use crate::mac::{Mac, MacEntry};
use crate::{AlgoError, Params};

/// The MAC rows of an [`Algo`](crate::Algo), found by name or OID: Bouncy Castle's `MacUtilities`.
///
/// A name is found in any case, and the rows of the features that are off are not there: such a
/// name is `UnknownMac`.
pub trait MacProvider: Send + Sync {
    /// The rows, each with its name, aliases and OIDs, but those a [`Policy`](crate::Policy) of
    /// [`DefaultAlgoBuilder`](crate::DefaultAlgoBuilder) leaves out; a lookup finds every row all
    /// the same.
    /// Variable time, only for public values: names and OIDs are public.
    fn algorithms(&self) -> Box<dyn Iterator<Item = &dyn MacEntry> + '_>;

    /// A new MAC of the row that `name` names, or `UnknownMac` when no row does.
    /// Variable time, only for public values: names and OIDs are public. What it gives keeps the
    /// timing of its row.
    fn get_by_name(&self, name: &str) -> Result<Box<dyn Mac>, AlgoError>;

    /// A new MAC of the row that `oid` names, or `UnknownMac` when no row does.
    /// Variable time, only for public values: names and OIDs are public. What it gives keeps the
    /// timing of its row.
    fn get_by_oid(&self, oid: &Asn1Oid) -> Result<Box<dyn Mac>, AlgoError>;

    /// The tag of `input` under the key in `params`, by the MAC `name` names:
    /// [`get_by_name`](Self::get_by_name), `init`, one update, then `finalize`.
    /// Constant time exactly when the row is; finding the row by its public name is not.
    fn calculate_by_name(
        &self,
        name: &str,
        params: &dyn Params,
        input: &[u8],
    ) -> Result<Vec<u8>, AlgoError> {
        let mut mac = self.get_by_name(name)?;
        mac.init(params)?;
        mac.update(input)?;
        mac.finalize()
    }

    /// The tag of `input` under the key in `params`, by the MAC `oid` names:
    /// [`get_by_oid`](Self::get_by_oid), `init`, one update, then `finalize`.
    /// Constant time exactly when the row is; finding the row by its public OID is not.
    fn calculate_by_oid(
        &self,
        oid: &Asn1Oid,
        params: &dyn Params,
        input: &[u8],
    ) -> Result<Vec<u8>, AlgoError> {
        let mut mac = self.get_by_oid(oid)?;
        mac.init(params)?;
        mac.update(input)?;
        mac.finalize()
    }

    /// A wrong tag is Ok(false), so the caller has to look at the answer.
    /// Constant time exactly when the row is; finding the row by its public name is not.
    fn verify_by_name(
        &self,
        name: &str,
        params: &dyn Params,
        input: &[u8],
        tag: &[u8],
    ) -> Result<bool, AlgoError> {
        let mut mac = self.get_by_name(name)?;
        mac.init(params)?;
        mac.update(input)?;
        mac.verify(tag)
    }

    /// A wrong tag is Ok(false), so the caller has to look at the answer.
    /// Constant time exactly when the row is; finding the row by its public OID is not.
    fn verify_by_oid(
        &self,
        oid: &Asn1Oid,
        params: &dyn Params,
        input: &[u8],
        tag: &[u8],
    ) -> Result<bool, AlgoError> {
        let mut mac = self.get_by_oid(oid)?;
        mac.init(params)?;
        mac.update(input)?;
        mac.verify(tag)
    }
}
