use tc_asn1::Asn1Oid;

use crate::AlgoError;
use crate::digest::{Digest, DigestEntry};

/// The digest rows of an [`Algo`](crate::Algo), found by name or OID: Bouncy Castle's
/// `DigestUtilities`.
///
/// A name is found in any case, and the rows of the features that are off are not there: such a
/// name is `UnknownDigest`.
pub trait DigestProvider: Send + Sync {
    /// The rows, each with its name, aliases and OIDs, but those a [`Policy`](crate::Policy) of
    /// [`DefaultAlgoBuilder`](crate::DefaultAlgoBuilder) leaves out; a lookup finds every row all
    /// the same.
    /// Variable time, only for public values: names and OIDs are public.
    fn algorithms(&self) -> Box<dyn Iterator<Item = &dyn DigestEntry> + '_>;

    /// A new digest of the row that `name` names, or `UnknownDigest` when no row does.
    /// Variable time, only for public values: names and OIDs are public. What it gives keeps the
    /// timing of its row.
    fn get_by_name(&self, name: &str) -> Result<Box<dyn Digest>, AlgoError>;

    /// A new digest of the row that `oid` names, or `UnknownDigest` when no row does.
    /// Variable time, only for public values: names and OIDs are public. What it gives keeps the
    /// timing of its row.
    fn get_by_oid(&self, oid: &Asn1Oid) -> Result<Box<dyn Digest>, AlgoError>;

    /// The hash of `input` by the digest `name` names: [`get_by_name`](Self::get_by_name), one
    /// update, then `finalize`.
    /// Constant time exactly when the row is; finding the row by its public name is not.
    fn calculate_by_name(&self, name: &str, input: &[u8]) -> Result<Vec<u8>, AlgoError> {
        let mut digest = self.get_by_name(name)?;
        digest.try_update(input)?;
        digest.finalize()
    }

    /// The hash of `input` by the digest `oid` names: [`get_by_oid`](Self::get_by_oid), one update,
    /// then `finalize`.
    /// Constant time exactly when the row is; finding the row by its public OID is not.
    fn calculate_by_oid(&self, oid: &Asn1Oid, input: &[u8]) -> Result<Vec<u8>, AlgoError> {
        let mut digest = self.get_by_oid(oid)?;
        digest.try_update(input)?;
        digest.finalize()
    }
}
