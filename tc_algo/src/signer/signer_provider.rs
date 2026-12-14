use tc_asn1::Asn1Oid;

use crate::AlgoError;
use crate::signer::{Signer, SignerEntry};

/// The signer rows of an [`Algo`](crate::Algo), found by name or OID: Bouncy Castle's
/// `SignerUtilities`.
///
/// A name is found in any case, and the rows of the features that are off are not there: such a
/// name is `UnknownSigner`.
pub trait SignerProvider: Send + Sync {
    /// The rows, each with its name, aliases and OIDs, but those a [`Policy`](crate::Policy) of
    /// [`DefaultAlgoBuilder`](crate::DefaultAlgoBuilder) leaves out; a lookup finds every row all
    /// the same.
    /// Variable time, only for public values: names and OIDs are public.
    fn algorithms(&self) -> Box<dyn Iterator<Item = &dyn SignerEntry> + '_>;

    /// A new signer of the row that `name` names, or `UnknownSigner` when no row does.
    /// Variable time, only for public values: names and OIDs are public. What it gives keeps the
    /// timing of its row.
    fn get_by_name(&self, name: &str) -> Result<Box<dyn Signer>, AlgoError>;

    /// A new signer of the row that `oid` names, or `UnknownSigner` when no row does.
    /// Variable time, only for public values: names and OIDs are public. What it gives keeps the
    /// timing of its row.
    fn get_by_oid(&self, oid: &Asn1Oid) -> Result<Box<dyn Signer>, AlgoError>;
}
