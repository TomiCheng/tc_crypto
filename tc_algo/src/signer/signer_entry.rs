use crate::EntryBase;
use crate::signer::Signer;

/// One row of the signer factory: its names and OIDs, and what makes a new
/// [`Signer`](super::Signer).
/// A row from outside this crate goes in with `DefaultAlgoBuilder::reg_*`.
pub trait SignerEntry: EntryBase {
    /// A new signer, not yet keyed or set. Variable time; it takes no secret.
    fn create(&self) -> Box<dyn Signer>;
}
