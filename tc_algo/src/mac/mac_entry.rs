use crate::EntryBase;
use crate::mac::Mac;

/// One row of the MAC factory: its names and OIDs, and what makes a new [`Mac`](super::Mac).
/// A row from outside this crate goes in with `DefaultAlgoBuilder::reg_*`.
pub trait MacEntry: EntryBase {
    /// A new MAC, not yet keyed or set. Variable time; it takes no secret.
    fn create(&self) -> Box<dyn Mac>;
}
