use crate::EntryBase;
use crate::xof::Xof;

/// One row of the XOF factory: its names and OIDs, and what makes a new [`Xof`](super::Xof).
/// A row from outside this crate goes in with `DefaultAlgoBuilder::reg_*`.
pub trait XofEntry: EntryBase {
    /// A new XOF, not yet keyed or set. Variable time; it takes no secret.
    fn create(&self) -> Box<dyn Xof>;
}
