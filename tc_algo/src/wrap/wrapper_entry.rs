use crate::EntryBase;
use crate::wrap::Wrapper;

/// One row of the key wrap factory: its names and OIDs, and what makes a new
/// [`Wrapper`](super::Wrapper).
/// A row from outside this crate goes in with `DefaultAlgoBuilder::reg_*`.
pub trait WrapperEntry: EntryBase {
    /// A new key wrap, not yet keyed or set. Variable time; it takes no secret.
    fn create(&self) -> Box<dyn Wrapper>;
}
