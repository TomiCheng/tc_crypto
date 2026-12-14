use crate::EntryBase;
use crate::generate::ParamsGenerator;

/// One row of the params generator factory: its names and OIDs, and what makes a new
/// [`ParamsGenerator`](super::ParamsGenerator).
/// A row from outside this crate goes in with `DefaultAlgoBuilder::reg_*`.
pub trait ParamsGeneratorEntry: EntryBase {
    /// A new params generator, not yet keyed or set. Variable time; it takes no secret.
    fn create(&self) -> Box<dyn ParamsGenerator>;
}
