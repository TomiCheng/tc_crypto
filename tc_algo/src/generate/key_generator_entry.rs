use crate::EntryBase;
use crate::generate::KeyGenerator;

/// One row of the key generator factory: its names and OIDs, and what makes a new
/// [`KeyGenerator`](super::KeyGenerator).
/// A row from outside this crate goes in with `DefaultAlgoBuilder::reg_*`.
pub trait KeyGeneratorEntry: EntryBase {
    /// A new key generator, not yet keyed or set. Variable time; it takes no secret.
    fn create(&self) -> Box<dyn KeyGenerator>;
}
