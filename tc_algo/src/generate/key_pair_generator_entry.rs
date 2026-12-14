use crate::EntryBase;
use crate::generate::KeyPairGenerator;

/// One row of the key pair generator factory: its names and OIDs, and what makes a new
/// [`KeyPairGenerator`](super::KeyPairGenerator).
/// A row from outside this crate goes in with `DefaultAlgoBuilder::reg_*`.
pub trait KeyPairGeneratorEntry: EntryBase {
    /// A new key pair generator, not yet keyed or set. Variable time; it takes no secret.
    fn create(&self) -> Box<dyn KeyPairGenerator>;
}
