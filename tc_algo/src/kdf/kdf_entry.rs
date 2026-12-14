use crate::EntryBase;
use crate::kdf::Kdf;

/// One row of the KDF factory: its names and OIDs, and what makes a new [`Kdf`](super::Kdf).
/// A row from outside this crate goes in with `DefaultAlgoBuilder::reg_*`.
pub trait KdfEntry: EntryBase {
    /// A new KDF, not yet keyed or set. Variable time; it takes no secret.
    fn create(&self) -> Box<dyn Kdf>;
}
