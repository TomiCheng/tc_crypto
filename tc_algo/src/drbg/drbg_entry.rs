use crate::EntryBase;
use crate::drbg::Drbg;

/// One row of the DRBG factory: its names and OIDs, and what makes a new [`Drbg`](super::Drbg).
pub trait DrbgEntry: EntryBase {
    /// A new generator, already seeded.
    /// Constant time exactly when the row is.
    fn create(&self) -> Box<dyn Drbg>;
}
