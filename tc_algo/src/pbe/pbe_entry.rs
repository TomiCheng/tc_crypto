use crate::EntryBase;
use crate::pbe::Pbe;

/// One row of the PBE scheme factory: its names and OIDs, and what makes a new [`Pbe`](super::Pbe).
/// A row from outside this crate goes in with `DefaultAlgoBuilder::reg_*`.
pub trait PbeEntry: EntryBase {
    /// A new PBE scheme, not yet keyed or set. Variable time; it takes no secret.
    fn create(&self) -> Box<dyn Pbe>;
}
