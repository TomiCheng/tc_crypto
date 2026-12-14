use crate::digest::Digest;
use crate::traits::EntryBase;

/// One row of the digest factory: its names and OIDs, and what makes a new
/// [`Digest`](super::Digest).
/// A row from outside this crate goes in with `DefaultAlgoBuilder::reg_*`.
pub trait DigestEntry: EntryBase {
    /// A new digest, not yet keyed or set. Variable time; it takes no secret.
    fn create(&self) -> Box<dyn Digest>;
}
