use crate::EntryBase;
use crate::cipher::Cipher;

/// One row of the cipher factory: its names and OIDs, and what makes a new
/// [`Cipher`](super::Cipher).
/// A row from outside this crate goes in with `DefaultAlgoBuilder::reg_*`.
pub trait CipherEntry: EntryBase {
    /// A new cipher, not yet keyed or set. Variable time; it takes no secret.
    fn create(&self) -> Box<dyn Cipher>;

    /// The cipher of `name`, which matches_name took: by default the one cipher of the row. A row
    /// whose names take a value, as `AES/CFB8/NOPADDING` does, reads it from the name.
    /// Variable time; it takes no secret.
    fn create_by_name(&self, _name: &str) -> Box<dyn Cipher> {
        self.create()
    }
}
