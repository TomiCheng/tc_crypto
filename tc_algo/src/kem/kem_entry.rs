use crate::EntryBase;
use crate::kem::{Decapsulator, Encapsulator};

/// One row of KemUtilities, which gives both sides of its KEM.
pub trait KemEntry: EntryBase {
    /// A new encapsulator, for the side that sends, not yet keyed. Variable time; it takes no
    /// secret.
    fn create_encapsulator(&self) -> Box<dyn Encapsulator>;

    /// A new decapsulator, for the side that receives, not yet keyed. Variable time; it takes no
    /// secret.
    fn create_decapsulator(&self) -> Box<dyn Decapsulator>;
}
