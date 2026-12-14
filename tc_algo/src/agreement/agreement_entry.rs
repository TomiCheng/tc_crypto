use tc_asn1_x509::alg::AlgorithmIdentifier;

use crate::agreement::Agreement;
use crate::{AlgoError, EntryBase};

/// One row of the agreement factory: its names and OIDs, and what makes a new
/// [`Agreement`](super::Agreement).
pub trait AgreementEntry: EntryBase {
    /// The agreement, or None for a row whose KDF needs the key-wrap algorithm of create_with_kdf.
    /// Variable time; it takes no secret.
    fn create(&self) -> Option<Box<dyn Agreement>>;

    /// The agreement whose KDF derives a key for the key-wrap algorithm `wrap`, as Bouncy Castle's
    /// GetBasicAgreementWithKdf makes it, or None for a row without a KDF.
    /// Variable time; it takes no secret.
    fn create_with_kdf(
        &self,
        _wrap: &AlgorithmIdentifier,
    ) -> Option<Result<Box<dyn Agreement>, AlgoError>> {
        None
    }
}
