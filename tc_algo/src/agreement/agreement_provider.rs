use tc_asn1::Asn1Oid;
use tc_asn1_x509::alg::AlgorithmIdentifier;

use crate::AlgoError;
use crate::agreement::{Agreement, AgreementEntry};

/// The agreement rows of an [`Algo`](crate::Algo), found by name or OID: Bouncy Castle's
/// `AgreementUtilities`.
///
/// A name is found in any case, and the rows of the features that are off are not there: such a
/// name is `UnknownAgreement`.
pub trait AgreementProvider: Send + Sync {
    /// The rows, each with its name, aliases and OIDs, but those a [`Policy`](crate::Policy) of
    /// [`DefaultAlgoBuilder`](crate::DefaultAlgoBuilder) leaves out; a lookup finds every row all
    /// the same.
    /// Variable time, only for public values: names and OIDs are public.
    fn algorithms(&self) -> Box<dyn Iterator<Item = &dyn AgreementEntry> + '_>;

    /// A new agreement of the row that `name` names, or `UnknownAgreement` when no row does.
    /// Variable time, only for public values: names and OIDs are public. What it gives keeps the
    /// timing of its row.
    fn get_by_name(&self, name: &str) -> Result<Box<dyn Agreement>, AlgoError>;

    /// A new agreement of the row that `oid` names, or `UnknownAgreement` when no row does.
    /// Variable time, only for public values: names and OIDs are public. What it gives keeps the
    /// timing of its row.
    fn get_by_oid(&self, oid: &Asn1Oid) -> Result<Box<dyn Agreement>, AlgoError>;

    /// Bouncy Castle's GetBasicAgreementWithKdf: an agreement whose KDF derives a key for the
    /// key-wrap algorithm `wrap`, of its default key size.
    /// Variable time, only for public values: names and OIDs are public. What it gives keeps the
    /// timing of its row.
    fn get_with_kdf_by_name(
        &self,
        name: &str,
        wrap: &AlgorithmIdentifier,
    ) -> Result<Box<dyn Agreement>, AlgoError>;

    /// As [`get_with_kdf_by_name`](Self::get_with_kdf_by_name), by OID.
    /// Variable time, only for public values: names and OIDs are public. What it gives keeps the
    /// timing of its row.
    fn get_with_kdf_by_oid(
        &self,
        oid: &Asn1Oid,
        wrap: &AlgorithmIdentifier,
    ) -> Result<Box<dyn Agreement>, AlgoError>;
}
