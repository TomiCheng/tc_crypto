use tc_asn1::Asn1Oid;

use crate::cipher::{Cipher, CipherDirection, CipherEntry};
use crate::{AlgoError, Params};

/// The cipher rows of an [`Algo`](crate::Algo), found by name or OID: Bouncy Castle's
/// `CipherUtilities`.
///
/// A name is found in any case, and the rows of the features that are off are not there: such a
/// name is `UnknownCipher`.
pub trait CipherProvider: Send + Sync {
    /// The rows, each with its name, aliases and OIDs, but those a [`Policy`](crate::Policy) of
    /// [`DefaultAlgoBuilder`](crate::DefaultAlgoBuilder) leaves out; a lookup finds every row all
    /// the same.
    /// Variable time, only for public values: names and OIDs are public.
    fn algorithms(&self) -> Box<dyn Iterator<Item = &dyn CipherEntry> + '_>;

    /// A new cipher of the row that `name` names, or `UnknownCipher` when no row does.
    /// Variable time, only for public values: names and OIDs are public. What it gives keeps the
    /// timing of its row.
    fn get_by_name(&self, name: &str) -> Result<Box<dyn Cipher>, AlgoError>;

    /// A new cipher of the row that `oid` names, or `UnknownCipher` when no row does.
    /// Variable time, only for public values: names and OIDs are public. What it gives keeps the
    /// timing of its row.
    fn get_by_oid(&self, oid: &Asn1Oid) -> Result<Box<dyn Cipher>, AlgoError>;

    /// The ciphertext of all of `input` under `params`, by the cipher `name` names:
    /// [`get_by_name`](Self::get_by_name), `init` to encrypt, `update`, then `finalize`.
    /// Constant time exactly when the row is; finding the row by its public name is not.
    fn encrypt_by_name(
        &self,
        name: &str,
        params: &dyn Params,
        input: &[u8],
    ) -> Result<Vec<u8>, AlgoError> {
        run(
            self.get_by_name(name)?,
            CipherDirection::Encrypt,
            params,
            input,
        )
    }

    /// The ciphertext of all of `input` under `params`, by the cipher `oid` names:
    /// [`get_by_oid`](Self::get_by_oid), `init` to encrypt, `update`, then `finalize`.
    /// Constant time exactly when the row is; finding the row by its public OID is not.
    fn encrypt_by_oid(
        &self,
        oid: &Asn1Oid,
        params: &dyn Params,
        input: &[u8],
    ) -> Result<Vec<u8>, AlgoError> {
        run(
            self.get_by_oid(oid)?,
            CipherDirection::Encrypt,
            params,
            input,
        )
    }

    /// The plaintext of all of `input` under `params`, by the cipher `name` names:
    /// [`get_by_name`](Self::get_by_name), `init` to decrypt, `update`, then `finalize`. A wrong
    /// tag or padding is an error, and no plaintext is given.
    /// Constant time exactly when the row is; finding the row by its public name is not.
    fn decrypt_by_name(
        &self,
        name: &str,
        params: &dyn Params,
        input: &[u8],
    ) -> Result<Vec<u8>, AlgoError> {
        run(
            self.get_by_name(name)?,
            CipherDirection::Decrypt,
            params,
            input,
        )
    }

    /// The plaintext of all of `input` under `params`, by the cipher `oid` names:
    /// [`get_by_oid`](Self::get_by_oid), `init` to decrypt, `update`, then `finalize`. A wrong tag
    /// or padding is an error, and no plaintext is given.
    /// Constant time exactly when the row is; finding the row by its public OID is not.
    fn decrypt_by_oid(
        &self,
        oid: &Asn1Oid,
        params: &dyn Params,
        input: &[u8],
    ) -> Result<Vec<u8>, AlgoError> {
        run(
            self.get_by_oid(oid)?,
            CipherDirection::Decrypt,
            params,
            input,
        )
    }
}

fn run(
    mut cipher: Box<dyn Cipher>,
    direction: CipherDirection,
    params: &dyn Params,
    input: &[u8],
) -> Result<Vec<u8>, AlgoError> {
    cipher.init(direction, params)?;
    let mut output = cipher.update(input)?;
    output.extend(cipher.finalize()?);
    Ok(output)
}
