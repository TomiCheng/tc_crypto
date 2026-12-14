use core::error::Error;
use core::fmt;

/// After std::io::Error: the kind and the underlying error are kept apart, so new kinds and
/// underlying errors can be added without breaking compatibility.
#[derive(Debug)]
pub struct AlgoError {
    kind: ErrorKind,
    source: Option<Box<dyn Error + Send + Sync>>,
}

impl AlgoError {
    /// Public, so that an algorithm from outside this crate can implement the traits.
    /// Constant time.
    pub const fn new(kind: ErrorKind) -> Self {
        Self { kind, source: None }
    }

    /// Carries the error of the algorithm crate underneath, for source() to hand out.
    /// Constant time.
    pub fn with_source(kind: ErrorKind, source: impl Error + Send + Sync + 'static) -> Self {
        Self {
            kind,
            source: Some(Box::new(source)),
        }
    }

    /// What went wrong; the error underneath, if any, is `source`. Constant time.
    pub fn kind(&self) -> ErrorKind {
        self.kind
    }
}

// Display writes only the kind; the underlying error comes from source(), so error chains do not
// print it twice
impl fmt::Display for AlgoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.kind, f)
    }
}

impl Error for AlgoError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        self.source.as_deref().map(|source| source as _)
    }
}

/// What went wrong, without the error underneath. More kinds may come in a minor release.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ErrorKind {
    /// No digest row has the name or OID.
    UnknownDigest,
    /// No key generator or key pair generator row has the name or OID.
    UnknownGenerator,
    /// No params generator row has the name or OID.
    UnknownParamsGenerator,
    /// No cipher row has the name or OID.
    UnknownCipher,
    /// No agreement row has the name or OID.
    UnknownAgreement,
    /// No MAC row has the name or OID.
    UnknownMac,
    /// No XOF row has the name or OID.
    UnknownXof,
    /// No key wrap row has the name or OID.
    UnknownWrapper,
    /// No signer row has the name or OID.
    UnknownSigner,
    /// No KDF row has the name or OID.
    UnknownKdf,
    /// No PBE row has the name or OID.
    UnknownPbe,
    /// No KEM row has the name or OID.
    UnknownKem,
    /// No DRBG row has the name or OID.
    UnknownDrbg,
    /// The params are of a type the row does not take, or their values will not do.
    InvalidParams,
    /// The input or output is of a length the algorithm does not take.
    DataLength,
    /// The ciphertext, tag or wrapped key does not check out; nothing of it is given.
    InvalidCiphertext,
    /// The algorithm was used before a successful `init`, or as the key it has does not allow.
    NotInitialized,
}

impl fmt::Display for ErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ErrorKind::UnknownDigest => f.write_str("unknown digest algorithm"),
            ErrorKind::UnknownGenerator => f.write_str("unknown key generator"),
            ErrorKind::UnknownParamsGenerator => f.write_str("unknown params generator"),
            ErrorKind::UnknownCipher => f.write_str("unknown cipher"),
            ErrorKind::UnknownAgreement => f.write_str("unknown key agreement"),
            ErrorKind::UnknownMac => f.write_str("unknown MAC"),
            ErrorKind::UnknownXof => f.write_str("unknown XOF"),
            ErrorKind::UnknownWrapper => f.write_str("unknown key wrapper"),
            ErrorKind::UnknownSigner => f.write_str("unknown signer"),
            ErrorKind::UnknownKdf => f.write_str("unknown KDF"),
            ErrorKind::UnknownPbe => f.write_str("unknown PBE scheme"),
            ErrorKind::UnknownKem => f.write_str("unknown KEM"),
            ErrorKind::UnknownDrbg => f.write_str("unknown DRBG"),
            ErrorKind::InvalidParams => f.write_str("invalid parameters for this algorithm"),
            ErrorKind::DataLength => f.write_str("input of the wrong length for this cipher"),
            ErrorKind::InvalidCiphertext => f.write_str("invalid ciphertext"),
            ErrorKind::NotInitialized => f.write_str("used before a successful init"),
        }
    }
}
