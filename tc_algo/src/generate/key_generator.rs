use crate::{AlgoError, ErrorKind, Params};

/// A generator of secret keys, as Bouncy Castle's `CipherKeyGenerator` is, drawing from the
/// random source of `DefaultAlgoBuilder::set_rand`.
pub trait KeyGenerator {
    /// Optional: generate works without it. One with nothing to set refuses any params.
    /// Constant time exactly when the row is.
    fn init(&mut self, _params: &dyn Params) -> Result<(), AlgoError> {
        Err(AlgoError::new(ErrorKind::InvalidParams))
    }

    /// The key is itself the params of what takes it.
    /// Constant time exactly when the row is.
    fn generate(&mut self) -> Result<Box<dyn Params>, AlgoError>;
}
