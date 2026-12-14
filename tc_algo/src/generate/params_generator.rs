use crate::{AlgoError, ErrorKind, Params};

/// A generator of params for another factory, such as a DH group for the DH key pair generator.
pub trait ParamsGenerator {
    /// Optional: generate works with the row's defaults without it. One with nothing to set refuses
    /// any params.
    /// Variable time; it takes no secret.
    fn init(&mut self, _params: &dyn Params) -> Result<(), AlgoError> {
        Err(AlgoError::new(ErrorKind::InvalidParams))
    }

    /// The params are those of what takes them, as a group is of a key pair generator.
    /// Variable time, only for public values: the params it makes are public.
    fn generate(&mut self) -> Result<Box<dyn Params>, AlgoError>;
}
