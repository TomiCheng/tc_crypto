use super::Algo;

/// What builds an [`Algo`](crate::Algo), as [`DefaultAlgoBuilder`](crate::DefaultAlgoBuilder) does.
pub trait AlgoBuilder {
    /// A new `Algo` of the rows registered so far. Variable time; it takes no secret.
    fn build(&self) -> Box<dyn Algo>;
}
