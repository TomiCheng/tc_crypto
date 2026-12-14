use super::EntryBase;

/// Decides which rows `algorithms` lists; a lookup by name or OID finds every row all the same.
pub trait Policy: Send + Sync {
    /// Whether `entry` is listed. Variable time; it takes no secret.
    fn filter(&self, entry: &dyn EntryBase) -> bool;
}
