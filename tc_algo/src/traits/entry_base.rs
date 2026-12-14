use tc_asn1::Asn1Oid;

/// What every row has, whatever its factory: a name, aliases and OIDs to be found by.
pub trait EntryBase: Send + Sync {
    /// The name of the row, as Bouncy Castle writes it. Variable time; it takes no secret.
    fn name(&self) -> &str;

    /// Other names of the row; by default none. Variable time; it takes no secret.
    fn aliases(&self) -> &[String] {
        &[]
    }

    /// The OIDs of the row; by default none. Variable time; it takes no secret.
    fn oids(&self) -> &[Asn1Oid] {
        &[]
    }

    /// Whether `name` names the row: by default its name or one of its aliases, whatever the case.
    /// A
    /// row whose names take a value, as `AES/CFB8/NOPADDING` does, says so itself.
    /// Variable time, only for public values: names are public.
    fn matches_name(&self, name: &str) -> bool {
        self.name().eq_ignore_ascii_case(name)
            || self
                .aliases()
                .iter()
                .any(|alias| alias.eq_ignore_ascii_case(name))
    }
}
