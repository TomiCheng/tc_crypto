# Changelog

All notable changes to `tc_algo` are documented in this file.

## 0.1.0 - Unreleased

### Added

- `DefaultAlgoBuilder` and `Algo`: name- and OID-based factories after Bouncy Castle C#'s
  `Org.BouncyCastle.Security`, for digests, XOFs, ciphers (block, stream, AEAD, asymmetric and
  IES), MACs, key wraps, signers, key, key pair and params generators, agreements, KDFs, PBE,
  KEMs and DRBGs, with the names, aliases and OIDs of Bouncy Castle's `*Utilities` classes.
- DSTU 4145 signers and its key pair generator, with the names, OIDs and signature format of
  Bouncy Castle in Java, as Bouncy Castle C# has none, checked against its `DSTU4145Test`.
- `reg_*`, `set_policy` and `set_rand` on the builder, for rows of your own, a listing policy and
  a random source; `ListPolicy`, an allow list and a deny list.
- The provider, entry and algorithm traits, so a program can bring factories of its own, and each
  algorithm trait is also the trait of its `tc_*` family.
- `AlgoError` and `ErrorKind`, with the error of the crate underneath as `source`.
- A page of documentation per family, compiled as rustdoc, with tables of every row.

### Compatibility

- Needs `std`. Rust 1.85 or later.
- No feature is on by default; each feature is one `tc_*` crate, and a row built of several needs
  each of them.
- The default random source is the operating system's, through `rand`, and panics if it fails;
  `set_rand` replaces it.
