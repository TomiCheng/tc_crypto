# tc_algo

[![crates.io](https://img.shields.io/crates/v/tc_algo.svg)](https://crates.io/crates/tc_algo)
[![docs.rs](https://docs.rs/tc_algo/badge.svg)](https://docs.rs/tc_algo)
[![CI](https://github.com/TomiCheng/tc_crypto/actions/workflows/ci.yml/badge.svg)](https://github.com/TomiCheng/tc_crypto/actions/workflows/ci.yml)
[![license](https://img.shields.io/badge/license-MIT%2FApache--2.0-blue.svg)](#license)
![rustc](https://img.shields.io/badge/rustc-1.85+-blue.svg)

One way to call every algorithm of the `tc_*` crates: digests, ciphers, MACs, signers, key
generators and the rest, each chosen at run time by a name or an OID, after Bouncy Castle C#'s
`Org.BouncyCastle.Security`. A name such as `"AES/GCM/NOPADDING"` from configuration, or an OID
read from a certificate, gives the algorithm behind a trait object. Needs `std`; no `unsafe`,
Rust 1.85 or later.

## Types

- `DefaultAlgoBuilder` — builds an `Algo` with every row of the features that are on, plus rows
  of your own, a listing policy and a random source.
- `DefaultAlgoContext` — what a registered row function is given, such as the random source.
- `AlgoError`, `ErrorKind` — what went wrong, with the error of the crate underneath as `source`.
- `ListPolicy` — an allow list and a deny list of names, for `algorithms()`.
- `generate::KeyPair` — a public key and a private key, named so they cannot be swapped.
- `params::*` — the keys, key pairs and settings that each factory takes.

## Traits

- `Algo` — the root, one method per factory; each defaults to a factory that finds nothing.
- `AlgoBuilder` — makes an `Algo`.
- `digest::DigestProvider`, `cipher::CipherProvider`, `signer::SignerProvider` and one more per
  family — the factories, with `algorithms()`, `get_by_name`, `get_by_oid` and conveniences.
- `digest::Digest`, `cipher::Cipher`, `signer::Signer` and the like — the algorithms, each also
  the trait of its `tc_*` family, so code written for that trait takes it as it is.
- `EntryBase` and the entry traits — a row: its name, aliases, OIDs and what makes the algorithm.
- `Params` — anything a factory takes, downcast by the row to the type it expects.
- `Policy` — decides which rows `algorithms()` lists.

## Features

No feature is on by default, and a name whose feature is off is an error, not a fallback. A
feature is a crate, named without `tc_`; a row built of several, such as HMAC over SHA-256, is
there when each is on.

- Digests and XOFs — `sha`, `md`, `blake`, `ripemd`, `sm3`, `gost3411`, `dstu7564`,
  `misc-digest`, `keccak`, `ascon-hash`, `skein`.
- Block ciphers — `aes`, `des`, `camellia`, `aria`, `sm4`, `seed`, `dstu7624`, `blowfish`,
  `twofish`, `serpent`, `cast`, `misc-block-cipher`, `rc-cipher`, `gost28147`, `threefish`.
- Stream ciphers and AEADs — `chacha`, `rc4-family`, `salsa20`, `hc`, `chacha-aead`,
  `ascon-aead`, `grain128-aead`, `sparkle-aead`.
- MACs — `macs`, `iso9797-mac`, `gost28147-mac`, `kmac`, `poly1305`, `skein-mac`.
- Key wraps — `key-wrap`, `des-wrap`, `rc2-wrap`.
- Asymmetric — `rsa`, `elgamal`, `naccache-stern`, `dsa`, `gost3410`, `cfrg-curves`, `ml-dsa`,
  `slh-dsa`, `ml-kem`, `sm2`, `dh`, `ies`.
- Elliptic curves — `ec-key`, `fp-custom`, `fp-curve`, `f2m-custom`, `f2m-curve`, `ec-signer`,
  `ec-agreement`, `dstu4145`.
- KDFs, PBE and DRBGs — `kdf`, `pbe`, `drbg`.

## Usage

```rust
use tc_algo::{AlgoBuilder, DefaultAlgoBuilder};

let algo = DefaultAlgoBuilder::default().build();
let hash = algo.digest().calculate_by_name("SHA-256", b"abc")?;
assert_eq!(hash.len(), 32);
# Ok::<(), tc_algo::AlgoError>(())
```

## Security

An algorithm keeps the timing of the crate it comes from; finding it by name or OID is variable
time, on a public value. Old and weak algorithms are here for old data, and the documentation of
each family marks them. `Policy` only decides what `algorithms()` lists: a lookup still finds every
row, so leave out the features you do not want. The default random source is the operating
system's, and it panics if that fails; `DefaultAlgoBuilder::set_rand` replaces it.

## License

Licensed under either the [MIT license](LICENSE-MIT) or the
[Apache License, Version 2.0](LICENSE-APACHE), at your option.
