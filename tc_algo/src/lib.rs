//! Name- and OID-based factories for algorithms, after Bouncy Castle's `Org.BouncyCastle.Security`.
//!
//! One way to call every algorithm: digests, ciphers, MACs, signers, key generators and the rest,
//! each chosen at run time by a name or an OID. A name such as `"AES/GCM/NOPADDING"` from
//! configuration, or an OID read from a certificate, gives the algorithm behind a trait object, so a
//! program need not know at compile time which one it runs.
//!
//! ```
//! use tc_algo::{AlgoBuilder, AlgoError, DefaultAlgoBuilder};
//!
//! # #[cfg(feature = "sha")]
//! fn main() -> Result<(), AlgoError> {
//!     // One entry point for every factory
//!     let algo = DefaultAlgoBuilder::default().build();
//!     let hash = algo.digest().calculate_by_name("SHA-256", b"abc")?;
//!     assert_eq!(hash.len(), 32);
//!     Ok(())
//! }
//! # #[cfg(not(feature = "sha"))]
//! # fn main() {}
//! ```
//!
//! Every algorithm is behind a feature, and no feature is on by default: a program builds only the
//! algorithms it turns on, and a name it did not turn on is an error, not a fallback. The
//! exceptions are `KEY`, a secret key of any length, and the `NONE` digest, which are always on.
//!
//! A feature is a crate the algorithms come from, named as the crate without `tc_`: `sha` turns on
//! SHA-1 and SHA-2, `aes` AES in every mode, `keccak` SHA-3 and SHAKE. A row built of more than
//! one, as HMAC over SHA-256 or ECDSA on P-256, is there when each feature is on: `macs` and `sha`,
//! or `ec-signer`, `fp-custom` and `sha`.
//!
//! # Algorithms
//!
//! Each module documents its rows, with their names, OIDs, features and params, when the features
//! of its examples are on, as they are on docs.rs.
//!
//! - [`digest`]: a short fingerprint of any data. Mainstream: SHA-256, SHA-384 and SHA-512, SHA-3
//!   and BLAKE3.
//! - [`xof`]: a digest of any length that is asked for. Mainstream: SHAKE128 and SHAKE256.
//! - [`generate`]: new secret keys, key pairs and params. Mainstream: AES-128 and AES-256; RSA of
//!   2048 bits or more, EC on P-256 and P-384, Ed25519, X25519, ML-KEM and ML-DSA.
//! - [`cipher`]: block ciphers in their modes, stream ciphers, AEADs, asymmetric ciphers and IES.
//!   Mainstream: AES-GCM and ChaCha20-Poly1305 for new data, RSA with OAEP for a short secret.
//! - [`mac`]: a tag that shows data was not changed and came from someone with the key. Mainstream:
//!   HMAC-SHA256, AES-CMAC, KMAC and Poly1305.
//! - [`signer`]: a signature made with a private key, which anyone with the public key can check.
//!   Mainstream: ECDSA, Ed25519 and RSA-PSS with SHA-256, and ML-DSA.
//! - [`drbg`]: stretches a little entropy into as many random bytes as wanted. Mainstream:
//!   HMAC_DRBG over SHA-256 and CTR_DRBG over AES-256.
//! - [`wrap`]: encrypts one key under another. Mainstream: AES Key Wrap, with or without padding.
//! - [`kdf`]: derives keys from a shared secret or another key. Mainstream: HKDF over SHA-256.
//! - [`kem`]: gives two sides one secret, using only the public key of one of them. Mainstream:
//!   ML-KEM-768.
//! - [`agreement`]: two sides, each with a key pair, reach one shared secret. Mainstream: X25519
//!   and ECDH on P-256.
//! - [`pbe`]: a key from a password, for encrypting with it. Mainstream: PKCS#12 with SHA-256 and
//!   AES-CBC.
//!
//! # The builder
//!
//! [`DefaultAlgoBuilder::default()`](DefaultAlgoBuilder) starts with every row whose features are
//! on, and three kinds of call change what `build()` gives:
//!
//! - `reg_digest`, `reg_cipher`, `reg_signer` and the other `reg_*`, one per factory, add rows: an
//!   algorithm of your own, or one that replaces a built-in row of the same name.
//! - `set_policy` and `clear_policy` decide which rows `algorithms()` lists; lookups by name and
//!   OID still find every row.
//! - `set_rand` sets the random source that keys, IVs, padding and signatures draw from; it is the
//!   operating system's by default.
//!
//! # Factories of your own
//!
//! The factories are traits, so a program can bring its own, for example one backed by a hardware
//! module, or one that offers a narrower set:
//!
//! - [`Algo`], the root, has one method per factory. Each has a default that finds nothing, so an
//!   implementation overrides only the factories it serves.
//! - [`AlgoBuilder`] has `build()`, which makes an `Algo`; `DefaultAlgoBuilder` is one.
//! - Each factory is a provider trait, such as `digest::DigestProvider` or
//!   `cipher::CipherProvider`, with `algorithms()` and lookups by name and OID, and conveniences
//!   such as `calculate_by_name` built on them.
//! - Each row is an entry trait, such as `digest::DigestEntry`, over [`EntryBase`] for its name,
//!   aliases and OIDs.
//! - [`Policy`] decides which rows `algorithms()` lists.
//!
//! Code written against `&dyn Algo` takes the default factory or one of these alike.
//!
//! # Timing
//!
//! An algorithm keeps the timing of the crate it comes from, and each method says which it is.
//! Finding a row by name or OID is variable time, on a public value.

#![deny(missing_docs)]
#![forbid(unsafe_code)]

pub mod agreement;
pub mod cipher;
mod default_algo;
mod default_algo_builder;
mod default_algo_context;
mod default_provider;
pub mod digest;
pub mod drbg;
mod error;
pub mod generate;
pub mod kdf;
pub mod kem;
pub mod mac;
/// The params of each factory: keys, key pairs and what the operations and generators are set to.
pub mod params;
pub mod pbe;
mod policy;
pub mod signer;
mod traits;
pub mod wrap;
pub mod xof;

pub use default_algo_builder::DefaultAlgoBuilder;
pub use default_algo_context::DefaultAlgoContext;
pub use error::{AlgoError, ErrorKind};
pub use policy::ListPolicy;
pub use traits::{Algo, AlgoBuilder, EntryBase, Params, Policy};
