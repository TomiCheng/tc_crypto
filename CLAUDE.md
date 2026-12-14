# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Rules

- Comments and documentation are written in English only — doc comments,
  README, changelog, and inline comments alike.
- Never wire a README into rustdoc (`#![doc = include_str!("../README.md")]`).
  The README's badges and relative links do not survive rustdoc rendering.
  Crate documentation lives in `//!` and `///` comments; the README repeats what
  a reader on crates.io needs.
- No breaking changes. Public API work is additive: adding items, trait
  implementations, or default methods. If a change cannot be made additively,
  stop and raise it rather than altering an existing signature or behavior.
- Every crate README opens with the badge block: crates.io, docs.rs, CI,
  license, and rustc.
- Crate READMEs are short and written for crates.io: the badge block, a
  sentence or two on what the crate is, the "Types", "Traits" and "Features"
  lists, a usage example of ten lines or fewer, a short security note and the
  license. Behaviour belongs in the rustdoc, and validation and release
  commands in the root README.
- Crate READMEs use no Markdown tables; crates.io renders them badly. Traits,
  types and features are flat one-line bullets (`` `Item` — what it does. ``). Benchmark results
  and how to reproduce them live in the crate's `BENCHES.md`, which is in the
  `include` list, and the README links to it. `BENCHES.md` is read on GitHub,
  so its results may use tables.

The crate list and workspace-wide checks live in the root
[README.md](README.md); read it rather than restating it here. Every crate but
`tc_algo` is `no_std` and needs no allocator by default.

`tc_buffered_cipher` holds the `BufferedCipher` and `BufferedCipherInit`
contracts, the Rust form of Bouncy Castle's `IBufferedCipher`, its own
`CipherDirection` with `From` conversions to and from those of
`tc_block_cipher`, `tc_stream_cipher` and `tc_asym_cipher`, `BufferedError`,
and one adapter per family under Bouncy Castle's names: the block adapters over
`tc_block_modes`, the padded ones over `tc_block_padding`,
`BufferedStreamCipher` over `tc_stream_cipher`, `BufferedAeadBlockCipher` and
`BufferedAeadCipher` over `tc_aead_cipher`, and the asymmetric adapters over
`tc_asym_cipher`. It depends on those crates and `tc_zeroize` on every target,
and CI enforces that set with `cargo tree` on the `wasm32-unknown-unknown`,
`aarch64-unknown-none` and x86 targets. Its `alloc` feature is
default-off and adds `BufferedBlockCipher`, `PaddedBufferedBlockCipher` and
`BufferedAsymmetricBlockCipher`, which size their buffers from the mode or the
key at run time; the `Fixed` forms keep theirs inline. The stream, AEAD and
asymmetric support is deliberately not behind features: making it optional now
would break builds that disable default features. The default-off `ies`
feature, which implies `alloc`, holds Bouncy Castle's `IesEngine`: `IesEngine`
with XOR and `IesCipherEngine` over a `BufferedCipher`, with their params and
`IesError`, and `BufferedIesCipher`, which puts either engine behind
`BufferedCipher` and buffers the message until `do_final`. It adds `tc_agreement`, `tc_kdf`, `tc_macs` and `tc_constant_time`
to the dependencies, and only then. IES lives here rather than in a crate of
its own because the cipher engine needs `BufferedCipher` and a
`BufferedIesCipher` adapter needs the engine, which as two crates would depend
on each other.

The traits keep their error and parameter types generic and need no
allocator; type erasure for a name-based factory belongs to a crate built on
top, not here. Parameter types only carry values, and the wrapped cipher
validates them in `init`. The block, stream and asymmetric adapters report
`BufferedError`; the AEAD adapters keep their engine's error type so that a
failed tag check or a refused nonce reuse arrives unchanged, and `Display` on
`BufferedError` describes only its own layer, leaving the cipher's error to
`source`. The `Fixed` block adapters panic in `new` when `N` differs from the
mode's block size. An asymmetric cipher's block is known only once `init` has
the key, so `FixedBufferedAsymmetricBlockCipher` takes `N` as an upper bound
and fails `init` with `BufferTooSmall` instead; both asymmetric adapters wrap
the cipher's `init` error in `BufferedError` so they swap freely. Encrypting,
they buffer one byte more than the input block, as Bouncy Castle does for
callers who pad on their own over a raw cipher. Padded encryption follows a full final block with a block
of padding alone, whatever the scheme, as Bouncy Castle does.

Every adapter is constant time exactly when the cipher it wraps is; lengths
are public. Padded decryption reveals the padding length and validity, a
padding oracle, and its documentation says so and points to authenticated
encryption. `tests/documentation.rs` requires each declaration it scans to say
which, and matches the phrase within one line, so never wrap a line between
"constant" or "variable" and "time". Keep the timing contract of each item
stated in its doc comment. The block adapters wipe their buffers on reset and
on drop through `Zeroizing`, which keeps an outer `Drop` out of the way.

`tc_drbg` holds Bouncy Castle's SP 800-90A DRBGs, `HmacDrbg`, `HashDrbg`
and `CtrDrbg` (AES only), with their state inline and no allocator: the
entropy of one seeding is buffered up to 256 bytes, and seed material is fed
to the primitive in parts rather than concatenated. They implement
`rand_core::TryRng` with `DrbgError`, so the request limit and the reseed
limit are errors through `rand_core` too; a caller who wants a `CryptoRng`
wraps one in `UnwrapErr` and chooses the panic. They never reseed on their
own, since they hold no entropy source.

`tc_algo` holds the factories after Bouncy Castle C#'s
`Org.BouncyCastle.Security`: `DefaultAlgoBuilder` builds an `Algo`, whose
providers find a digest, cipher, MAC, signer or any other family by name or
OID and give it behind a trait object. It is the one crate that needs `std`:
the rows are type-erased behind `Box<dyn ...>` and `Arc`, curves are built
once in `OnceLock`, and the default random source is the operating system's,
through `rand` 0.10 with `sys_rng`. CI therefore keeps it off the
`wasm32-unknown-unknown` and `aarch64-unknown-none` checks. Each feature is
one `tc_*` crate, named without `tc_`, and none is on by default; a row built
of several crates, such as HMAC over SHA-256, needs each feature. The rows
only wire the crates underneath: they take the names, aliases and OIDs of
Bouncy Castle's `*Utilities` classes and add no checks of their own, so a
stricter rule belongs in the crate underneath. Its documentation is
`docs/*.md`, one page per family with a table of every row, included as
rustdoc by `#![cfg_attr(feature = ..., doc = include_str!(...))]` in the module
files, so the examples run as doctests; links between pages point at the
`main` branch on GitHub, since docs.rs cannot follow a relative `.md` link.
`tests/documentation.rs` scans every source file and requires each public
function and each method of a public trait to say constant or variable time.

`unsafe` code is forbidden at the crate root.

Rust 1.85 is guaranteed for every build, since every dependency is a `tc_*`
crate, `rand_core` 0.10, which `tc_drbg` takes, or `rand` 0.10 and
`getrandom`, which `tc_algo` takes, and these declare 1.85 as well; dev-dependencies are exempt. The MSRV job therefore runs `cargo check`
on 1.85 with and without `alloc`; tests run on stable. `.cargo/config.toml`
sets `incompatible-rust-versions = "allow"` so `Cargo.lock` tracks the latest
releases and stable CI tests what current toolchains resolve. Adding a
third-party dependency to a default build or a first-party feature hands the
1.85 guarantee to that crate; raise it before doing so.

A crate depends on a workspace sibling through `path` plus `version`, so the
workspace builds and tests against the local crate while the published package
requires the release. When a change needs a sibling API that is not released
yet, raise the `version` requirement to the release that adds it; that release
has to be published first.

## Conventions

Each crate ships its own `README.md`, `CHANGELOG.md`, `LICENSE-MIT`,
`LICENSE-APACHE`, and an explicit `include` list in `Cargo.toml`. Changelog
entries are written as `## <version> - Unreleased` and dated in a separate
commit at release, with `### Added` and `### Compatibility` sections.

Adding a crate to the workspace means five edits beyond the crate itself: the
`members` list, a `-p <crate>` on the single `cargo package --locked` step in
the CI `quality` job (the only place package archives are verified; packaging
the crates in one invocation checks each against its siblings' local sources
rather than their releases), a `cargo tree` check of its dependency set in the
CI `portable` job, a row in the root `README.md`, and
workspace inheritance for `edition`, `rust-version`, `license`, and
`repository`. A missing `rust-version` also leaves clippy suggesting APIs newer
than 1.85.

Documentation is part of the contract: crates use `#![deny(missing_docs)]`,
doctests carry the executable examples, and CI runs `cargo doc` with
`RUSTDOCFLAGS: -D warnings`, with and without `--all-features`. Doc links to
feature-gated items break the build without that feature, so name them in plain
code spans. An additive public API change belongs in the crate README's
contract lists — "Types", "Traits" and "Features" in
`tc_buffered_cipher/README.md` — and in the changelog, not only in the code.

Work happens on `feat/*` branches off `develop`; pull requests target `develop`,
which merges to `main`. Commit messages use an imperative subject and a wrapped
body that explains the reasoning, not a bullet list of the diff.

Note: the root `Cargo.toml` uses CRLF line endings while the rest of the tree
uses LF. Tools that rewrite whole files will flip it and produce a noisy diff.
