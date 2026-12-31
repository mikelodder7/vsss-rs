# Changelog

## 7.0.0 - 2026-11-23

- **Breaking:** removed unused public surface: `Saturating`, the `FixedArray` trait, `CtIsZero`/`CtIsNotZero`, `PrimitiveZeroize`, the eight `*FeldmanVerifierSet`/`*PedersenVerifierSet` wrapper newtypes (the raw containers implement the traits directly), the `ParticipantIdGeneratorType` alias, the error variants `SharingMaxRequest`, `InvalidShareConversion`, and `NotImplemented`, `IdentifierUint::{from_fixed_array, to_fixed_array}`, and `IdentifierBoxedUint::{zero_value, one_value}`.
- **Breaking:** `IdentifierResidue` and `ValueResidue` are now aliases of `IdentifierConstMontyResidue` and `ValueConstMontyResidue`; `IdentifierResidue::random` samples uniformly instead of reducing a full-width integer.
- **Breaking:** one naming scheme per scheme: the `*_with_ids*`, `*_with_participant_generator` (singular), and `shares_from_polynomial*` aliases in `shamir`, `feldman`, and `pedersen` are gone; use the `*_with_participant_ids_iter*` and `*_with_participant_generators*` forms. `StdVsssShamir` is gone; `Vec<S>` implements `Shamir` directly.
- **Breaking:** `PedersenResult` is a generic struct with public fields and getters instead of a trait; `StdPedersenResult`, `GenericArrayPedersenResult`, and `HybridArrayPedersenResult` are aliases of it, and `Pedersen` no longer has a `PedersenResult` associated type (see `PedersenResultOf`). `GenericArrayFeldmanVsss`/`HybridArrayFeldmanVsss` are renamed `GenericArrayVsss`/`HybridArrayVsss` and implement Shamir, Feldman, and Pedersen.
- **Breaking:** the async trait methods behind the `stream` feature return `impl Future` instead of being declared `async fn`; callers are unaffected.
- **Breaking:** human-readable serde formats (JSON, TOML, YAML) carry byte fields as hex strings for `HashCommitment`, `HashOpening`, the IBE `Ciphertext`, `PvssDeal`, `PvssOpening`, and `IdentifierBigUint`; binary formats carry raw bytes. The old integer-array form still deserializes. The Feldman marker types serialize as an empty struct.
- `Gf16` and `Gf256` are generated from one shared macro; `Gf16` gains `split_bytes`, `split_bytes_with_participant_generators`, and `combine_bytes` to match `Gf256`. Both split paths validate `threshold`/`limit` before counting identifiers.
- Library code no longer panics on bad input: a zero `IdentifierUint` inverse, a wide `IdentifierUint` converted to a prime field, a negative primitive identifier (which now embeds as the field negation), `Polynomial::fill` on empty storage, and `evaluate_in_place` with a zero threshold all return errors or well-defined values. A Pedersen split into a share set smaller than `limit` returns `InvalidSizeRequest` instead of truncating.
- A participant-id generator that fails to build now ends iteration permanently instead of resuming after one `None`.
- Added the `pi-la` feature: Π_LA hash-based verifiable secret sharing (Baghery, PKC 2025). It is post-quantum, needs no group, and works with any `digest::Digest` (SHA-2, SHA-3, BLAKE2, BLAKE3 via `traits-preview`). The only new dependency is `digest`.
- Added the `hash-commitment` feature: public `HashCommitment` and `HashOpening`, a length-prefixed, domain-separated hash commitment over any `digest::Digest` with constant-time verification. Π_LA and the lattice PVSS build their commitments on it.
- Added the `lattice-pvss` feature, **experimental and unaudited**: the post-quantum publicly verifiable secret sharing scheme of Kate, Mukherjee, Saleem, Sarkar, and Sinha (ePrint 2026/813, Sec. 5), built on an NTRU-lattice identity-based encryption (key generation, Klein/GPV extraction in Falcon's fast-Fourier form, encryption, decryption) with ~110-bit classical security (below 128). It is not constant-time and adds no dependencies.
- The lattice key generation's NTRUSolve runs on fixed-width `crypto-bigint` integers sized per recursion level, with a constant-time Bernstein–Yang base case and a public, fixed round-off iteration count; `num-bigint` is no longer used by the lattice modules.
- **Breaking:** `Error` has a new `Lattice(&'static str)` variant for lattice PVSS failures. Exhaustive matches on `Error` need a new arm.
- **Breaking:** crate-owned constant-time APIs use `ctutils` (re-exported as `vsss_rs::ctutils`) instead of `subtle`: `ShareElement::is_zero` returns `ctutils::Choice`, and `HashOpening` and `HashCommitment` implement `ctutils::CtEq` instead of `subtle::ConstantTimeEq`. `subtle` stays only at foreign-trait boundaries (`ff`, `group`) and is still re-exported. Lattice decryption now decides each key bit without branching on the secret.
- Lattice PVSS: the discrete Gaussian samplers are isochronous, following Howe–Prest–Ricosset–Rossi (the Falcon design). Key extraction's leaf sampler (`SamplerZ`, replacing `sample_z`) uses a fixed 128-bit reverse-CDT scan, a sign bit, and a fixed-point `exp` Bernoulli step whose timing is independent of the trapdoor and the center; key generation's `f, g` (`sample_poly`, now without a width argument) come from a fixed-table convolution sampler. Key generation rejects trapdoors whose sampling-tree widths leave `[σ_min, σ_max] = [2, 2.8]`. Lattice module docs now state the exact residual timing assumptions; lattice outputs for a given seed change.
- Share identifier validation checks for zero identifiers before duplicates, and finds duplicates in O(n log n) when an allocator is available. A set holding both a zero and a duplicated identifier now reports `SharingInvalidIdentifier`.
- Dependency minimums: `crypto-bigint` 0.7.12, `elliptic-curve` 0.14.3, `elliptic-curve-tools` 0.4, `hybrid-array` 0.4.16, `ctutils` 0.4.9. `hex` is no longer a runtime dependency.
- Fixed `Gf256::pow`, which used integer instead of field multiplication, and `Gf16::pow` for exponents of 16 or more. `ff::Field::sqrt_ratio` (and so `sqrt`) for `Gf256` and `Gf16` now returns correct square roots: every element of GF(2^n) is a square, with root `x^(2^(n-1))`.
- `Gf256` and `Gf16` division no longer panics: dividing by zero yields zero. Use `Field::invert` to detect a zero divisor.
- `Error` now derives `thiserror::Error`, so it implements `core::error::Error`. Display messages are unchanged.
- Split polynomials are now wiped on drop under the `zeroize` feature in every split path: Shamir, Feldman, Pedersen, GF(256), and GF(16) ([#26](https://github.com/mikelodder7/vsss-rs/issues/26), [#27](https://github.com/mikelodder7/vsss-rs/pull/27)).
- **Breaking:** under the `zeroize` feature, `Share` and `ShareElement` now require `zeroize::Zeroize` (via the new `ShareZeroize` marker trait). Custom share or element types must implement `Zeroize`.
- `IdentifierPrimeField<F>` and `ValueGroup<G>` now implement `DefaultIsZeroes` (and so `Zeroize`) for any `F`/`G`, not only when the inner type does.
- `IdentifierBigUint` and `IdentifierBoxedUint` now implement `Zeroize`. The `BigUint` wipe is best-effort because `num-bigint` has no zeroize support.
- Fixed `no_std` builds for targets without a standard library: `subtle` is now a dependency without its default features, and the `std` feature enables `subtle/std`. CI checks `thumbv7em-none-eabihf`.

## 6.0.0 - 2026-07-30

- Added iterator-based APIs alongside the existing slice-based methods for Shamir, Feldman, Pedersen, and share-set workflows.
- Added an optional `stream` feature for asynchronous participant-identifier splitting and exact-count share combination.
- Added shorter API aliases for common split, combine, polynomial, verifier, and share-set operations while keeping the older method names available.
- Added in-place helpers for polynomial evaluation and share combining to support lower-allocation `no_std` use cases.
- Added `BoxedUint` share element support when `bigint` and `alloc`/`std` are enabled.
- Split curve-backed APIs behind the `curve` and `curve-serde` features so GF(16)/GF(256)-only users can build with a much smaller normal dependency tree.
- Split random participant identifier generation behind `random-participant-ids`.
- Replaced the `num` meta-crate dependency with narrower `num-bigint` and `num-traits` dependencies.
- Updated CI coverage, documentation, and release checks for minimal feature combinations.
