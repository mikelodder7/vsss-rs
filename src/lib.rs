/*
    Copyright Michael Lodder. All Rights Reserved.
    SPDX-License-Identifier: Apache-2.0
*/
//! Verifiable secret sharing schemes are used to split secrets into
//! multiple shares and distribute them among different entities while
//! providing the ability to verify that the shares are correct and belong
//! to a specific set. This crate includes Shamir's secret sharing
//! scheme, which does not support verification but serves as a
//! building block for the other schemes.
//!
//! This crate supports Feldman and Pedersen verifiable secret sharing
//! schemes.
//!
//! Feldman and Pedersen are similar in many ways. It's hard to describe when to use
//! one over the other. Indeed, both are used in
//! [GennaroDKG](https://link.springer.com/article/10.1007/s00145-006-0347-3).
//!
//! Feldman reveals the public value of the verifier, whereas Pedersen hides it.
//!
//! Feldman and Pedersen are different from Shamir when splitting the secret.
//! Combining shares back into the original secret is identical across all methods
//! and is available for each scheme for convenience.
//!
//! This crate is `no_std` compatible and uses const generics to specify sizes.
//!
//! Most applications need no more than 255 shares. That said, this crate does not
//! impose that limit: any number can be requested because identifiers can be any size.
//!
//! Shares are represented as [`ShareElement`]s. A share element can use any
//! suitable representation, but finite fields and groups are the most common,
//! depending on the use case. In the simplest case, the share identifier is the
//! x-coordinate, and the actual share value is the y-coordinate.
//! However, anything can be used as the identifier as long as it implements the
//! [`ShareIdentifier`] trait.
//!
//! Feldman and Pedersen use the [`ShareVerifier`] trait to verify shares.
//!
//! To split a P-256 secret using Shamir:
//!
//! ```
//! #[cfg(any(feature = "alloc", feature = "std"))]
//! {
//! use vsss_rs::{*, shamir};
//! use elliptic_curve::{Generate, ff::PrimeField};
//! use p256::{NonZeroScalar, Scalar, SecretKey};
//! use rand::{rngs::StdRng, SeedableRng};
//!
//! type P256Share = DefaultShare<IdentifierPrimeField<Scalar>, IdentifierPrimeField<Scalar>>;
//!
//! let mut osrng = StdRng::from_seed([1u8; 32]);
//! let sk = SecretKey::generate_from_rng(&mut osrng);
//! let nzs = sk.to_nonzero_scalar();
//! let shared_secret = IdentifierPrimeField(*nzs.as_ref());
//! let res = shamir::split_secret::<P256Share>(2, 3, &shared_secret, &mut osrng);
//! assert!(res.is_ok());
//! let shares = res.unwrap();
//! let res = shares.combine();
//! assert!(res.is_ok());
//! let scalar = res.unwrap();
//! let nzs_dup =  NonZeroScalar::from_repr(scalar.0.to_repr()).unwrap();
//! let sk_dup = SecretKey::from(nzs_dup);
//! assert_eq!(sk_dup.to_bytes(), sk.to_bytes());
//! }
//! ```
//!
//! To split a K-256 secret using Shamir:
//!
//! ```
//! #[cfg(any(feature = "alloc", feature = "std"))]
//! {
//! use vsss_rs::{*, shamir};
//! use elliptic_curve::{Generate, ff::PrimeField};
//! use k256::{NonZeroScalar, Scalar, ProjectivePoint, SecretKey};
//! use rand::{rngs::StdRng, SeedableRng};
//!
//! type K256Share = DefaultShare<IdentifierPrimeField<Scalar>, IdentifierPrimeField<Scalar>>;
//!
//! let mut osrng = StdRng::from_seed([2u8; 32]);
//! let sk = SecretKey::generate_from_rng(&mut osrng);
//! let secret = IdentifierPrimeField(*sk.to_nonzero_scalar());
//! let res = shamir::split_secret::<K256Share>(2, 3, &secret, &mut osrng);
//! assert!(res.is_ok());
//! let shares = res.unwrap();
//! let res = shares.combine();
//! assert!(res.is_ok());
//! let scalar = res.unwrap();
//! let nzs_dup = NonZeroScalar::from_repr(scalar.0.to_repr()).unwrap();
//! let sk_dup = SecretKey::from(nzs_dup);
//! assert_eq!(sk_dup.to_bytes(), sk.to_bytes());
//! }
//! ```
//!
//! Feldman and Pedersen return extra information for verification using their respective verifiers.
//!
//! ```
//! #[cfg(any(feature = "alloc", feature = "std"))]
//! {
//! use vsss_rs::{*, feldman};
//! use k256::{ProjectivePoint, Scalar};
//! use elliptic_curve::ff::Field;
//! use rand::{rngs::StdRng, SeedableRng};
//!
//! type K256Share = DefaultShare<IdentifierPrimeField<Scalar>, IdentifierPrimeField<Scalar>>;
//! type K256ShareVerifier = ShareVerifierGroup<ProjectivePoint>;
//!
//! let mut rng = StdRng::from_seed([3u8; 32]);
//! let secret = IdentifierPrimeField(Scalar::random(&mut rng));
//! let res = feldman::split_secret::<K256Share, K256ShareVerifier>(2, 3, &secret, None, &mut rng);
//! assert!(res.is_ok());
//! let (shares, verifier) = res.unwrap();
//! for s in &shares {
//!     assert!(verifier.verify_share(s).is_ok());
//! }
//! let res = shares.combine();
//! assert!(res.is_ok());
//! let secret_1 = res.unwrap();
//! assert_eq!(secret, secret_1);
//! }
//! ```
//!
//! Curve25519-dalek 5.0.0 implements the native `ff` and `group` traits, so its scalar
//! and group types can be used with Shamir, Feldman, and Pedersen.
//!
//! Here is an example using Ed25519 and X25519:
//!
//! ```
//! #[cfg(any(feature = "alloc", feature = "std"))]
//! {
//! use curve25519_dalek::scalar::Scalar;
//! use rand::{RngExt, SeedableRng, rngs::StdRng};
//! use ed25519_dalek::SigningKey;
//! use vsss_rs::*;
//! use x25519_dalek::StaticSecret;
//!
//! type Ed25519Share = DefaultShare<IdentifierPrimeField<Scalar>, IdentifierPrimeField<Scalar>>;
//!
//! let mut osrng = StdRng::from_seed([4u8; 32]);
//! let sc = Scalar::hash_from_bytes::<sha2::Sha512>(&osrng.random::<[u8; 32]>());
//! let sk1 = StaticSecret::from(sc.to_bytes());
//! let ske1 = SigningKey::from_bytes(&sc.to_bytes());
//! let secret = IdentifierPrimeField(sc);
//! let res = shamir::split_secret::<Ed25519Share>(2, 3, &secret, &mut osrng);
//! assert!(res.is_ok());
//! let shares = res.unwrap();
//! let res = shares.combine();
//! assert!(res.is_ok());
//! let scalar = res.unwrap();
//! assert_eq!(scalar.0, sc);
//! let sk2 = StaticSecret::from(scalar.0.to_bytes());
//! let ske2 = SigningKey::from_bytes(&scalar.0.to_bytes());
//! assert_eq!(sk2.to_bytes(), sk1.to_bytes());
//! assert_eq!(ske1.to_bytes(), ske2.to_bytes());
//! }
//! ```
#![deny(
    missing_docs,
    unused_import_braces,
    unused_qualifications,
    unused_parens,
    unused_lifetimes,
    unconditional_recursion,
    unused_extern_crates,
    trivial_casts,
    trivial_numeric_casts
)]
#![no_std]
#![cfg_attr(docsrs, feature(doc_cfg))]

#[cfg(all(feature = "alloc", not(feature = "std")))]
#[macro_use]
extern crate alloc;

#[cfg(feature = "std")]
#[macro_use]
extern crate std;

#[cfg(all(feature = "alloc", not(feature = "std")))]
use alloc::vec::Vec;
use core::fmt::Debug;
use generic_array::{ArrayLength, GenericArray};
use hybrid_array::{Array, ArraySize};
#[cfg(feature = "std")]
use std::vec::Vec;

/// Macros for creating VSSS implementations
#[macro_use]
pub mod macros;
#[macro_use]
mod binary_field;
#[cfg(test)]
pub(crate) mod tests;

mod element;
mod error;
pub mod feldman;
mod gf16;
mod gf256;
#[cfg(feature = "hash-commitment")]
pub mod hash_commitment;
#[cfg(feature = "lattice-pvss")]
pub mod lattice;
mod numbering;
pub mod pedersen;
#[cfg(feature = "pi-la")]
pub mod pi_la;
mod polynomial;
#[cfg(feature = "primitive")]
mod primitive;
#[cfg(feature = "lattice-pvss")]
mod secret;
#[cfg(all(
    feature = "serde",
    feature = "alloc",
    any(feature = "bigint", feature = "hash-commitment")
))]
mod serde_hex;
mod set;
pub mod shamir;
mod share;
mod util;

use shamir::check_params;

pub use element::*;
pub use error::*;
pub use feldman::Feldman;
pub use gf16::*;
pub use gf256::*;
#[cfg(feature = "hash-commitment")]
pub use hash_commitment::{HASH_OPENING_BYTES, HashCommitment, HashOpening};
pub use numbering::*;
pub use pedersen::{Pedersen, PedersenResult, PedersenResultOf};
pub use polynomial::*;
#[cfg(feature = "primitive")]
pub use primitive::*;
pub use set::*;
pub use shamir::Shamir;
pub use share::*;
#[cfg(feature = "stream")]
pub(crate) use util::collect_stream_exact;

#[cfg(any(feature = "alloc", feature = "std"))]
pub use pedersen::StdPedersenResult;

#[cfg(feature = "curve")]
pub use elliptic_curve;
#[cfg(feature = "curve")]
use elliptic_curve::Group;

pub use ctutils;
pub use subtle;

#[cfg(feature = "primitive")]
pub(crate) const USIZE_BYTES: usize = size_of::<usize>();
#[cfg(feature = "primitive")]
pub(crate) const ISIZE_BYTES: usize = size_of::<isize>();

/// A share whose identifier and value are elements of the same prime field.
#[cfg(feature = "curve")]
pub type PrimeFieldShare<F> = DefaultShare<IdentifierPrimeField<F>, ValuePrimeField<F>>;

/// A share whose identifier is a group scalar and whose value is a group element.
#[cfg(feature = "curve")]
pub type GroupShare<G> = DefaultShare<IdentifierPrimeField<<G as Group>::Scalar>, ValueGroup<G>>;

#[cfg(any(feature = "alloc", feature = "std"))]
/// Standard Shamir secret sharing scheme.
pub type StdShamir<S> = Vec<S>;

#[cfg(any(feature = "alloc", feature = "std"))]
/// Standard Feldman verifiable secret sharing scheme.
pub type StdFeldman<S, V> = StdVsss<S, V>;

#[cfg(any(feature = "alloc", feature = "std"))]
/// Standard Pedersen verifiable secret sharing scheme.
pub type StdPedersen<S, V> = StdVsss<S, V>;

#[cfg(any(feature = "alloc", feature = "std"))]
/// Standard verifiable secret sharing scheme.
pub struct StdVsss<S, V>
where
    S: Share,
    V: ShareVerifier<S>,
{
    _marker: core::marker::PhantomData<(S, V)>,
}

#[cfg(any(feature = "alloc", feature = "std"))]
impl<S, V> Shamir<S> for StdVsss<S, V>
where
    S: Share,
    V: ShareVerifier<S>,
{
    type InnerPolynomial = Vec<S>;
    type ShareSet = Vec<S>;
}

#[cfg(any(feature = "alloc", feature = "std"))]
impl<S, V> Feldman<S, V> for StdVsss<S, V>
where
    S: Share,
    V: ShareVerifier<S>,
{
    type VerifierSet = Vec<V>;
}

#[cfg(any(feature = "alloc", feature = "std"))]
impl<S, V> Pedersen<S, V> for StdVsss<S, V>
where
    S: Share,
    V: ShareVerifier<S>,
{
    type FeldmanVerifierSet = Vec<V>;
    type PedersenVerifierSet = Vec<V>;
}

vsss_typenum_array_impl!(
    /// A verifiable secret sharing scheme whose sizes are fixed at compile
    /// time and stored in [`GenericArray`]:
    /// `THRESHOLD` coefficients and `SHARES` shares.
    GenericArrayVsss,
    GenericArray,
    ArrayLength
);

vsss_typenum_array_impl!(
    /// A verifiable secret sharing scheme whose sizes are fixed at compile
    /// time and stored in [`Array`]: `THRESHOLD`
    /// coefficients and `SHARES` shares.
    HybridArrayVsss,
    Array,
    ArraySize
);

#[cfg(all(test, feature = "serde"))]
mod marker_serde_tests {
    use super::{GenericArrayVsss, HybridArrayVsss};
    use crate::tests::utils::{TestShare, TestVerifier, assert_serde_round_trip_by};
    use generic_array::typenum::{U2 as GenericU2, U3 as GenericU3};
    use hybrid_array::typenum::{U2 as HybridU2, U3 as HybridU3};

    #[test]
    fn vsss_markers_serde_round_trip() {
        // The markers carry no data and no `PartialEq`; decoding without
        // error in every format is the whole contract. The skipped marker
        // field keeps TOML, which has no unit type, working.
        assert_serde_round_trip_by(
            &GenericArrayVsss::<TestShare, TestVerifier, GenericU2, GenericU3>::default(),
            |_, _| {},
        );
        assert_serde_round_trip_by(
            &HybridArrayVsss::<TestShare, TestVerifier, HybridU2, HybridU3>::default(),
            |_, _| {},
        );
    }
}
