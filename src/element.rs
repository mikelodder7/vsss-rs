//! Share identifiers for secret sharing schemes.

/// Implements `Deref`, `DerefMut`, `AsRef`, `AsMut` and `From<Inner>` for a
/// single-field tuple newtype.
///
/// ```text
/// impl_newtype_access!(impl[const LIMBS: usize] IdentifierUint<LIMBS> => Uint<LIMBS>
///     where Uint<LIMBS>: Encoding);
/// ```
#[cfg(any(feature = "bigint", feature = "curve", feature = "primitive"))]
macro_rules! impl_newtype_access {
    (impl[$($generics:tt)*] $wrapper:ty => $inner:ty $(where $($bounds:tt)*)?) => {
        impl<$($generics)*> core::ops::Deref for $wrapper $(where $($bounds)*)? {
            type Target = $inner;

            fn deref(&self) -> &Self::Target {
                &self.0
            }
        }

        impl<$($generics)*> core::ops::DerefMut for $wrapper $(where $($bounds)*)? {
            fn deref_mut(&mut self) -> &mut Self::Target {
                &mut self.0
            }
        }

        impl<$($generics)*> AsRef<$inner> for $wrapper $(where $($bounds)*)? {
            fn as_ref(&self) -> &$inner {
                &self.0
            }
        }

        impl<$($generics)*> AsMut<$inner> for $wrapper $(where $($bounds)*)? {
            fn as_mut(&mut self) -> &mut $inner {
                &mut self.0
            }
        }

        impl<$($generics)*> From<$inner> for $wrapper $(where $($bounds)*)? {
            fn from(value: $inner) -> Self {
                Self(value)
            }
        }
    };
}

/// Implements `From<Wrapper> for Inner` for a newtype whose inner type is
/// concrete enough to satisfy the orphan rules.
#[cfg(feature = "bigint")]
macro_rules! impl_newtype_into {
    (impl[$($generics:tt)*] $wrapper:ty => $inner:ty $(where $($bounds:tt)*)?) => {
        impl<$($generics)*> From<$wrapper> for $inner $(where $($bounds)*)? {
            fn from(value: $wrapper) -> Self {
                value.0
            }
        }
    };
}

#[cfg(all(feature = "bigint", any(feature = "alloc", feature = "std")))]
mod biguint;
#[cfg(all(feature = "bigint", any(feature = "alloc", feature = "std")))]
pub mod boxed_uint;
#[cfg(feature = "curve")]
mod group_element;
#[cfg(feature = "bigint")]
mod monty_residue;
#[cfg(feature = "curve")]
mod prime_field;
#[cfg(feature = "primitive")]
mod primitive;
#[cfg(feature = "bigint")]
mod residue;
#[cfg(feature = "bigint")]
pub mod uint;

#[cfg(all(feature = "bigint", any(feature = "alloc", feature = "std")))]
pub use biguint::*;
#[cfg(all(feature = "bigint", any(feature = "alloc", feature = "std")))]
pub use boxed_uint::*;
#[cfg(feature = "curve")]
pub use group_element::*;
#[cfg(feature = "bigint")]
pub use monty_residue::*;
#[cfg(feature = "curve")]
pub use prime_field::*;
#[cfg(feature = "primitive")]
pub use primitive::*;
#[cfg(feature = "bigint")]
pub use residue::*;

use crate::*;

use core::{
    fmt::Debug,
    ops::{Add, AddAssign, Deref, DerefMut, Mul, MulAssign, Neg, Sub, SubAssign},
};
use ctutils::Choice;
use rand_core::CryptoRng;

/// Writes `bytes` as lowercase hex, the `Display` form shared by the share
/// element newtypes.
#[cfg(any(feature = "curve", feature = "primitive"))]
pub(crate) fn fmt_hex(bytes: &[u8], f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
    bytes.iter().try_for_each(|b| write!(f, "{b:02x}"))
}

/// Checks the `ShareElement` contract every identifier type shares:
/// `serialize`, `deserialize`, `from_slice` and `to_vec` agree on `bytes`,
/// `default` is `zero`, and only `zero` reports `is_zero`.
#[cfg(test)]
pub(crate) fn assert_share_identifier_round_trip<T: ShareIdentifier>(value: &T, bytes: &[u8]) {
    let serialized = value.serialize();
    assert_eq!(serialized.as_ref(), bytes);
    assert_eq!(T::deserialize(&serialized).as_ref(), Ok(value));
    assert_eq!(T::from_slice(bytes).as_ref(), Ok(value));
    assert_eq!(value.to_vec(), bytes);
    assert_eq!(T::default(), T::zero());
    assert_eq!(T::zero().is_zero().to_u8(), 1);
    assert_eq!(T::one().is_zero().to_u8(), 0);
}

/// A value used to represent a share element for secret shares.
/// A share element can either be the share identifier or the share value.
pub trait ShareElement:
    Sized
    + Clone
    + Default
    + Debug
    + Eq
    + PartialEq
    + Deref<Target = Self::Inner>
    + DerefMut<Target = Self::Inner>
    + AsRef<Self::Inner>
    + AsMut<Self::Inner>
    + From<Self::Inner>
    + ShareZeroize
{
    /// The serialized form of the share element.
    type Serialization: AsRef<[u8]> + AsMut<[u8]> + 'static;
    /// The inner type of the share element.
    type Inner: ShareElementInner;

    /// Generate a random share element.
    fn random(rng: impl CryptoRng) -> Self;
    /// Defines an additive identity element for the share identifier.
    fn zero() -> Self;
    /// Defines a multiplicative identity element for the share identifier.
    fn one() -> Self;
    /// Check if the share identifier is zero.
    fn is_zero(&self) -> Choice;
    /// Serialize the share identifier.
    fn serialize(&self) -> Self::Serialization;
    /// Deserialize the share identifier.
    fn deserialize(serialized: &Self::Serialization) -> VsssResult<Self>;
    /// Attempt to convert the byte sequence to a share element.
    fn from_slice(slice: &[u8]) -> VsssResult<Self>;
    #[cfg(any(feature = "alloc", feature = "std"))]
    /// Serialize the share identifier to a byte vector.
    fn to_vec(&self) -> Vec<u8>;
}

/// A share identifier for secret sharing schemes.
pub trait ShareIdentifier: ShareElement<Inner: ShareIdentifierInner> {
    /// Add to the identifier by the increment value.
    fn inc(&mut self, increment: &Self);

    /// Invert the share identifier.
    fn invert(&self) -> VsssResult<Self>;

    /// Draw a polynomial coefficient uniformly at random over the
    /// entire field, *including zero*.
    ///
    /// This exists because `ShareElement::random` is overloaded for
    /// small-field identifiers (GF(256), GF(16)) to return only
    /// non-zero values — non-zero is required for x-coordinates
    /// (f(0) = secret) but biases polynomial coefficients away from
    /// zero, which is exploitable in re-sharing scenarios.
    ///
    /// The default implementation delegates to `ShareElement::random`,
    /// which for prime fields is already uniform over the whole field.
    /// Small fields where `random` is constrained to non-zero must
    /// override this to return a uniform sample over the full field.
    fn random_coefficient(rng: impl CryptoRng) -> Self {
        <Self as ShareElement>::random(rng)
    }
}

/// Objects that represent the ability to verify Shamir shares.
pub trait ShareVerifier<S: Share>:
    ShareElement
    + Copy
    + Add<Output = Self>
    + Sub<Output = Self>
    + AddAssign
    + SubAssign
    + Neg<Output = Self>
    + Mul<S::Identifier, Output = Self>
    + Mul<S::Value, Output = Self>
    + MulAssign<S::Identifier>
    + MulAssign<S::Value>
    + for<'a> Mul<&'a S::Identifier, Output = Self>
    + for<'a> Mul<&'a S::Value, Output = Self>
    + for<'a> MulAssign<&'a S::Identifier>
    + for<'a> MulAssign<&'a S::Value>
{
}

impl<
    S: Share,
    SV: ShareElement
        + Copy
        + Add<Output = Self>
        + Sub<Output = Self>
        + AddAssign
        + SubAssign
        + Neg<Output = Self>
        + Mul<S::Identifier, Output = Self>
        + Mul<S::Value, Output = Self>
        + MulAssign<S::Identifier>
        + MulAssign<S::Value>
        + for<'a> Mul<&'a S::Identifier, Output = Self>
        + for<'a> Mul<&'a S::Value, Output = Self>
        + for<'a> MulAssign<&'a S::Identifier>
        + for<'a> MulAssign<&'a S::Value>,
> ShareVerifier<S> for SV
{
}

/// A share element inner type for secret sharing schemes.
pub trait ShareElementInner:
    Sized
    + Debug
    + Eq
    + PartialEq
    + Clone
    + Default
    + 'static
    + Add<Output = Self>
    + Sub<Output = Self>
    + AddAssign
    + SubAssign
    + for<'a> Add<&'a Self, Output = Self>
    + for<'a> Sub<&'a Self, Output = Self>
    + for<'a> AddAssign<&'a Self>
    + for<'a> SubAssign<&'a Self>
{
}

impl<
    I: Sized
        + Debug
        + Eq
        + PartialEq
        + Clone
        + Default
        + 'static
        + Add<Output = Self>
        + Sub<Output = Self>
        + AddAssign
        + SubAssign
        + for<'a> Add<&'a Self, Output = Self>
        + for<'a> Sub<&'a Self, Output = Self>
        + for<'a> AddAssign<&'a Self>
        + for<'a> SubAssign<&'a Self>,
> ShareElementInner for I
{
}

/// A share identifier inner type for secret sharing schemes.
pub trait ShareIdentifierInner:
    ShareElementInner
    + Mul<Output = Self>
    + MulAssign
    + for<'a> Mul<&'a Self, Output = Self>
    + for<'a> MulAssign<&'a Self>
{
}

impl<
    E: ShareElementInner
        + Mul<Output = Self>
        + MulAssign
        + for<'a> Mul<&'a Self, Output = Self>
        + for<'a> MulAssign<&'a Self>,
> ShareIdentifierInner for E
{
}
