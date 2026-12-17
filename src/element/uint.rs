//! Share element and identifier implementations using `Uint<LIMBS>` from
//! `crypto-bigint`.
//!
use core::fmt::{self, Display, Formatter};
use crypto_bigint::{Encoding, NonZero, Random, Uint};
use ctutils::Choice;
use rand_core::CryptoRng;

use super::*;
use crate::*;

/// A share value represented as [`Uint<LIMBS>`].
pub type ValueUint<const LIMBS: usize> = IdentifierUint<LIMBS>;

/// A share identifier represented as a Big unsigned integer with
/// a fixed number of limbs.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[repr(transparent)]
pub struct IdentifierUint<const LIMBS: usize>(pub Uint<LIMBS>)
where
    Uint<LIMBS>: Encoding;

impl_newtype_access!(impl[const LIMBS: usize] IdentifierUint<LIMBS> => Uint<LIMBS> where Uint<LIMBS>: Encoding);
impl_newtype_into!(impl[const LIMBS: usize] IdentifierUint<LIMBS> => Uint<LIMBS> where Uint<LIMBS>: Encoding);

impl<const LIMBS: usize> Display for IdentifierUint<LIMBS>
where
    Uint<LIMBS>: Encoding,
{
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(f, "{:x}", self.0)
    }
}

#[cfg(feature = "zeroize")]
impl<const LIMBS: usize> zeroize::DefaultIsZeroes for IdentifierUint<LIMBS> where
    Uint<LIMBS>: Encoding + zeroize::DefaultIsZeroes
{
}

impl<const LIMBS: usize> ShareElement for IdentifierUint<LIMBS>
where
    Uint<LIMBS>: Encoding,
{
    type Serialization = <Uint<LIMBS> as Encoding>::Repr;
    type Inner = Uint<LIMBS>;

    fn random(mut rng: impl CryptoRng) -> Self {
        Self(Uint::<LIMBS>::random_from_rng(&mut rng))
    }

    fn zero() -> Self {
        Self(Uint::<LIMBS>::ZERO)
    }

    fn one() -> Self {
        Self(Uint::<LIMBS>::ONE)
    }

    fn is_zero(&self) -> Choice {
        self.0.is_zero()
    }

    fn serialize(&self) -> Self::Serialization {
        <Uint<LIMBS> as Encoding>::to_be_bytes(&self.0)
    }

    fn deserialize(serialized: &Self::Serialization) -> VsssResult<Self> {
        Ok(Self(<Uint<LIMBS> as Encoding>::from_be_bytes(
            serialized.clone(),
        )))
    }

    fn from_slice(vec: &[u8]) -> VsssResult<Self> {
        if vec.len() != Uint::<LIMBS>::BYTES {
            return Err(Error::InvalidShareElement);
        }
        Ok(Self(Uint::<LIMBS>::from_be_slice(vec)))
    }

    #[cfg(any(feature = "alloc", feature = "std"))]
    fn to_vec(&self) -> Vec<u8> {
        self.serialize().as_ref().to_vec()
    }
}

impl<const LIMBS: usize> ShareIdentifier for IdentifierUint<LIMBS>
where
    Uint<LIMBS>: Encoding,
{
    fn inc(&mut self, increment: &Self) {
        self.0 += increment.0;
    }

    fn invert(&self) -> VsssResult<Self> {
        let denominator = NonZero::new(self.0).ok_or(Error::InvalidShareElement)?;
        Ok(Self(Uint::<LIMBS>::ONE / denominator))
    }
}

impl<const LIMBS: usize> IdentifierUint<LIMBS>
where
    Uint<LIMBS>: Encoding,
{
    /// Identifier with the value 0.
    pub const ZERO: Self = Self(Uint::<LIMBS>::ZERO);
    /// Identifier with the value 1.
    pub const ONE: Self = Self(Uint::<LIMBS>::ONE);
}

#[cfg(test)]
mod tests {
    use super::IdentifierUint;
    use crate::element::assert_share_identifier_round_trip;
    use crate::{Error, ShareElement, ShareIdentifier};
    use crypto_bigint::Uint;
    use std::string::ToString;

    #[test]
    fn crypto_bigint_identifier_share_element_methods_round_trip() {
        let bytes = [0, 0, 0, 0, 0, 0, 0, 9];
        let identifier = IdentifierUint::<1>::from_slice(&bytes).unwrap();
        assert_share_identifier_round_trip(&identifier, &bytes);
        assert_eq!(identifier.to_string(), "0000000000000009");
        assert_eq!(
            IdentifierUint::<1>::from_slice(&[1, 2]),
            Err(Error::InvalidShareElement)
        );
        assert_eq!(IdentifierUint::<1>::ZERO, IdentifierUint::<1>::zero());
        assert_eq!(IdentifierUint::<1>::ONE, IdentifierUint::<1>::one());

        let inner: Uint<1> = identifier.into();
        assert_eq!(IdentifierUint::<1>::from(inner), identifier);
    }

    #[test]
    fn crypto_bigint_identifier_reference_access_and_arithmetic_work() {
        let mut identifier = IdentifierUint::<1>::one();
        assert_eq!(*identifier.as_ref(), Uint::<1>::ONE);
        *identifier.as_mut() = Uint::<1>::from_u64(2);
        assert_eq!(*identifier, Uint::<1>::from_u64(2));

        identifier.inc(&IdentifierUint::<1>::one());
        assert_eq!(*identifier, Uint::<1>::from_u64(3));
        assert_eq!(
            IdentifierUint::<1>::one().invert(),
            Ok(IdentifierUint::<1>::one())
        );
    }

    #[test]
    fn zero_identifier_inverse_is_an_error_not_a_panic() {
        assert_eq!(
            IdentifierUint::<4>::zero().invert(),
            Err(Error::InvalidShareElement)
        );
        let two = IdentifierUint::<4>(Uint::from_u64(2));
        assert!(two.invert().is_ok());
    }
}
