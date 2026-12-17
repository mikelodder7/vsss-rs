//! Share element and identifier implementations using `BoxedUint` from
//! `crypto-bigint`.

use core::{
    fmt::{self, Display, Formatter},
    hash::{Hash, Hasher},
    ops::{Deref, DerefMut},
};

use crypto_bigint::{BoxedUint, Limb, NonZero, RandomBits, Resize};
use ctutils::Choice;
use rand_core::CryptoRng;

use super::*;
use crate::*;

/// A share value represented as [`BoxedUint`].
pub type ValueBoxedUint<const BITS: u32> = IdentifierBoxedUint<BITS>;

/// A share identifier represented as a heap-allocated unsigned integer with
/// a fixed bit precision.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[repr(transparent)]
pub struct IdentifierBoxedUint<const BITS: u32>(pub BoxedUint);

impl<const BITS: u32> IdentifierBoxedUint<BITS> {
    /// Encoded byte length: the precision rounded up to whole limbs.
    const BYTES: usize = (BITS as usize).div_ceil(Limb::BITS as usize) * Limb::BYTES;
}

impl<const BITS: u32> Default for IdentifierBoxedUint<BITS> {
    fn default() -> Self {
        Self::zero()
    }
}

#[cfg(feature = "zeroize")]
impl<const BITS: u32> zeroize::Zeroize for IdentifierBoxedUint<BITS> {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl<const BITS: u32> Display for IdentifierBoxedUint<BITS> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(f, "{:x}", self.0)
    }
}

impl<const BITS: u32> Hash for IdentifierBoxedUint<BITS> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.0.to_be_bytes().hash(state);
    }
}

impl<const BITS: u32> Deref for IdentifierBoxedUint<BITS> {
    type Target = BoxedUint;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl<const BITS: u32> DerefMut for IdentifierBoxedUint<BITS> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl<const BITS: u32> AsRef<BoxedUint> for IdentifierBoxedUint<BITS> {
    fn as_ref(&self) -> &BoxedUint {
        &self.0
    }
}

impl<const BITS: u32> AsMut<BoxedUint> for IdentifierBoxedUint<BITS> {
    fn as_mut(&mut self) -> &mut BoxedUint {
        &mut self.0
    }
}

impl<const BITS: u32> From<BoxedUint> for IdentifierBoxedUint<BITS> {
    /// Resizes the value to the identifier's precision.
    fn from(value: BoxedUint) -> Self {
        Self(value.resize_unchecked(BITS))
    }
}

impl_newtype_into!(impl[const BITS: u32] IdentifierBoxedUint<BITS> => BoxedUint);

impl<const BITS: u32> ShareElement for IdentifierBoxedUint<BITS> {
    type Serialization = Vec<u8>;
    type Inner = BoxedUint;

    fn random(mut rng: impl CryptoRng) -> Self {
        Self(BoxedUint::random_bits_with_precision(&mut rng, BITS, BITS))
    }

    fn zero() -> Self {
        Self(BoxedUint::zero_with_precision(BITS))
    }

    fn one() -> Self {
        Self(BoxedUint::one_with_precision(BITS))
    }

    fn is_zero(&self) -> Choice {
        self.0.is_zero()
    }

    fn serialize(&self) -> Self::Serialization {
        self.0.to_be_bytes().into()
    }

    fn deserialize(serialized: &Self::Serialization) -> VsssResult<Self> {
        Self::from_slice(serialized)
    }

    fn from_slice(slice: &[u8]) -> VsssResult<Self> {
        if slice.len() != Self::BYTES {
            return Err(Error::InvalidShareElement);
        }
        BoxedUint::from_be_slice(slice, BITS)
            .map(Self)
            .map_err(|_| Error::InvalidShareElement)
    }

    #[cfg(any(feature = "alloc", feature = "std"))]
    fn to_vec(&self) -> Vec<u8> {
        self.serialize()
    }
}

impl<const BITS: u32> ShareIdentifier for IdentifierBoxedUint<BITS> {
    fn inc(&mut self, increment: &Self) {
        self.0 += &increment.0;
    }

    fn invert(&self) -> VsssResult<Self> {
        let denominator = NonZero::new(self.0.clone()).ok_or(Error::InvalidShareElement)?;
        Ok(Self(BoxedUint::one_with_precision(BITS) / denominator))
    }
}

#[cfg(test)]
mod tests {
    use super::IdentifierBoxedUint;
    use crate::element::assert_share_identifier_round_trip;
    use crate::{Error, ShareElement, ShareIdentifier};
    use crypto_bigint::{BoxedUint, Resize};
    use std::string::ToString;

    type Identifier = IdentifierBoxedUint<128>;

    /// The encoded length rule, for comparison against `BoxedUint` itself.
    fn bits_to_bytes(bits: u32) -> usize {
        (bits as usize).div_ceil(crypto_bigint::Limb::BITS as usize) * crypto_bigint::Limb::BYTES
    }

    #[test]
    fn boxed_uint_identifier_share_element_methods_round_trip() {
        let bytes = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9];
        let identifier = Identifier::from_slice(&bytes).unwrap();
        assert_share_identifier_round_trip(&identifier, &bytes);
        assert_eq!(identifier.to_string(), "00000000000000000000000000000009");
        assert_eq!(
            Identifier::from_slice(&[1, 2]),
            Err(Error::InvalidShareElement)
        );

        let inner: BoxedUint = identifier.clone().into();
        assert_eq!(Identifier::from(inner), identifier);
    }

    #[test]
    fn encoded_length_matches_the_limb_rounded_precision() {
        assert_eq!(Identifier::BYTES, 16);
        assert_eq!(IdentifierBoxedUint::<1>::BYTES, 8);
        assert_eq!(IdentifierBoxedUint::<65>::BYTES, 16);
        assert_eq!(
            IdentifierBoxedUint::<65>::zero().serialize().len(),
            IdentifierBoxedUint::<65>::BYTES
        );
        assert_eq!(
            IdentifierBoxedUint::<65>::from_slice(&[0u8; 9]),
            Err(Error::InvalidShareElement)
        );
        for bits in [1u32, 64, 65, 128, 256, 1000] {
            assert_eq!(
                bits_to_bytes(bits),
                (BoxedUint::zero_with_precision(bits).bits_precision() / 8) as usize
            );
        }
    }

    #[test]
    fn boxed_uint_identifier_reference_access_and_arithmetic_work() {
        let mut identifier = Identifier::one();
        assert_eq!(*identifier.as_ref(), BoxedUint::one_with_precision(128));
        *identifier.as_mut() = BoxedUint::from(2u8).resize(128);
        assert_eq!(*identifier, BoxedUint::from(2u8).resize(128));

        identifier.inc(&Identifier::one());
        assert_eq!(*identifier, BoxedUint::from(3u8).resize(128));
        assert_eq!(Identifier::one().invert(), Ok(Identifier::one()));
        assert_eq!(Identifier::zero().invert(), Err(Error::InvalidShareElement));
    }

    #[cfg(feature = "zeroize")]
    #[test]
    fn zeroize_clears_boxed_uint_identifier() {
        use zeroize::Zeroize;
        let mut identifier = Identifier::from_slice(&[0xFF; 16]).unwrap();
        identifier.zeroize();
        assert_eq!(identifier, Identifier::zero());
    }

    #[cfg(feature = "serde")]
    #[test]
    fn boxed_uint_identifier_serde_round_trips() {
        use crate::tests::utils::assert_serde_round_trip;
        assert_serde_round_trip(&Identifier::one());
        assert_serde_round_trip(&Identifier::from_slice(&[0xab; 16]).unwrap());
    }
}
