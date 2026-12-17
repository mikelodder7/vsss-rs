use core::fmt::{self, Display, Formatter};
use ctutils::Choice;
use rand_core::CryptoRng;

use super::*;
use crate::*;

/// A share identifier represented as `u8`.
pub type IdentifierU8 = IdentifierPrimitive<u8, 1>;
/// A share value represented as `u8`.
pub type ValueU8 = IdentifierU8;
/// A share identifier represented as `u16`.
pub type IdentifierU16 = IdentifierPrimitive<u16, 2>;
/// A share value represented as `u16`.
pub type ValueU16 = IdentifierU16;
/// A share identifier represented as `u32`.
pub type IdentifierU32 = IdentifierPrimitive<u32, 4>;
/// A share value represented as `u32`.
pub type ValueU32 = IdentifierU32;
/// A share identifier represented as `u64`.
pub type IdentifierU64 = IdentifierPrimitive<u64, 8>;
/// A share value represented as `u64`.
pub type ValueU64 = IdentifierU64;
#[cfg(target_pointer_width = "64")]
/// A share identifier represented as `u128`.
pub type IdentifierU128 = IdentifierPrimitive<u128, 16>;
#[cfg(target_pointer_width = "64")]
/// A share value represented as `u128`.
pub type ValueU128 = IdentifierU128;
/// A share identifier represented as `usize`.
pub type IdentifierUsize = IdentifierPrimitive<usize, USIZE_BYTES>;
/// A share value represented as `usize`.
pub type ValueUsize = IdentifierUsize;
/// A share identifier represented as `i8`.
pub type IdentifierI8 = IdentifierPrimitive<i8, 1>;
/// A share value represented as `i8`.
pub type ValueI8 = IdentifierI8;
/// A share identifier represented as `i16`.
pub type IdentifierI16 = IdentifierPrimitive<i16, 2>;
/// A share value represented as `i16`.
pub type ValueI16 = IdentifierI16;
/// A share identifier represented as `i32`.
pub type IdentifierI32 = IdentifierPrimitive<i32, 4>;
/// A share value represented as `i32`.
pub type ValueI32 = IdentifierI32;
/// A share identifier represented as `i64`.
pub type IdentifierI64 = IdentifierPrimitive<i64, 8>;
/// A share value represented as `i64`.
pub type ValueI64 = IdentifierI64;
#[cfg(target_pointer_width = "64")]
/// A share identifier represented as `i128`.
pub type IdentifierI128 = IdentifierPrimitive<i128, 16>;
#[cfg(target_pointer_width = "64")]
/// A share value represented as `i128`.
pub type ValueI128 = IdentifierI128;
/// A share identifier represented as `isize`.
pub type IdentifierIsize = IdentifierPrimitive<isize, ISIZE_BYTES>;
/// A share value represented as `isize`.
pub type ValueIsize = IdentifierIsize;

/// A share identifier represented as a primitive integer.
///
/// With `serde`, it encodes as the plain integer in every format.
#[derive(Debug, Copy, Clone, Default, Eq, PartialEq, Ord, PartialOrd, Hash)]
#[repr(transparent)]
pub struct IdentifierPrimitive<P: Primitive<BYTES>, const BYTES: usize>(pub P);

impl_newtype_access!(impl[P: Primitive<BYTES>, const BYTES: usize] IdentifierPrimitive<P, BYTES> => P);

impl<P: Primitive<BYTES>, const BYTES: usize> Display for IdentifierPrimitive<P, BYTES> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        fmt_hex(&self.0.to_be_bytes(), f)
    }
}

#[cfg(feature = "zeroize")]
impl<P: Primitive<BYTES>, const BYTES: usize> zeroize::DefaultIsZeroes
    for IdentifierPrimitive<P, BYTES>
{
}

impl<P: Primitive<BYTES>, const BYTES: usize> ShareElement for IdentifierPrimitive<P, BYTES> {
    type Serialization = [u8; BYTES];
    type Inner = P;

    fn random(mut rng: impl CryptoRng) -> Self {
        let mut repr = [0u8; BYTES];
        rng.fill_bytes(&mut repr);
        Self(P::from_be_bytes(&repr))
    }

    fn zero() -> Self {
        Self(P::ZERO)
    }

    fn one() -> Self {
        Self(P::ONE)
    }

    fn is_zero(&self) -> Choice {
        Choice::from(self.0.is_zero() as u8)
    }

    fn serialize(&self) -> Self::Serialization {
        self.0.to_be_bytes()
    }

    fn deserialize(serialized: &Self::Serialization) -> VsssResult<Self> {
        Ok(Self(P::from_be_bytes(serialized)))
    }

    fn from_slice(slice: &[u8]) -> VsssResult<Self> {
        let repr: [u8; BYTES] = slice.try_into().map_err(|_| Error::InvalidShareElement)?;
        Ok(Self(P::from_be_bytes(&repr)))
    }

    #[cfg(any(feature = "alloc", feature = "std"))]
    fn to_vec(&self) -> Vec<u8> {
        self.serialize().to_vec()
    }
}

impl<P: Primitive<BYTES>, const BYTES: usize> ShareIdentifier for IdentifierPrimitive<P, BYTES> {
    fn inc(&mut self, increment: &Self) {
        self.0 = self.0.saturating_add(increment.0);
    }

    fn invert(&self) -> VsssResult<Self> {
        P::ONE
            .checked_div(&self.0)
            .map(Self)
            .ok_or(Error::InvalidShareElement)
    }
}

impl<P: Primitive<BYTES>, const BYTES: usize> IdentifierPrimitive<P, BYTES> {
    /// Returns the additive identity element.
    pub const ZERO: Self = Self(P::ZERO);
    /// Returns the multiplicative identity element.
    pub const ONE: Self = Self(P::ONE);
}

#[cfg(feature = "serde")]
impl<P: Primitive<BYTES> + serde::Serialize, const BYTES: usize> serde::Serialize
    for IdentifierPrimitive<P, BYTES>
{
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(s)
    }
}

#[cfg(feature = "serde")]
impl<'de, P: Primitive<BYTES> + serde::Deserialize<'de>, const BYTES: usize> serde::Deserialize<'de>
    for IdentifierPrimitive<P, BYTES>
{
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        P::deserialize(d).map(Self)
    }
}

#[cfg(test)]
mod tests {
    use super::{
        IdentifierI8, IdentifierI16, IdentifierI32, IdentifierI64, IdentifierIsize, IdentifierU8,
        IdentifierU16, IdentifierU32, IdentifierU64, IdentifierUsize,
    };
    #[cfg(target_pointer_width = "64")]
    use super::{IdentifierI128, IdentifierU128};
    use crate::element::assert_share_identifier_round_trip;
    use crate::{Error, ShareElement, ShareIdentifier};
    use std::string::ToString;

    #[test]
    fn primitive_identifier_share_element_methods_round_trip() {
        let identifier = IdentifierU16::from(0x1234);
        assert_share_identifier_round_trip(&identifier, &[0x12, 0x34]);
        assert_eq!(identifier.to_string(), "1234");
        assert_eq!(
            IdentifierU16::from_slice(&[0x12]),
            Err(Error::InvalidShareElement)
        );
        assert_eq!(IdentifierU16::ZERO, IdentifierU16::zero());
        assert_eq!(IdentifierU16::ONE, IdentifierU16::one());
    }

    #[test]
    fn primitive_identifier_reference_access_and_arithmetic_work() {
        let mut identifier = IdentifierU16::from(1);
        assert_eq!(*identifier, 1);
        assert_eq!(*identifier.as_ref(), 1);
        *identifier.as_mut() = 2;
        assert_eq!(*identifier, 2);

        identifier.inc(&IdentifierU16::from(u16::MAX));
        assert_eq!(*identifier, u16::MAX);
        assert_eq!(IdentifierU16::one().invert(), Ok(IdentifierU16::one()));
        assert_eq!(
            IdentifierU16::zero().invert(),
            Err(Error::InvalidShareElement)
        );
    }

    #[test]
    fn signed_primitive_identifiers_use_big_endian_display_and_saturating_increment() {
        let mut identifier = IdentifierI16::from(i16::MIN + 1);
        assert_eq!(IdentifierI16::from(-2).to_string(), "fffe");
        assert_eq!(IdentifierI16::from(-2).serialize(), [0xff, 0xfe]);
        identifier.inc(&IdentifierI16::from(-10));
        assert_eq!(*identifier, i16::MIN);
    }

    #[test]
    fn one_byte_identifiers_round_trip() {
        let identifier = IdentifierU8::from(0xab);
        assert_share_identifier_round_trip(&identifier, &[0xab]);
        assert_eq!(identifier.to_string(), "ab");
    }

    #[test]
    fn pointer_sized_identifiers_use_native_width_big_endian_bytes() {
        let unsigned = IdentifierUsize::from(0x0102);
        let mut expected = std::vec![0u8; size_of::<usize>()];
        let len = expected.len();
        expected[len - 2] = 0x01;
        expected[len - 1] = 0x02;
        assert_share_identifier_round_trip(&unsigned, &expected);
        assert_share_identifier_round_trip(
            &IdentifierIsize::from(-1),
            &std::vec![0xff; size_of::<isize>()],
        );
    }

    #[test]
    fn from_slice_rejects_every_wrong_length() {
        for len in [0usize, 1, 3, 4, 8] {
            let bytes = std::vec![0u8; len];
            assert_eq!(
                IdentifierU16::from_slice(&bytes),
                Err(Error::InvalidShareElement)
            );
        }
    }

    #[cfg(feature = "serde")]
    #[test]
    fn primitive_identifier_serde_round_trips_common_formats() {
        crate::tests::utils::assert_serde_round_trip(&IdentifierU16::from(0x1234));
    }

    #[cfg(feature = "serde")]
    #[test]
    fn primitive_identifier_serde_round_trips_aliases() {
        use crate::tests::utils::assert_serde_round_trip;
        assert_serde_round_trip(&IdentifierU8::from(1));
        assert_serde_round_trip(&IdentifierU32::from(2));
        assert_serde_round_trip(&IdentifierU64::from(3));
        assert_serde_round_trip(&IdentifierUsize::from(4));
        assert_serde_round_trip(&IdentifierI8::from(-1));
        assert_serde_round_trip(&IdentifierI16::from(-2));
        assert_serde_round_trip(&IdentifierI32::from(-3));
        assert_serde_round_trip(&IdentifierI64::from(-4));
        assert_serde_round_trip(&IdentifierIsize::from(-5));

        #[cfg(target_pointer_width = "64")]
        {
            assert_serde_round_trip(&IdentifierU128::from(6));
            assert_serde_round_trip(&IdentifierI128::from(-6));
        }
    }

    #[cfg(feature = "serde")]
    #[test]
    fn primitive_identifier_serde_encodes_as_the_plain_integer() {
        assert_eq!(
            serde_json::to_string(&IdentifierU16::from(0x1234)).unwrap(),
            "4660"
        );
        assert_eq!(
            serde_json::to_string(&IdentifierI8::from(-2)).unwrap(),
            "-2"
        );
        assert_eq!(
            serde_json::to_string(&IdentifierUsize::from(7)).unwrap(),
            serde_json::to_string(&7u64).unwrap()
        );
        assert_eq!(
            postcard::to_stdvec(&IdentifierU16::from(0x1234)).unwrap(),
            postcard::to_stdvec(&0x1234u16).unwrap()
        );
    }
}
