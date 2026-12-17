#[cfg(feature = "bigint")]
use super::uint;
use crate::*;
use core::{
    fmt::{self, Display, Formatter},
    ops::{Add, AddAssign, Mul, MulAssign, Neg, Sub, SubAssign},
};
#[cfg(feature = "bigint")]
use crypto_bigint::{Encoding, Uint, modular::ConstMontyParams};
use ctutils::Choice;
#[cfg(feature = "bigint")]
use elliptic_curve::ops::Reduce;
use elliptic_curve::{Group, group::GroupEncoding};
use rand_core::CryptoRng;

/// A share verifier group element.
pub type ShareVerifierGroup<G> = ValueGroup<G>;

/// A share element represented as a group element.
#[derive(Debug, Copy, Clone, Default, Eq, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[repr(transparent)]
pub struct ValueGroup<G: Group + GroupEncoding + Default>(
    #[cfg_attr(feature = "curve-serde", serde(with = "elliptic_curve_tools::group"))] pub G,
);

impl_newtype_access!(impl[G: Group + GroupEncoding + Default] ValueGroup<G> => G);

impl<G: Group + GroupEncoding + Default> Display for ValueGroup<G> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        fmt_hex(self.0.to_bytes().as_ref(), f)
    }
}

impl<G: Group + GroupEncoding + Default> Add for ValueGroup<G> {
    type Output = Self;

    fn add(self, rhs: Self) -> Self::Output {
        Self(self.0 + rhs.0)
    }
}

impl<G: Group + GroupEncoding + Default> AddAssign for ValueGroup<G> {
    fn add_assign(&mut self, rhs: Self) {
        self.0 += rhs.0;
    }
}

impl<G: Group + GroupEncoding + Default> Sub for ValueGroup<G> {
    type Output = Self;

    fn sub(self, rhs: Self) -> Self::Output {
        Self(self.0 - rhs.0)
    }
}

impl<G: Group + GroupEncoding + Default> SubAssign for ValueGroup<G> {
    fn sub_assign(&mut self, rhs: Self) {
        self.0 -= rhs.0;
    }
}

impl<G: Group + GroupEncoding + Default> Neg for ValueGroup<G> {
    type Output = Self;

    fn neg(self) -> Self::Output {
        Self(-self.0)
    }
}

impl<G: Group + GroupEncoding + Default> ShareElement for ValueGroup<G> {
    type Serialization = G::Repr;

    type Inner = G;

    fn random(mut rng: impl CryptoRng) -> Self {
        Self(G::random(&mut rng))
    }
    fn zero() -> Self {
        Self(<G as Group>::identity())
    }

    fn one() -> Self {
        Self(<G as Group>::generator())
    }

    fn is_zero(&self) -> Choice {
        G::is_identity(self).into()
    }

    fn serialize(&self) -> Self::Serialization {
        self.to_bytes()
    }

    fn deserialize(serialized: &Self::Serialization) -> VsssResult<Self> {
        Option::from(G::from_bytes(serialized))
            .map(Self)
            .ok_or(Error::InvalidShareElement)
    }

    fn from_slice(vec: &[u8]) -> VsssResult<Self> {
        let mut repr = G::Repr::default();
        if vec.len() != repr.as_ref().len() {
            return Err(Error::InvalidShareElement);
        }
        repr.as_mut().copy_from_slice(vec);
        Option::from(G::from_bytes(&repr))
            .map(Self)
            .ok_or(Error::InvalidShareElement)
    }

    #[cfg(any(feature = "alloc", feature = "std"))]
    fn to_vec(&self) -> Vec<u8> {
        self.to_bytes().as_ref().to_vec()
    }
}

impl<G: Group + GroupEncoding + Default> From<&IdentifierPrimeField<G::Scalar>> for ValueGroup<G> {
    fn from(id: &IdentifierPrimeField<G::Scalar>) -> Self {
        Self(G::generator() * id.0)
    }
}

/// Implements `Mul` and `MulAssign` (by value and by reference, on
/// `ValueGroup<G>` and `&ValueGroup<G>`) for an identifier type that converts
/// into `IdentifierPrimeField<G::Scalar>` by reference.
macro_rules! impl_group_scalar_mul {
    ($(#[$meta:meta])* impl[$($generics:tt)*] $rhs:ty $(where $($bounds:tt)*)?) => {
        $(#[$meta])*
        impl<G: Group + GroupEncoding + Default, $($generics)*> Mul<$rhs> for ValueGroup<G>
        $(where $($bounds)*)?
        {
            type Output = Self;

            fn mul(self, rhs: $rhs) -> Self::Output {
                self * &rhs
            }
        }

        $(#[$meta])*
        impl<G: Group + GroupEncoding + Default, $($generics)*> Mul<&$rhs> for ValueGroup<G>
        $(where $($bounds)*)?
        {
            type Output = Self;

            fn mul(self, rhs: &$rhs) -> Self::Output {
                Self(self.0 * IdentifierPrimeField::<G::Scalar>::from(rhs).0)
            }
        }

        $(#[$meta])*
        impl<G: Group + GroupEncoding + Default, $($generics)*> Mul<$rhs> for &ValueGroup<G>
        $(where $($bounds)*)?
        {
            type Output = ValueGroup<G>;

            fn mul(self, rhs: $rhs) -> Self::Output {
                *self * &rhs
            }
        }

        $(#[$meta])*
        impl<G: Group + GroupEncoding + Default, $($generics)*> Mul<&$rhs> for &ValueGroup<G>
        $(where $($bounds)*)?
        {
            type Output = ValueGroup<G>;

            fn mul(self, rhs: &$rhs) -> Self::Output {
                *self * rhs
            }
        }

        $(#[$meta])*
        impl<G: Group + GroupEncoding + Default, $($generics)*> MulAssign<$rhs> for ValueGroup<G>
        $(where $($bounds)*)?
        {
            fn mul_assign(&mut self, rhs: $rhs) {
                *self *= &rhs;
            }
        }

        $(#[$meta])*
        impl<G: Group + GroupEncoding + Default, $($generics)*> MulAssign<&$rhs> for ValueGroup<G>
        $(where $($bounds)*)?
        {
            fn mul_assign(&mut self, rhs: &$rhs) {
                self.0 *= IdentifierPrimeField::<G::Scalar>::from(rhs).0;
            }
        }
    };
}

impl_group_scalar_mul!(impl[] IdentifierPrimeField<G::Scalar>);
impl_group_scalar_mul!(
    #[cfg(feature = "primitive")]
    impl[P: Primitive<BYTES>, const BYTES: usize] IdentifierPrimitive<P, BYTES>
);
impl_group_scalar_mul!(
    #[cfg(feature = "bigint")]
    impl[const LIMBS: usize] uint::IdentifierUint<LIMBS>
        where Uint<LIMBS>: Encoding, G::Scalar: Reduce<Uint<LIMBS>>
);
impl_group_scalar_mul!(
    #[cfg(feature = "bigint")]
    impl[MOD: ConstMontyParams<LIMBS>, const LIMBS: usize] IdentifierConstMontyResidue<MOD, LIMBS>
        where Uint<LIMBS>: Encoding, G::Scalar: Reduce<Uint<LIMBS>>
);

#[cfg(feature = "zeroize")]
impl<G: Group + GroupEncoding + Default> zeroize::DefaultIsZeroes for ValueGroup<G> {}

impl<G: Group + GroupEncoding + Default> ValueGroup<G> {
    /// Create the additive identity element.
    pub fn identity() -> Self {
        Self(G::identity())
    }

    /// Create the multiplicative identity element.
    pub fn generator() -> Self {
        Self(G::generator())
    }
}

#[cfg(test)]
mod tests {
    use super::ValueGroup;
    use crate::{
        Error, IdentifierConstMontyResidue, IdentifierPrimeField, IdentifierPrimitive,
        IdentifierResidue, ShareElement,
    };
    use crypto_bigint::{U256 as CryptoU256, const_monty_params};
    use elliptic_curve::bigint::{U256 as EcU256, const_monty_params as ec_const_monty_params};
    use k256::{ProjectivePoint, Scalar};
    use std::{format, string::ToString};

    ec_const_monty_params!(
        EcResidueMod,
        EcU256,
        "fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f"
    );
    const_monty_params!(
        CryptoResidueMod,
        CryptoU256,
        "fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f"
    );

    fn generator() -> ValueGroup<ProjectivePoint> {
        ValueGroup(ProjectivePoint::GENERATOR)
    }

    /// Checks every `Mul`/`MulAssign` form (by value and by reference, on the
    /// value and on a reference) against `expected = generator * rhs`.
    macro_rules! assert_scalar_mul_forms {
        ($rhs:expr, $expected:expr, $squared:expr) => {{
            let rhs = $rhs;
            let generator = generator();
            assert_eq!(generator * rhs, $expected);
            assert_eq!(generator * &rhs, $expected);
            assert_eq!(&generator * rhs, $expected);
            assert_eq!(&generator * &rhs, $expected);

            let mut assigned = generator;
            assigned *= rhs;
            assert_eq!(assigned, $expected);
            assigned *= &rhs;
            assert_eq!(assigned, $squared);
        }};
    }

    fn scaled(scalar: u64) -> ValueGroup<ProjectivePoint> {
        ValueGroup(ProjectivePoint::GENERATOR * Scalar::from(scalar))
    }

    #[test]
    fn group_share_element_methods_round_trip() {
        let point = generator();
        let serialized = point.serialize();
        let serialized_bytes: &[u8] = serialized.as_ref();

        assert_eq!(point.to_string(), hex::encode(serialized_bytes));
        assert_eq!(format!("{point}"), hex::encode(serialized_bytes));
        assert_eq!(
            ValueGroup::<ProjectivePoint>::deserialize(&serialized),
            Ok(point)
        );
        assert_eq!(
            ValueGroup::<ProjectivePoint>::from_slice(serialized_bytes),
            Ok(point)
        );
        assert_eq!(point.to_vec(), serialized_bytes);
        assert_eq!(
            ValueGroup::<ProjectivePoint>::from_slice(&[1, 2]),
            Err(Error::InvalidShareElement)
        );
        assert_eq!(ValueGroup::<ProjectivePoint>::zero().is_zero().to_u8(), 1);
        assert_eq!(ValueGroup::<ProjectivePoint>::one().is_zero().to_u8(), 0);
        assert_eq!(ValueGroup::<ProjectivePoint>::one(), point);
        assert_eq!(
            ValueGroup::<ProjectivePoint>::identity(),
            ValueGroup::zero()
        );
        assert_eq!(ValueGroup::<ProjectivePoint>::generator(), point);
    }

    #[test]
    fn group_reference_access_add_sub_neg_and_prime_field_scalars_work() {
        let generator = generator();
        let two = IdentifierPrimeField(Scalar::from(2u64));
        let three = IdentifierPrimeField(Scalar::from(3u64));
        let twice = ValueGroup(ProjectivePoint::GENERATOR * Scalar::from(2u64));
        let thrice = ValueGroup(ProjectivePoint::GENERATOR * Scalar::from(3u64));

        assert_eq!(*generator.as_ref(), ProjectivePoint::GENERATOR);
        let mut mutable = ValueGroup(ProjectivePoint::IDENTITY);
        *mutable.as_mut() = ProjectivePoint::GENERATOR;
        assert_eq!(mutable, generator);
        assert_eq!(ValueGroup::from(ProjectivePoint::GENERATOR), generator);
        assert_eq!(generator + twice, thrice);
        assert_eq!(thrice - generator, twice);
        assert_eq!(-generator + generator, ValueGroup::identity());
        assert_scalar_mul_forms!(two, twice, scaled(4));
        assert_scalar_mul_forms!(three, thrice, scaled(9));

        mutable += generator;
        mutable -= generator;
        assert_eq!(mutable, generator);
        assert_eq!(ValueGroup::<ProjectivePoint>::from(&three), thrice);
    }

    #[test]
    fn group_multiplies_with_supported_identifier_wrappers() {
        assert_scalar_mul_forms!(IdentifierPrimitive::<u16, 2>(4), scaled(4), scaled(16));

        let crypto_uint = crate::element::uint::IdentifierUint::<4>::from_slice(
            CryptoU256::from(6u64).to_be_bytes().as_ref(),
        )
        .unwrap();
        assert_scalar_mul_forms!(crypto_uint, scaled(6), scaled(36));

        let residue = IdentifierResidue::<EcResidueMod, 4>::from_slice(
            EcU256::from(7u64).to_be_bytes().as_ref(),
        )
        .unwrap();
        assert_scalar_mul_forms!(residue, scaled(7), scaled(49));

        let const_monty = IdentifierConstMontyResidue::<CryptoResidueMod, 4>::from_slice(
            CryptoU256::from(8u64).to_be_bytes().as_ref(),
        )
        .unwrap();
        assert_scalar_mul_forms!(const_monty, scaled(8), scaled(64));
    }

    #[cfg(feature = "zeroize")]
    #[test]
    fn zeroize_sets_value_group_to_identity() {
        use zeroize::Zeroize;
        let mut value = ValueGroup(ProjectivePoint::GENERATOR);
        value.zeroize();
        assert_eq!(value, ValueGroup(ProjectivePoint::IDENTITY));
    }

    #[cfg(feature = "serde")]
    #[test]
    fn group_element_serde_round_trips() {
        use crate::tests::utils::assert_serde_round_trip;
        assert_serde_round_trip(&generator());
        assert_serde_round_trip(&ValueGroup(ProjectivePoint::IDENTITY));
    }
}
