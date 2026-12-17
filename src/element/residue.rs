//! Compatibility names for the compile-time-modulus Montgomery residue
//! identifiers.
//!
//! `elliptic_curve::bigint` re-exports the same `crypto-bigint` crate this
//! crate depends on, so a residue built from `ConstMontyParams` is exactly
//! an [`IdentifierConstMontyResidue`]; these aliases keep the older names.
//! Construct values through [`IdentifierConstMontyResidue`].

use super::*;

/// A share identifier represented as a residue modulo a modulus known at compile time.
pub type IdentifierResidue<MOD, const LIMBS: usize> = IdentifierConstMontyResidue<MOD, LIMBS>;

/// A share value represented as a residue modulo a modulus known at compile time.
pub type ValueResidue<MOD, const LIMBS: usize> = IdentifierConstMontyResidue<MOD, LIMBS>;

#[cfg(test)]
mod tests {
    use super::IdentifierResidue;
    use crate::element::assert_share_identifier_round_trip;
    use crate::{Error, IdentifierConstMontyResidue, ShareElement, ShareIdentifier};
    use elliptic_curve::bigint::{U64, const_monty_params, modular::ConstMontyForm};
    use std::{
        collections::hash_map::DefaultHasher,
        hash::{Hash, Hasher},
        string::ToString,
    };

    const_monty_params!(TestResidueMod, U64, "000000000000000d");

    type TestResidue = IdentifierResidue<TestResidueMod, 1>;

    fn residue(value: u64) -> TestResidue {
        IdentifierConstMontyResidue(ConstMontyForm::<TestResidueMod, 1>::new(&U64::from(value)))
    }

    #[test]
    fn residue_alias_is_the_const_monty_identifier() {
        let via_alias: TestResidue = residue(3);
        let via_const: IdentifierConstMontyResidue<TestResidueMod, 1> = via_alias;
        assert_eq!(via_alias, via_const);
    }

    #[test]
    fn residue_identifier_share_element_methods_round_trip() {
        let identifier = residue(3);
        assert_share_identifier_round_trip(&identifier, &[0, 0, 0, 0, 0, 0, 0, 3]);
        assert_eq!(identifier.to_string(), "0000000000000003");
        assert_eq!(
            TestResidue::from_slice(&[1, 2]),
            Err(Error::InvalidShareElement)
        );
        assert_eq!(TestResidue::ZERO, TestResidue::zero());
        assert_eq!(TestResidue::ONE, TestResidue::one());
    }

    #[test]
    fn residue_identifier_ordering_hashing_conversion_and_arithmetic_work() {
        let two = residue(2);
        let three = residue(3);
        let six = residue(6);

        assert!(two < three);
        let mut hasher = DefaultHasher::new();
        two.hash(&mut hasher);
        assert_ne!(hasher.finish(), 0);
        assert_eq!(TestResidue::from(&two), two);
        assert_eq!(TestResidue::from(two.0), two);
        assert_eq!(TestResidue::from(&two.0), two);
        let inner: ConstMontyForm<TestResidueMod, 1> = two.into();
        assert_eq!(TestResidue::from(inner), residue(2));
        assert_eq!(residue(2) * &three, six);

        let mut incremented = residue(12);
        incremented.inc(&residue(1));
        assert_eq!(incremented, TestResidue::zero());
        assert_eq!(TestResidue::one().invert(), Ok(TestResidue::one()));
        assert_eq!(
            TestResidue::zero().invert(),
            Err(Error::InvalidShareElement)
        );
    }

    #[cfg(feature = "serde")]
    #[test]
    fn residue_identifier_serde_round_trips() {
        use crate::tests::utils::assert_serde_round_trip;
        assert_serde_round_trip(&residue(3));
        assert_serde_round_trip(&residue(12));
    }
}
