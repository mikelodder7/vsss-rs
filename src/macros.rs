#[macro_export]
/// Implements all the VSSS traits for a fixed array and names the Pedersen
/// result alias `$pedersen_result`.
macro_rules! vsss_fixed_array_impl {
    ($name:ident, $pedersen_result:ident, $threshold:expr, $shares:expr) => {
        #[derive(Debug, Copy, Clone)]
        /// A VSSS implementation.
        pub struct $name<S: Share, V: ShareVerifier<S>>(core::marker::PhantomData<(S, V)>);

        impl<S: Share, V: ShareVerifier<S>> Shamir<S> for $name<S, V> {
            type InnerPolynomial = [S; $threshold];
            type ShareSet = [S; $shares];
        }

        impl<S: Share, V: ShareVerifier<S>> Feldman<S, V> for $name<S, V> {
            type VerifierSet = [V; $threshold + 1];
        }

        impl<S: Share, V: ShareVerifier<S>> Pedersen<S, V> for $name<S, V> {
            type FeldmanVerifierSet = [V; $threshold + 1];
            type PedersenVerifierSet = [V; $threshold + 2];
        }

        /// A Pedersen result for static arrays.
        pub type $pedersen_result<S, V> = $crate::PedersenResult<
            <S as $crate::Share>::Value,
            [S; $shares],
            [V; $threshold + 1],
            [V; $threshold + 2],
        >;
    };
}

/// Implements Shamir, Feldman, and Pedersen for a marker type whose sizes
/// are typenum unsigned integers stored in `$array` (bounded by `$len`).
macro_rules! vsss_typenum_array_impl {
    ($(#[$doc:meta])* $name:ident, $array:ident, $len:ident) => {
        $(#[$doc])*
        #[derive(Debug, Clone, Copy, Default)]
        #[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
        #[cfg_attr(feature = "serde", serde(bound = ""))]
        pub struct $name<S, V, THRESHOLD, SHARES>
        where
            S: Share,
            V: ShareVerifier<S>,
            SHARES: $len,
            THRESHOLD: $len
                + core::ops::Add<generic_array::typenum::B1>
                + core::ops::Add<generic_array::typenum::U2>,
            generic_array::typenum::Add1<THRESHOLD>: $len,
            $crate::pedersen::Add2<THRESHOLD>: $len,
        {
            #[cfg_attr(feature = "serde", serde(skip))]
            _marker: core::marker::PhantomData<(S, V, THRESHOLD, SHARES)>,
        }

        impl<S, V, THRESHOLD, SHARES> Shamir<S> for $name<S, V, THRESHOLD, SHARES>
        where
            S: Share,
            V: ShareVerifier<S>,
            SHARES: $len,
            THRESHOLD: $len
                + core::ops::Add<generic_array::typenum::B1>
                + core::ops::Add<generic_array::typenum::U2>,
            generic_array::typenum::Add1<THRESHOLD>: $len,
            $crate::pedersen::Add2<THRESHOLD>: $len,
        {
            type InnerPolynomial = $array<S, THRESHOLD>;
            type ShareSet = $array<S, SHARES>;
        }

        impl<S, V, THRESHOLD, SHARES> Feldman<S, V> for $name<S, V, THRESHOLD, SHARES>
        where
            S: Share,
            V: ShareVerifier<S>,
            SHARES: $len,
            THRESHOLD: $len
                + core::ops::Add<generic_array::typenum::B1>
                + core::ops::Add<generic_array::typenum::U2>,
            generic_array::typenum::Add1<THRESHOLD>: $len,
            $crate::pedersen::Add2<THRESHOLD>: $len,
        {
            type VerifierSet = $array<V, generic_array::typenum::Add1<THRESHOLD>>;
        }

        impl<S, V, THRESHOLD, SHARES> Pedersen<S, V> for $name<S, V, THRESHOLD, SHARES>
        where
            S: Share,
            V: ShareVerifier<S>,
            SHARES: $len,
            THRESHOLD: $len
                + core::ops::Add<generic_array::typenum::B1>
                + core::ops::Add<generic_array::typenum::U2>,
            generic_array::typenum::Add1<THRESHOLD>: $len,
            $crate::pedersen::Add2<THRESHOLD>: $len,
        {
            type FeldmanVerifierSet = $array<V, generic_array::typenum::Add1<THRESHOLD>>;
            type PedersenVerifierSet = $array<V, $crate::pedersen::Add2<THRESHOLD>>;
        }
    };
}

#[cfg(test)]
mod tests {
    use crate::pedersen::PedersenOptions;
    use crate::{
        Feldman, IdentifierPrimeField, Pedersen, PrimeFieldShare, ReadableShareSet, Shamir, Share,
        ShareVerifier, ValueGroup,
    };
    use k256::{ProjectivePoint, Scalar};
    use rand::{SeedableRng, rngs::StdRng};

    type TestShare = PrimeFieldShare<Scalar>;
    type TestVerifier = ValueGroup<ProjectivePoint>;

    vsss_fixed_array_impl!(FixedVsssForTest, FixedPedersenResultForTest, 2, 3);

    #[test]
    fn fixed_array_macro_generates_shamir_and_pedersen_result_impls() {
        let mut rng = StdRng::from_seed([0x61u8; 32]);
        let secret = IdentifierPrimeField(Scalar::from(77u64));
        let shares =
            FixedVsssForTest::<TestShare, TestVerifier>::split_secret(2, 3, &secret, &mut rng)
                .unwrap();
        assert_eq!(shares.combine(), Ok(secret));

        let blinder = IdentifierPrimeField(Scalar::from(12u64));
        let options = PedersenOptions {
            secret: &secret,
            blinder: Some(blinder),
            secret_generator: Some(TestVerifier::generator()),
            blinder_generator: Some(ValueGroup(ProjectivePoint::GENERATOR * Scalar::from(2u64))),
        };
        let result: FixedPedersenResultForTest<TestShare, TestVerifier> =
            FixedVsssForTest::<TestShare, TestVerifier>::split_secret_with_blind_verifiers(
                2, 3, &options, &mut rng,
            )
            .unwrap();

        assert_eq!(result.blinder(), &blinder);
        assert_eq!(result.secret_shares().combine(), Ok(secret));
        assert_eq!(result.blinder_shares().combine(), Ok(blinder));
        assert_eq!(result.feldman_verifier_set().len(), 3);
        assert_eq!(result.pedersen_verifier_set().len(), 4);
    }
}
