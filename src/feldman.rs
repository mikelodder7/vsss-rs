/*
    Copyright Michael Lodder. All Rights Reserved.
    SPDX-License-Identifier: Apache-2.0
*/
//! Feldman's verifiable secret sharing scheme.
//! See <https://www.cs.umd.edu/~gasarch/TOPICS/secretsharing/feldmanVSS.pdf>.
use crate::shamir::create_shares_from_polynomial;
use crate::*;
#[cfg(feature = "stream")]
use core::future::Future;
use rand_core::CryptoRng;

/// A secret sharing scheme that uses Feldman commitments as verifiers.
/// See [FeldmanVSS](https://www.cs.umd.edu/~gasarch/TOPICS/secretsharing/feldmanVSS.pdf).
pub trait Feldman<S, V>: Shamir<S>
where
    S: Share,
    V: ShareVerifier<S>,
{
    /// The verifier set
    type VerifierSet: FeldmanVerifierSet<S, V>;

    /// Create shares from a secret.
    /// `generator` is a share verifier for computing Feldman verifiers.
    /// If [`None`], the default generator is used.
    fn split_secret_with_verifier(
        threshold: usize,
        limit: usize,
        secret: &S::Value,
        generator: Option<V>,
        rng: impl CryptoRng,
    ) -> VsssResult<(Self::ShareSet, Self::VerifierSet)> {
        Self::split_secret_with_participant_generators_and_verifiers(
            threshold,
            limit,
            secret,
            generator,
            rng,
            &[ParticipantIdGenerator::<S::Identifier>::default()],
        )
    }

    /// Create shares from a secret and participant number generators.
    /// `generator` is a share verifier for computing Feldman verifiers.
    /// If [`None`], the default generator is used.
    fn split_secret_with_participant_generators_and_verifiers(
        threshold: usize,
        limit: usize,
        secret: &S::Value,
        generator: Option<V>,
        rng: impl CryptoRng,
        participant_generators: &[ParticipantIdGenerator<S::Identifier>],
    ) -> VsssResult<(Self::ShareSet, Self::VerifierSet)> {
        let participant_ids = ParticipantIdGeneratorCollection::from(participant_generators);
        Self::split_secret_with_participant_ids_iter_and_verifiers(
            threshold,
            limit,
            secret,
            generator,
            rng,
            participant_ids.iter(),
        )
    }

    /// Create shares from a secret and an iterator of participant identifiers.
    /// `generator` is a share verifier for computing Feldman verifiers.
    /// If [`None`], the default generator is used.
    fn split_secret_with_participant_ids_iter_and_verifiers(
        threshold: usize,
        limit: usize,
        secret: &S::Value,
        generator: Option<V>,
        rng: impl CryptoRng,
        participant_ids: impl IntoIterator<Item = S::Identifier>,
    ) -> VsssResult<(Self::ShareSet, Self::VerifierSet)> {
        check_params(threshold, limit)?;
        let generator = feldman_generator(generator)?;
        let polynomial =
            ZeroizingPolynomial::<S, Self::InnerPolynomial>::random(secret, rng, threshold)?;
        let verifier_set = create_feldman_verifier_set(&polynomial, threshold, generator);
        let shares = create_shares_from_polynomial(&polynomial, threshold, limit, participant_ids)?;
        Ok((shares, verifier_set))
    }

    /// Create shares from a secret and an asynchronous stream of participant identifiers.
    /// `generator` is a share verifier for computing Feldman verifiers.
    /// If [`None`], the default generator is used.
    ///
    /// Exactly `limit` identifiers are consumed. Returns
    /// [`Error::NotEnoughShareIdentifiers`] if the stream ends early.
    #[cfg(feature = "stream")]
    fn split_secret_with_participant_ids_stream_and_verifiers(
        threshold: usize,
        limit: usize,
        secret: &S::Value,
        generator: Option<V>,
        rng: impl CryptoRng,
        participant_ids: impl futures_core::Stream<Item = S::Identifier>,
    ) -> impl Future<Output = VsssResult<(Self::ShareSet, Self::VerifierSet)>> {
        async move {
            check_params(threshold, limit)?;
            let participant_ids =
                collect_stream_exact(limit, participant_ids, Error::NotEnoughShareIdentifiers)
                    .await?;
            Self::split_secret_with_participant_ids_iter_and_verifiers(
                threshold,
                limit,
                secret,
                generator,
                rng,
                participant_ids,
            )
        }
    }
}

/// The Feldman generator to commit with: `generator`, or the default one,
/// rejected when it is the identity.
pub(crate) fn feldman_generator<S, V>(generator: Option<V>) -> VsssResult<V>
where
    S: Share,
    V: ShareVerifier<S>,
{
    let generator = generator.unwrap_or_else(V::one);
    if generator.is_zero().into() {
        return Err(Error::InvalidGenerator(
            "Generator cannot be the identity element",
        ));
    }
    Ok(generator)
}

/// Commit to the first `threshold` coefficients of `polynomial` with
/// `generator`, writing `{g^p0, g^p1, ..., g^p(threshold-1)}` into `out`.
///
/// Coefficients are stored the crate's way: the constant term in the value,
/// every other coefficient in the identifier.
pub(crate) fn commit_coefficients<P, S, V>(
    polynomial: &P,
    threshold: usize,
    generator: V,
    out: &mut [V],
) where
    P: Polynomial<S>,
    S: Share,
    V: ShareVerifier<S>,
{
    let coefficients = polynomial.coefficients().iter().take(threshold);
    for (k, (commitment, coefficient)) in out.iter_mut().zip(coefficients).enumerate() {
        *commitment = if k == 0 {
            generator * coefficient.value()
        } else {
            generator * coefficient.identifier()
        };
    }
}

pub(crate) fn create_feldman_verifier_set<P, S, V, VS>(
    polynomial: &P,
    threshold: usize,
    generator: V,
) -> VS
where
    P: Polynomial<S>,
    S: Share,
    V: ShareVerifier<S>,
    VS: FeldmanVerifierSet<S, V>,
{
    let mut verifier_set = VS::empty_feldman_set_with_capacity(threshold, generator);
    commit_coefficients(
        polynomial,
        threshold,
        generator,
        verifier_set.verifiers_mut(),
    );
    verifier_set
}

#[cfg(any(feature = "alloc", feature = "std"))]
/// Create shares from a secret.
/// `generator` is the point to use for computing Feldman verifiers.
/// If [`None`], the default generator is used.
pub fn split_secret<S, V>(
    threshold: usize,
    limit: usize,
    secret: &S::Value,
    generator: Option<V>,
    rng: impl CryptoRng,
) -> VsssResult<(Vec<S>, Vec<V>)>
where
    S: Share,
    V: ShareVerifier<S>,
{
    StdVsss::split_secret_with_verifier(threshold, limit, secret, generator, rng)
}

#[cfg(any(feature = "alloc", feature = "std"))]
/// Create shares from a secret and participant number generators.
pub fn split_secret_with_participant_generators<S, V>(
    threshold: usize,
    limit: usize,
    secret: &S::Value,
    generator: Option<V>,
    rng: impl CryptoRng,
    participant_generators: &[ParticipantIdGenerator<S::Identifier>],
) -> VsssResult<(Vec<S>, Vec<V>)>
where
    S: Share,
    V: ShareVerifier<S>,
{
    StdVsss::split_secret_with_participant_generators_and_verifiers(
        threshold,
        limit,
        secret,
        generator,
        rng,
        participant_generators,
    )
}

#[cfg(any(feature = "alloc", feature = "std"))]
/// Create shares from a secret and an iterator of participant number generators.
pub fn split_secret_with_participant_generators_iter<'a, S, V>(
    threshold: usize,
    limit: usize,
    secret: &S::Value,
    generator: Option<V>,
    rng: impl CryptoRng,
    participant_generators: impl IntoIterator<Item = ParticipantIdGenerator<'a, S::Identifier>>,
) -> VsssResult<(Vec<S>, Vec<V>)>
where
    S: Share,
    S::Identifier: 'a,
    V: ShareVerifier<S>,
{
    let participant_generators: Vec<_> = participant_generators.into_iter().collect();
    split_secret_with_participant_generators(
        threshold,
        limit,
        secret,
        generator,
        rng,
        &participant_generators,
    )
}

#[cfg(any(feature = "alloc", feature = "std"))]
/// Create shares from a secret and an iterator of participant identifiers.
pub fn split_secret_with_participant_ids_iter<S, V>(
    threshold: usize,
    limit: usize,
    secret: &S::Value,
    generator: Option<V>,
    rng: impl CryptoRng,
    participant_ids: impl IntoIterator<Item = S::Identifier>,
) -> VsssResult<(Vec<S>, Vec<V>)>
where
    S: Share,
    V: ShareVerifier<S>,
{
    StdVsss::split_secret_with_participant_ids_iter_and_verifiers(
        threshold,
        limit,
        secret,
        generator,
        rng,
        participant_ids,
    )
}

#[cfg(feature = "stream")]
#[cfg_attr(docsrs, doc(cfg(feature = "stream")))]
/// Create shares from a secret and an asynchronous stream of participant identifiers.
///
/// Exactly `limit` identifiers are consumed. Returns
/// [`Error::NotEnoughShareIdentifiers`] if the stream ends early.
pub async fn split_secret_with_participant_ids_stream<S, V>(
    threshold: usize,
    limit: usize,
    secret: &S::Value,
    generator: Option<V>,
    rng: impl CryptoRng,
    participant_ids: impl futures_core::Stream<Item = S::Identifier>,
) -> VsssResult<(Vec<S>, Vec<V>)>
where
    S: Share,
    V: ShareVerifier<S>,
{
    StdVsss::split_secret_with_participant_ids_stream_and_verifiers(
        threshold,
        limit,
        secret,
        generator,
        rng,
        participant_ids,
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::{
        Feldman, split_secret, split_secret_with_participant_generators,
        split_secret_with_participant_generators_iter, split_secret_with_participant_ids_iter,
    };
    use crate::tests::utils::{TestShare, TestVerifier, id};
    use crate::{
        Error, FeldmanVerifierSet, GenericArrayVsss, HybridArrayVsss, ParticipantIdGenerator,
        ReadableShareSet, StdVsss,
    };
    use generic_array::typenum::{U2 as GenericU2, U3 as GenericU3};
    use hybrid_array::typenum::{U2 as HybridU2, U3 as HybridU3};
    use k256::Scalar;
    use rand::{SeedableRng, rngs::StdRng};
    use rstest::rstest;

    #[test]
    fn feldman_free_functions_verify_and_combine() {
        let mut rng = StdRng::from_seed([0x31u8; 32]);
        let secret = id(42);
        let generator = TestVerifier::generator();

        let (shares, verifiers) =
            split_secret::<TestShare, TestVerifier>(2, 3, &secret, Some(generator), &mut rng)
                .unwrap();
        assert_eq!(shares.combine(), Ok(secret));
        for share in &shares {
            verifiers.verify_share(share).unwrap();
        }

        let participant_generator = ParticipantIdGenerator::Sequential {
            start: id(10),
            increment: id(1),
            count: 3,
        };
        let (shares, verifiers) =
            split_secret_with_participant_generators::<TestShare, TestVerifier>(
                2,
                3,
                &secret,
                Some(generator),
                &mut rng,
                &[participant_generator],
            )
            .unwrap();
        assert_eq!(shares[0].identifier.0, Scalar::from(10u64));
        assert_eq!(shares.combine(), Ok(secret));
        verifiers.verify_share(&shares[0]).unwrap();

        let ids = [5u64, 6, 7].map(id);
        let (shares, verifiers) =
            split_secret_with_participant_ids_iter::<TestShare, TestVerifier>(
                2,
                3,
                &secret,
                Some(generator),
                &mut rng,
                ids,
            )
            .unwrap();
        assert_eq!(shares[0].identifier.0, Scalar::from(5u64));
        assert_eq!(shares.combine(), Ok(secret));
        verifiers.verify_share(&shares[0]).unwrap();
    }

    #[test]
    fn feldman_generic_hybrid_and_generator_iter_entrypoints_work() {
        let mut rng = StdRng::from_seed([0x33u8; 32]);
        let secret = id(42);
        let generator = TestVerifier::generator();

        let (generic_shares, generic_verifiers) =
            <GenericArrayVsss<TestShare, TestVerifier, GenericU2, GenericU3> as Feldman<
                TestShare,
                TestVerifier,
            >>::split_secret_with_verifier(2, 3, &secret, Some(generator), &mut rng)
            .unwrap();
        assert_eq!(generic_shares.combine(), Ok(secret));
        generic_verifiers.verify_share(&generic_shares[0]).unwrap();

        let (hybrid_shares, hybrid_verifiers) =
            <HybridArrayVsss<TestShare, TestVerifier, HybridU2, HybridU3> as Feldman<
                TestShare,
                TestVerifier,
            >>::split_secret_with_participant_ids_iter_and_verifiers(
                2,
                3,
                &secret,
                Some(generator),
                &mut rng,
                [1u64, 2, 3].map(id),
            )
            .unwrap();
        assert_eq!(hybrid_shares.combine(), Ok(secret));
        hybrid_verifiers.verify_share(&hybrid_shares[0]).unwrap();

        let participant_generator = ParticipantIdGenerator::Sequential {
            start: id(20),
            increment: id(1),
            count: 3,
        };
        let (shares, verifiers) =
            split_secret_with_participant_generators_iter::<TestShare, TestVerifier>(
                2,
                3,
                &secret,
                Some(generator),
                &mut rng,
                [participant_generator],
            )
            .unwrap();
        assert_eq!(shares[0].identifier.0, Scalar::from(20u64));
        assert_eq!(shares.combine(), Ok(secret));
        verifiers.verify_share(&shares[0]).unwrap();
    }

    #[rstest]
    #[case::identity_generator(
        2,
        3,
        Some(TestVerifier::identity()),
        3,
        Error::InvalidGenerator("Generator cannot be the identity element")
    )]
    #[case::too_few_ids(
        2,
        3,
        Some(TestVerifier::generator()),
        1,
        Error::NotEnoughShareIdentifiers
    )]
    #[case::threshold_below_two(
        1,
        3,
        Some(TestVerifier::generator()),
        3,
        Error::SharingMinThreshold
    )]
    #[case::limit_below_threshold(3, 2, None, 2, Error::SharingLimitLessThanThreshold)]
    fn feldman_split_reports_bad_inputs(
        #[case] threshold: usize,
        #[case] limit: usize,
        #[case] generator: Option<TestVerifier>,
        #[case] id_count: u64,
        #[case] expected: Error,
    ) {
        let mut rng = StdRng::from_seed([0x32u8; 32]);
        let secret = id(42);
        let ids = (1..=id_count).map(id);
        assert_eq!(
            <StdVsss<TestShare, TestVerifier> as Feldman<TestShare, TestVerifier>>::split_secret_with_participant_ids_iter_and_verifiers(
                threshold, limit, &secret, generator, &mut rng, ids
            ),
            Err(expected)
        );
    }

    #[test]
    fn feldman_free_functions_report_bad_inputs() {
        let mut rng = StdRng::from_seed([0x32u8; 32]);
        let secret = id(42);
        let identity = Error::InvalidGenerator("Generator cannot be the identity element");
        assert_eq!(
            split_secret::<TestShare, TestVerifier>(
                2,
                3,
                &secret,
                Some(TestVerifier::identity()),
                &mut rng
            ),
            Err(identity)
        );
        assert_eq!(
            split_secret_with_participant_generators_iter::<TestShare, TestVerifier>(
                2,
                3,
                &secret,
                Some(TestVerifier::identity()),
                &mut rng,
                [ParticipantIdGenerator::default()]
            ),
            Err(identity)
        );
    }

    #[cfg(feature = "stream")]
    #[test]
    fn feldman_stream_entrypoint_verifies_and_combines() {
        use crate::tests::utils::{TestStream, block_on};

        let mut rng = StdRng::from_seed([0x35u8; 32]);
        let secret = id(42);
        let ids = [5u64, 6, 7].map(id);
        let (shares, verifiers) = block_on(super::split_secret_with_participant_ids_stream::<
            TestShare,
            TestVerifier,
        >(
            2,
            3,
            &secret,
            Some(TestVerifier::generator()),
            &mut rng,
            TestStream::new(ids.into_iter()),
        ))
        .unwrap();

        assert_eq!(shares.combine(), Ok(secret));
        for share in &shares {
            verifiers.verify_share(share).unwrap();
        }
    }
}
