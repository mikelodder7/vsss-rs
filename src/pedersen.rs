/*
    Copyright Michael Lodder. All Rights Reserved.
    SPDX-License-Identifier: Apache-2.0
*/
//! Pedersen's verifiable secret sharing scheme.
//! See <https://www.cs.cornell.edu/courses/cs754/2001fa/129.PDF>.
//!
//! Pedersen returns both Pedersen verifiers and Feldman verifiers because both
//! may be needed for other protocols, such as Gennaro's DKG. Otherwise,
//! the Feldman verifiers may be discarded.
use crate::feldman::{commit_coefficients, create_feldman_verifier_set};
use crate::shamir::create_shares_from_polynomial;
use crate::*;
#[cfg(feature = "stream")]
use core::future::Future;
use core::ops::Add;
use generic_array::{
    GenericArray,
    typenum::{Add1, U2},
};
use hybrid_array::Array;
use rand_core::CryptoRng;

/// Options for Pedersen secret sharing
#[derive(Debug)]
pub struct PedersenOptions<'a, S: Share, V: ShareVerifier<S>> {
    /// The secret to split
    pub secret: &'a S::Value,
    /// The blinding factor. If [`None`], a random value is generated.
    pub blinder: Option<S::Value>,
    /// The generator to use for share verifiers. If [`None`], the default
    /// generator is used.
    pub secret_generator: Option<V>,
    /// The generator to use for blinder verifiers. If [`None`], a random
    /// generator is used.
    pub blinder_generator: Option<V>,
}

/// The [`PedersenResult`] that the [`Pedersen`] scheme `P` produces.
pub type PedersenResultOf<S, V, P> = PedersenResult<
    <S as Share>::Value,
    <P as Shamir<S>>::ShareSet,
    <P as Pedersen<S, V>>::FeldmanVerifierSet,
    <P as Pedersen<S, V>>::PedersenVerifierSet,
>;

/// The Feldman commitments `{g^p_i}` of the secret polynomial and the
/// Pedersen commitments `{g^p_i + h^b_i}` of it and the blinder polynomial.
fn pedersen_verifier_sets<P, S, V, FS, PS>(
    secret_polynomial: &P,
    blinder_polynomial: &P,
    threshold: usize,
    g: V,
    h: V,
) -> (FS, PS)
where
    P: Polynomial<S>,
    S: Share,
    V: ShareVerifier<S>,
    FS: FeldmanVerifierSet<S, V>,
    PS: PedersenVerifierSet<S, V>,
{
    let feldman_verifier_set: FS = create_feldman_verifier_set(secret_polynomial, threshold, g);
    let mut pedersen_verifier_set = PS::empty_pedersen_set_with_capacity(threshold, g, h);
    let pedersen_verifiers = pedersen_verifier_set.blind_verifiers_mut();
    commit_coefficients(blinder_polynomial, threshold, h, pedersen_verifiers);
    for (pedersen, feldman) in pedersen_verifiers
        .iter_mut()
        .zip(feldman_verifier_set.verifiers())
    {
        *pedersen += *feldman;
    }
    (feldman_verifier_set, pedersen_verifier_set)
}

/// A secret sharing scheme that uses Pedersen commitments as verifiers.
/// See [PedersenVSS](https://www.cs.cornell.edu/courses/cs754/2001fa/129.PDF).
pub trait Pedersen<S, V>: Shamir<S>
where
    S: Share,
    V: ShareVerifier<S>,
{
    /// The Feldman verifier set
    type FeldmanVerifierSet: FeldmanVerifierSet<S, V>;
    /// The Pedersen verifier set
    type PedersenVerifierSet: PedersenVerifierSet<S, V>;

    /// Create shares from a secret and options.
    ///
    /// Returns the blinder, the secret and blinder shares, and both verifier sets.
    fn split_secret_with_blind_verifiers(
        threshold: usize,
        limit: usize,
        options: &PedersenOptions<S, V>,
        rng: impl CryptoRng,
    ) -> VsssResult<PedersenResultOf<S, V, Self>> {
        Self::split_secret_with_participant_generators_and_blind_verifiers(
            threshold,
            limit,
            options,
            rng,
            &[ParticipantIdGenerator::<S::Identifier>::default()],
        )
    }

    /// Create shares from a secret, participant number generators, and options.
    fn split_secret_with_participant_generators_and_blind_verifiers(
        threshold: usize,
        limit: usize,
        options: &PedersenOptions<S, V>,
        rng: impl CryptoRng,
        participant_generators: &[ParticipantIdGenerator<S::Identifier>],
    ) -> VsssResult<PedersenResultOf<S, V, Self>> {
        let participant_ids = ParticipantIdGeneratorCollection::from(participant_generators);
        Self::split_secret_with_participant_ids_iter_and_blind_verifiers(
            threshold,
            limit,
            options,
            rng,
            participant_ids.iter(),
        )
    }

    /// Create shares from a secret, participant identifier iterator, and options.
    ///
    /// Returns [`Error::InvalidSizeRequest`] when the share set cannot hold
    /// `limit` shares.
    fn split_secret_with_participant_ids_iter_and_blind_verifiers(
        threshold: usize,
        limit: usize,
        options: &PedersenOptions<S, V>,
        mut rng: impl CryptoRng,
        participant_ids: impl IntoIterator<Item = S::Identifier>,
    ) -> VsssResult<PedersenResultOf<S, V, Self>> {
        check_params(threshold, limit)?;
        let (g, h) = pedersen_generators(options, &mut rng)?;
        let blinder = options
            .blinder
            .clone()
            .unwrap_or_else(|| S::Value::random(&mut rng));

        let secret_polynomial = ZeroizingPolynomial::<S, Self::InnerPolynomial>::random(
            options.secret,
            &mut rng,
            threshold,
        )?;
        let blinder_polynomial =
            ZeroizingPolynomial::<S, Self::InnerPolynomial>::random(&blinder, &mut rng, threshold)?;

        let (feldman_verifier_set, pedersen_verifier_set) =
            pedersen_verifier_sets::<_, S, V, Self::FeldmanVerifierSet, Self::PedersenVerifierSet>(
                &secret_polynomial,
                &blinder_polynomial,
                threshold,
                g,
                h,
            );

        let secret_shares: Self::ShareSet =
            create_shares_from_polynomial(&secret_polynomial, threshold, limit, participant_ids)?;
        let blinder_shares = create_shares_from_polynomial(
            &blinder_polynomial,
            threshold,
            limit,
            secret_shares
                .as_ref()
                .iter()
                .map(|s| s.identifier().clone()),
        )?;
        Ok(PedersenResult {
            blinder,
            secret_shares,
            blinder_shares,
            feldman_verifier_set,
            pedersen_verifier_set,
        })
    }

    /// Create shares from a secret, an asynchronous stream of participant identifiers,
    /// and options.
    ///
    /// Exactly `limit` identifiers are consumed. Returns
    /// [`Error::NotEnoughShareIdentifiers`] if the stream ends early.
    #[cfg(feature = "stream")]
    fn split_secret_with_participant_ids_stream_and_blind_verifiers(
        threshold: usize,
        limit: usize,
        options: &PedersenOptions<'_, S, V>,
        rng: impl CryptoRng,
        participant_ids: impl futures_core::Stream<Item = S::Identifier>,
    ) -> impl Future<Output = VsssResult<PedersenResultOf<S, V, Self>>> {
        async move {
            check_params(threshold, limit)?;
            let participant_ids =
                collect_stream_exact(limit, participant_ids, Error::NotEnoughShareIdentifiers)
                    .await?;
            Self::split_secret_with_participant_ids_iter_and_blind_verifiers(
                threshold,
                limit,
                options,
                rng,
                participant_ids,
            )
        }
    }
}

/// The secret and blinder generators from `options`, drawing a random
/// blinder generator when none is given. Rejects an identity generator and
/// equal generators.
fn pedersen_generators<S, V>(
    options: &PedersenOptions<S, V>,
    rng: impl CryptoRng,
) -> VsssResult<(V, V)>
where
    S: Share,
    V: ShareVerifier<S>,
{
    let g = options.secret_generator.unwrap_or_else(V::one);
    let h = options.blinder_generator.unwrap_or_else(|| V::random(rng));
    if (g.is_zero() | h.is_zero()).into() {
        return Err(Error::InvalidGenerator(
            "Pedersen generators cannot be zero",
        ));
    }
    if g == h {
        return Err(Error::InvalidGenerator(
            "Pedersen generators cannot be the same",
        ));
    }
    Ok((g, h))
}

/// The result of splitting a secret with [`Pedersen`]: the blinder, the
/// secret and blinder shares, and both verifier sets.
///
/// `B` is the blinder, `SS` the share set, `FS` the Feldman verifier set,
/// and `PS` the Pedersen verifier set. The aliases [`StdPedersenResult`],
/// [`GenericArrayPedersenResult`], and [`HybridArrayPedersenResult`] name
/// the common storage choices.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(docsrs, doc(cfg(feature = "serde")))]
pub struct PedersenResult<B, SS, FS, PS> {
    /// The blinder used to create Pedersen commitments
    pub blinder: B,
    /// The secret shares
    pub secret_shares: SS,
    /// The blinder shares
    pub blinder_shares: SS,
    /// The Feldman verifiers
    pub feldman_verifier_set: FS,
    /// The Pedersen verifiers
    pub pedersen_verifier_set: PS,
}

impl<B, SS, FS, PS> PedersenResult<B, SS, FS, PS> {
    /// The blinder used by split secret
    pub fn blinder(&self) -> &B {
        &self.blinder
    }

    /// The secret shares generated by split secret
    pub fn secret_shares(&self) -> &SS {
        &self.secret_shares
    }

    /// The blinder shares generated by split secret
    pub fn blinder_shares(&self) -> &SS {
        &self.blinder_shares
    }

    /// The Feldman verifier set for verifying secrets without blinders
    pub fn feldman_verifier_set(&self) -> &FS {
        &self.feldman_verifier_set
    }

    /// The Pedersen verifier set for verifying secrets with blinders
    pub fn pedersen_verifier_set(&self) -> &PS {
        &self.pedersen_verifier_set
    }
}

pub(crate) type Add2<A> = <A as Add<U2>>::Output;

/// The result of [`GenericArrayVsss`], whose sizes are known at compile time.
pub type GenericArrayPedersenResult<S, V, THRESHOLD, SHARES> = PedersenResult<
    <S as Share>::Value,
    GenericArray<S, SHARES>,
    GenericArray<V, Add1<THRESHOLD>>,
    GenericArray<V, Add2<THRESHOLD>>,
>;

/// The result of [`HybridArrayVsss`], whose sizes are known at compile time.
pub type HybridArrayPedersenResult<S, V, THRESHOLD, SHARES> = PedersenResult<
    <S as Share>::Value,
    Array<S, SHARES>,
    Array<V, Add1<THRESHOLD>>,
    Array<V, Add2<THRESHOLD>>,
>;

/// The result of [`StdVsss`], which allocates.
#[cfg(any(feature = "alloc", feature = "std"))]
pub type StdPedersenResult<S, V> = PedersenResult<<S as Share>::Value, Vec<S>, Vec<V>, Vec<V>>;

#[cfg(any(feature = "alloc", feature = "std"))]
/// Create shares from a secret.
///
/// `blinding` is the blinding factor. If [`None`], a random value is generated
/// in [`Share::Value`].
/// `share_generator` is the generator to use for shares.
/// If [`None`], the default generator is used.
/// `blind_factor_generator` is the generator point to use for blinding factor shares.
/// If [`None`], a random generator is used.
pub fn split_secret<S, V>(
    threshold: usize,
    limit: usize,
    secret: &S::Value,
    blinding: Option<S::Value>,
    share_generator: Option<V>,
    blind_factor_generator: Option<V>,
    rng: impl CryptoRng,
) -> VsssResult<StdPedersenResult<S, V>>
where
    S: Share,
    V: ShareVerifier<S>,
{
    StdVsss::split_secret_with_blind_verifiers(
        threshold,
        limit,
        &PedersenOptions {
            secret,
            blinder: blinding,
            secret_generator: share_generator,
            blinder_generator: blind_factor_generator,
        },
        rng,
    )
}

#[cfg(any(feature = "alloc", feature = "std"))]
/// Create shares from a secret with participant number generators.
pub fn split_secret_with_participant_generators<S, V>(
    threshold: usize,
    limit: usize,
    options: &PedersenOptions<S, V>,
    rng: impl CryptoRng,
    participant_generators: &[ParticipantIdGenerator<S::Identifier>],
) -> VsssResult<StdPedersenResult<S, V>>
where
    S: Share,
    V: ShareVerifier<S>,
{
    StdVsss::split_secret_with_participant_generators_and_blind_verifiers(
        threshold,
        limit,
        options,
        rng,
        participant_generators,
    )
}

#[cfg(any(feature = "alloc", feature = "std"))]
/// Create shares from a secret with an iterator of participant number generators.
pub fn split_secret_with_participant_generators_iter<'a, S, V>(
    threshold: usize,
    limit: usize,
    options: &PedersenOptions<S, V>,
    rng: impl CryptoRng,
    participant_generators: impl IntoIterator<Item = ParticipantIdGenerator<'a, S::Identifier>>,
) -> VsssResult<StdPedersenResult<S, V>>
where
    S: Share,
    S::Identifier: 'a,
    V: ShareVerifier<S>,
{
    let participant_generators: Vec<_> = participant_generators.into_iter().collect();
    split_secret_with_participant_generators(
        threshold,
        limit,
        options,
        rng,
        &participant_generators,
    )
}

#[cfg(any(feature = "alloc", feature = "std"))]
/// Create shares from a secret with an iterator of participant identifiers.
pub fn split_secret_with_participant_ids_iter<S, V>(
    threshold: usize,
    limit: usize,
    options: &PedersenOptions<S, V>,
    rng: impl CryptoRng,
    participant_ids: impl IntoIterator<Item = S::Identifier>,
) -> VsssResult<StdPedersenResult<S, V>>
where
    S: Share,
    V: ShareVerifier<S>,
{
    StdVsss::split_secret_with_participant_ids_iter_and_blind_verifiers(
        threshold,
        limit,
        options,
        rng,
        participant_ids,
    )
}

#[cfg(feature = "stream")]
#[cfg_attr(docsrs, doc(cfg(feature = "stream")))]
/// Create shares from a secret with an asynchronous stream of participant identifiers.
///
/// Exactly `limit` identifiers are consumed. Returns
/// [`Error::NotEnoughShareIdentifiers`] if the stream ends early.
pub async fn split_secret_with_participant_ids_stream<S, V>(
    threshold: usize,
    limit: usize,
    options: &PedersenOptions<'_, S, V>,
    rng: impl CryptoRng,
    participant_ids: impl futures_core::Stream<Item = S::Identifier>,
) -> VsssResult<StdPedersenResult<S, V>>
where
    S: Share,
    V: ShareVerifier<S>,
{
    StdVsss::split_secret_with_participant_ids_stream_and_blind_verifiers(
        threshold,
        limit,
        options,
        rng,
        participant_ids,
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::{
        Pedersen, PedersenOptions, split_secret, split_secret_with_participant_generators_iter,
        split_secret_with_participant_ids_iter,
    };
    use crate::tests::utils::{TestShare, TestVerifier, id};
    use crate::{
        Error, FeldmanVerifierSet, GenericArrayVsss, HybridArrayVsss, IdentifierPrimeField,
        ParticipantIdGenerator, PedersenVerifierSet, ReadableShareSet, StdVsss, ValueGroup,
    };
    use generic_array::typenum::{U2 as GenericU2, U3 as GenericU3};
    use hybrid_array::typenum::{U2 as HybridU2, U3 as HybridU3};
    use k256::{ProjectivePoint, Scalar};
    use rand::{SeedableRng, rngs::StdRng};
    use rstest::rstest;

    fn blinder_generator() -> TestVerifier {
        ValueGroup(ProjectivePoint::GENERATOR * Scalar::from(2u64))
    }

    fn test_options<'a>(
        secret: &'a IdentifierPrimeField<Scalar>,
    ) -> PedersenOptions<'a, TestShare, TestVerifier> {
        PedersenOptions {
            secret,
            blinder: Some(id(9)),
            secret_generator: Some(TestVerifier::generator()),
            blinder_generator: Some(blinder_generator()),
        }
    }

    /// Every share verifies against both verifier sets and the shares
    /// combine back to `secret` and the blinder in `options`.
    fn assert_result_is_consistent<SS, FS, PS>(
        result: &super::PedersenResult<IdentifierPrimeField<Scalar>, SS, FS, PS>,
        secret: &IdentifierPrimeField<Scalar>,
    ) where
        SS: ReadableShareSet<TestShare>,
        FS: FeldmanVerifierSet<TestShare, TestVerifier>,
        PS: PedersenVerifierSet<TestShare, TestVerifier>,
    {
        assert_eq!(result.blinder(), &id(9));
        assert_eq!(result.secret_shares().combine(), Ok(*secret));
        assert_eq!(result.blinder_shares().combine(), Ok(id(9)));
        assert_eq!(
            result.feldman_verifier_set().generator(),
            TestVerifier::generator()
        );
        assert_eq!(
            result.pedersen_verifier_set().blinder_generator(),
            blinder_generator()
        );
        for (share, blinder) in result
            .secret_shares()
            .as_ref()
            .iter()
            .zip(result.blinder_shares().as_ref())
        {
            result.feldman_verifier_set().verify_share(share).unwrap();
            result
                .pedersen_verifier_set()
                .verify_share_and_blinder(share, blinder)
                .unwrap();
        }
    }

    #[test]
    fn pedersen_free_functions_verify_combine_and_expose_result_fields() {
        let mut rng = StdRng::from_seed([0x41u8; 32]);
        let secret = id(55);
        let result = split_secret::<TestShare, TestVerifier>(
            2,
            3,
            &secret,
            Some(id(9)),
            Some(TestVerifier::generator()),
            Some(blinder_generator()),
            &mut rng,
        )
        .unwrap();
        assert_result_is_consistent(&result, &secret);
        #[cfg(feature = "serde")]
        crate::tests::utils::assert_serde_round_trip(&result);
    }

    #[test]
    fn pedersen_iterator_wrappers_accept_ids_and_generators() {
        let mut rng = StdRng::from_seed([0x42u8; 32]);
        let secret = id(55);
        let options = test_options(&secret);

        let by_ids = split_secret_with_participant_ids_iter::<TestShare, TestVerifier>(
            2,
            3,
            &options,
            &mut rng,
            [5u64, 6, 7].map(id),
        )
        .unwrap();
        assert_eq!(by_ids.secret_shares()[0].identifier.0, Scalar::from(5u64));
        assert_result_is_consistent(&by_ids, &secret);

        let participant_generator = ParticipantIdGenerator::Sequential {
            start: id(20),
            increment: id(1),
            count: 3,
        };
        let by_generators =
            split_secret_with_participant_generators_iter::<TestShare, TestVerifier>(
                2,
                3,
                &options,
                &mut rng,
                [participant_generator],
            )
            .unwrap();
        assert_eq!(
            by_generators.secret_shares()[0].identifier.0,
            Scalar::from(20u64)
        );
        assert_result_is_consistent(&by_generators, &secret);
    }

    #[test]
    fn pedersen_generic_and_hybrid_schemes_fill_every_result_field() {
        let mut rng = StdRng::from_seed([0x45u8; 32]);
        let secret = id(55);
        let options = test_options(&secret);

        let generic = GenericArrayVsss::<TestShare, TestVerifier, GenericU2, GenericU3>::split_secret_with_blind_verifiers(2, 3, &options, &mut rng).unwrap();
        assert_eq!(generic.secret_shares().len(), 3);
        assert_eq!(generic.feldman_verifier_set().len(), 3);
        assert_eq!(generic.pedersen_verifier_set().len(), 4);
        assert_result_is_consistent(&generic, &secret);

        let hybrid = HybridArrayVsss::<TestShare, TestVerifier, HybridU2, HybridU3>::split_secret_with_blind_verifiers(2, 3, &options, &mut rng).unwrap();
        assert_eq!(hybrid.secret_shares().len(), 3);
        assert_eq!(hybrid.feldman_verifier_set().len(), 3);
        assert_eq!(hybrid.pedersen_verifier_set().len(), 4);
        assert_result_is_consistent(&hybrid, &secret);

        #[cfg(feature = "serde")]
        {
            use crate::tests::utils::assert_serde_round_trip;
            assert_serde_round_trip(&generic);
            assert_serde_round_trip(&hybrid);
        }
    }

    #[test]
    fn fixed_share_set_smaller_than_limit_is_rejected() {
        let mut rng = StdRng::from_seed([0x46u8; 32]);
        let secret = id(55);
        let options = test_options(&secret);
        assert_eq!(
            GenericArrayVsss::<TestShare, TestVerifier, GenericU2, GenericU3>::split_secret_with_blind_verifiers(2, 4, &options, &mut rng),
            Err(Error::InvalidSizeRequest)
        );
    }

    #[rstest]
    #[case::zero_secret_generator(
        Some(TestVerifier::identity()),
        Some(blinder_generator()),
        3,
        Error::InvalidGenerator("Pedersen generators cannot be zero")
    )]
    #[case::zero_blinder_generator(
        None,
        Some(TestVerifier::identity()),
        3,
        Error::InvalidGenerator("Pedersen generators cannot be zero")
    )]
    #[case::equal_generators(
        None,
        Some(TestVerifier::generator()),
        3,
        Error::InvalidGenerator("Pedersen generators cannot be the same")
    )]
    #[case::too_few_ids(None, None, 1, Error::NotEnoughShareIdentifiers)]
    fn pedersen_split_reports_bad_inputs(
        #[case] secret_generator: Option<TestVerifier>,
        #[case] blinder_generator: Option<TestVerifier>,
        #[case] id_count: u64,
        #[case] expected: Error,
    ) {
        let mut rng = StdRng::from_seed([0x43u8; 32]);
        let secret = id(55);
        let options = PedersenOptions {
            secret: &secret,
            blinder: None,
            secret_generator,
            blinder_generator,
        };
        let ids = (1..=id_count).map(id);
        assert_eq!(
            <StdVsss<TestShare, TestVerifier> as Pedersen<TestShare, TestVerifier>>::split_secret_with_participant_ids_iter_and_blind_verifiers(
                2, 3, &options, &mut rng, ids
            ),
            Err(expected)
        );
    }

    #[rstest]
    #[case::threshold_below_two(1, 3, Error::SharingMinThreshold)]
    #[case::limit_below_threshold(3, 2, Error::SharingLimitLessThanThreshold)]
    fn pedersen_split_reports_bad_params(
        #[case] threshold: usize,
        #[case] limit: usize,
        #[case] expected: Error,
    ) {
        let mut rng = StdRng::from_seed([0x43u8; 32]);
        let secret = id(55);
        assert_eq!(
            split_secret::<TestShare, TestVerifier>(
                threshold, limit, &secret, None, None, None, &mut rng
            ),
            Err(expected)
        );
    }

    #[cfg(feature = "stream")]
    #[test]
    fn pedersen_stream_entrypoint_verifies_and_combines() {
        use crate::tests::utils::{TestStream, block_on};

        let mut rng = StdRng::from_seed([0x44u8; 32]);
        let secret = id(55);
        let options = test_options(&secret);
        let ids = [5u64, 6, 7].map(id);
        let result = block_on(super::split_secret_with_participant_ids_stream::<
            TestShare,
            TestVerifier,
        >(
            2, 3, &options, &mut rng, TestStream::new(ids.into_iter())
        ))
        .unwrap();
        assert_result_is_consistent(&result, &secret);
    }
}
