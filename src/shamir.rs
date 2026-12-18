/*
    Copyright Michael Lodder. All Rights Reserved.
    SPDX-License-Identifier: Apache-2.0
*/
//! Secret splitting for Shamir's secret sharing scheme.
//! Combining shares lives on [`ReadableShareSet`].
use super::*;
#[cfg(feature = "stream")]
use core::future::Future;
use generic_array::{ArrayLength, GenericArray};
use hybrid_array::{Array, ArraySize};
use rand_core::CryptoRng;

/// A secret sharing scheme that splits a secret into shares with a random
/// polynomial. Every variant takes the participant identifiers from
/// generators, an iterator, or a stream, and either returns a new share set
/// or writes into `out`.
pub trait Shamir<S>
where
    S: Share,
{
    /// The polynomial for the coefficients
    type InnerPolynomial: Polynomial<S>;
    /// The set of secret shares
    type ShareSet: WriteableShareSet<S>;

    /// Create shares from a secret.
    fn split_secret(
        threshold: usize,
        limit: usize,
        secret: &S::Value,
        rng: impl CryptoRng,
    ) -> VsssResult<Self::ShareSet> {
        let generator = ParticipantIdGenerator::<S::Identifier>::default();
        Self::split_secret_with_participant_generators(threshold, limit, secret, rng, &[generator])
    }

    /// Create shares from a secret, writing into `out`.
    fn split_secret_in_place(
        threshold: usize,
        secret: &S::Value,
        rng: impl CryptoRng,
        out: &mut [S],
    ) -> VsssResult<()> {
        let generator = ParticipantIdGenerator::<S::Identifier>::default();
        Self::split_secret_with_participant_generators_in_place(
            threshold,
            secret,
            rng,
            &[generator],
            out,
        )
    }

    /// Create shares from a secret and participant number generators.
    fn split_secret_with_participant_generators(
        threshold: usize,
        limit: usize,
        secret: &S::Value,
        rng: impl CryptoRng,
        participant_generators: &[ParticipantIdGenerator<S::Identifier>],
    ) -> VsssResult<Self::ShareSet> {
        let participant_ids = ParticipantIdGeneratorCollection::from(participant_generators);
        Self::split_secret_with_participant_ids_iter(
            threshold,
            limit,
            secret,
            rng,
            participant_ids.iter(),
        )
    }

    /// Create shares from a secret and participant number generators, writing into `out`.
    fn split_secret_with_participant_generators_in_place(
        threshold: usize,
        secret: &S::Value,
        rng: impl CryptoRng,
        participant_generators: &[ParticipantIdGenerator<S::Identifier>],
        out: &mut [S],
    ) -> VsssResult<()> {
        let participant_ids = ParticipantIdGeneratorCollection::from(participant_generators);
        Self::split_secret_with_participant_ids_iter_in_place(
            threshold,
            secret,
            rng,
            participant_ids.iter(),
            out,
        )
    }

    /// Create shares from a secret and an iterator of participant identifiers.
    fn split_secret_with_participant_ids_iter(
        threshold: usize,
        limit: usize,
        secret: &S::Value,
        rng: impl CryptoRng,
        participant_ids: impl IntoIterator<Item = S::Identifier>,
    ) -> VsssResult<Self::ShareSet> {
        check_params(threshold, limit)?;
        let polynomial =
            ZeroizingPolynomial::<S, Self::InnerPolynomial>::random(secret, rng, threshold)?;
        create_shares_from_polynomial(&polynomial, threshold, limit, participant_ids)
    }

    /// Create shares from a secret and an asynchronous stream of participant identifiers.
    ///
    /// Exactly `limit` identifiers are consumed. Returns
    /// [`Error::NotEnoughShareIdentifiers`] if the stream ends early.
    #[cfg(feature = "stream")]
    fn split_secret_with_participant_ids_stream(
        threshold: usize,
        limit: usize,
        secret: &S::Value,
        rng: impl CryptoRng,
        participant_ids: impl futures_core::Stream<Item = S::Identifier>,
    ) -> impl Future<Output = VsssResult<Self::ShareSet>> {
        async move {
            check_params(threshold, limit)?;
            let participant_ids =
                collect_stream_exact(limit, participant_ids, Error::NotEnoughShareIdentifiers)
                    .await?;
            Self::split_secret_with_participant_ids_iter(
                threshold,
                limit,
                secret,
                rng,
                participant_ids,
            )
        }
    }

    /// Create shares from a secret and an iterator of participant identifiers, writing into `out`.
    fn split_secret_with_participant_ids_iter_in_place(
        threshold: usize,
        secret: &S::Value,
        rng: impl CryptoRng,
        participant_ids: impl IntoIterator<Item = S::Identifier>,
        out: &mut [S],
    ) -> VsssResult<()> {
        check_params(threshold, out.len())?;
        let polynomial =
            ZeroizingPolynomial::<S, Self::InnerPolynomial>::random(secret, rng, threshold)?;
        create_shares_from_polynomial_in_place(&polynomial, threshold, participant_ids, out)
    }

    /// Create shares from a secret and an asynchronous stream of participant identifiers,
    /// writing into `out`.
    ///
    /// Exactly `out.len()` identifiers are consumed. Returns
    /// [`Error::NotEnoughShareIdentifiers`] if the stream ends early.
    #[cfg(feature = "stream")]
    fn split_secret_with_participant_ids_stream_in_place(
        threshold: usize,
        secret: &S::Value,
        rng: impl CryptoRng,
        participant_ids: impl futures_core::Stream<Item = S::Identifier>,
        out: &mut [S],
    ) -> impl Future<Output = VsssResult<()>> {
        async move {
            check_params(threshold, out.len())?;
            let participant_ids =
                collect_stream_exact(out.len(), participant_ids, Error::NotEnoughShareIdentifiers)
                    .await?;
            Self::split_secret_with_participant_ids_iter_in_place(
                threshold,
                secret,
                rng,
                participant_ids,
                out,
            )
        }
    }
}

/// Create shares from an existing polynomial and participant identifiers.
///
/// Returns [`Error::InvalidSizeRequest`] when the share set cannot hold
/// `limit` shares or the polynomial has fewer than `threshold` coefficients.
pub fn create_shares_from_polynomial<P, S, SS>(
    polynomial: &P,
    threshold: usize,
    limit: usize,
    participant_ids: impl IntoIterator<Item = S::Identifier>,
) -> VsssResult<SS>
where
    P: Polynomial<S>,
    S: Share,
    SS: WriteableShareSet<S>,
{
    validate_polynomial_params(polynomial, threshold, limit)?;
    let mut shares = SS::create(limit);
    let out = shares
        .as_mut()
        .get_mut(..limit)
        .ok_or(Error::InvalidSizeRequest)?;
    create_shares_from_polynomial_in_place(polynomial, threshold, participant_ids, out)?;
    Ok(shares)
}

/// Create shares from an existing polynomial and an asynchronous stream of participant
/// identifiers.
///
/// Exactly `limit` identifiers are consumed. Returns
/// [`Error::NotEnoughShareIdentifiers`] if the stream ends early.
#[cfg(feature = "stream")]
#[cfg_attr(docsrs, doc(cfg(feature = "stream")))]
pub async fn create_shares_from_polynomial_stream<P, S, SS>(
    polynomial: &P,
    threshold: usize,
    limit: usize,
    participant_ids: impl futures_core::Stream<Item = S::Identifier>,
) -> VsssResult<SS>
where
    P: Polynomial<S>,
    S: Share,
    SS: WriteableShareSet<S>,
{
    validate_polynomial_params(polynomial, threshold, limit)?;
    let participant_ids =
        collect_stream_exact(limit, participant_ids, Error::NotEnoughShareIdentifiers).await?;
    create_shares_from_polynomial(polynomial, threshold, limit, participant_ids)
}

/// Create shares from an existing polynomial and participant identifiers, writing into `out`.
pub fn create_shares_from_polynomial_in_place<P, S>(
    polynomial: &P,
    threshold: usize,
    participant_ids: impl IntoIterator<Item = S::Identifier>,
    out: &mut [S],
) -> VsssResult<()>
where
    P: Polynomial<S>,
    S: Share,
{
    validate_polynomial_params(polynomial, threshold, out.len())?;
    let mut participant_id_iter = participant_ids.into_iter();

    for s in out.iter_mut() {
        let id = participant_id_iter
            .next()
            .ok_or(Error::NotEnoughShareIdentifiers)?;
        let mut value = S::Value::default();
        polynomial.evaluate_in_place(&id, threshold, &mut value);
        *s = S::with_identifier_and_value(id, value);
    }
    Ok(())
}

/// Create shares from an existing polynomial and an asynchronous stream of participant
/// identifiers, writing into `out`.
///
/// Exactly `out.len()` identifiers are consumed. Returns
/// [`Error::NotEnoughShareIdentifiers`] if the stream ends early.
#[cfg(feature = "stream")]
#[cfg_attr(docsrs, doc(cfg(feature = "stream")))]
pub async fn create_shares_from_polynomial_stream_in_place<P, S>(
    polynomial: &P,
    threshold: usize,
    participant_ids: impl futures_core::Stream<Item = S::Identifier>,
    out: &mut [S],
) -> VsssResult<()>
where
    P: Polynomial<S>,
    S: Share,
{
    validate_polynomial_params(polynomial, threshold, out.len())?;
    let participant_ids =
        collect_stream_exact(out.len(), participant_ids, Error::NotEnoughShareIdentifiers).await?;
    create_shares_from_polynomial_in_place(polynomial, threshold, participant_ids, out)
}

/// Create shares from an existing polynomial and participant number generators, writing into `out`.
pub fn create_shares_from_polynomial_with_participant_generators_in_place<P, S>(
    polynomial: &P,
    threshold: usize,
    participant_generators: &[ParticipantIdGenerator<S::Identifier>],
    out: &mut [S],
) -> VsssResult<()>
where
    P: Polynomial<S>,
    S: Share,
{
    let participant_ids = ParticipantIdGeneratorCollection::from(participant_generators);
    create_shares_from_polynomial_in_place(polynomial, threshold, participant_ids.iter(), out)
}

fn validate_polynomial_params<P, S>(
    polynomial: &P,
    threshold: usize,
    limit: usize,
) -> VsssResult<()>
where
    P: Polynomial<S>,
    S: Share,
{
    check_params(threshold, limit)?;
    if polynomial.coefficients().len() < threshold {
        return Err(Error::InvalidSizeRequest);
    }
    Ok(())
}

pub(crate) fn check_params(threshold: usize, limit: usize) -> VsssResult<()> {
    if limit < threshold {
        return Err(Error::SharingLimitLessThanThreshold);
    }
    if threshold < 2 {
        return Err(Error::SharingMinThreshold);
    }
    Ok(())
}

impl<S: Share, const L: usize> Shamir<S> for [S; L] {
    type InnerPolynomial = [S; L];
    type ShareSet = [S; L];
}

impl<S: Share, L: ArrayLength> Shamir<S> for GenericArray<S, L> {
    type InnerPolynomial = GenericArray<S, L>;
    type ShareSet = GenericArray<S, L>;
}

impl<S: Share, L: ArraySize> Shamir<S> for Array<S, L> {
    type InnerPolynomial = Array<S, L>;
    type ShareSet = Array<S, L>;
}

#[cfg(any(feature = "alloc", feature = "std"))]
impl<S: Share> Shamir<S> for Vec<S> {
    type InnerPolynomial = Vec<S>;
    type ShareSet = Vec<S>;
}

#[cfg(any(feature = "alloc", feature = "std"))]
/// Create shares from a secret.
pub fn split_secret<S: Share>(
    threshold: usize,
    limit: usize,
    secret: &S::Value,
    rng: impl CryptoRng,
) -> VsssResult<Vec<S>> {
    <Vec<S> as Shamir<S>>::split_secret(threshold, limit, secret, rng)
}

#[cfg(any(feature = "alloc", feature = "std"))]
/// Create shares from a secret, writing into `out`.
pub fn split_secret_in_place<S: Share>(
    threshold: usize,
    secret: &S::Value,
    rng: impl CryptoRng,
    out: &mut [S],
) -> VsssResult<()> {
    <Vec<S> as Shamir<S>>::split_secret_in_place(threshold, secret, rng, out)
}

#[cfg(any(feature = "alloc", feature = "std"))]
/// Create shares from a secret and participant number generators.
pub fn split_secret_with_participant_generators<S: Share>(
    threshold: usize,
    limit: usize,
    secret: &S::Value,
    rng: impl CryptoRng,
    participant_generators: &[ParticipantIdGenerator<S::Identifier>],
) -> VsssResult<Vec<S>> {
    <Vec<S> as Shamir<S>>::split_secret_with_participant_generators(
        threshold,
        limit,
        secret,
        rng,
        participant_generators,
    )
}

#[cfg(any(feature = "alloc", feature = "std"))]
/// Create shares from a secret and participant number generators, writing into `out`.
pub fn split_secret_with_participant_generators_in_place<S: Share>(
    threshold: usize,
    secret: &S::Value,
    rng: impl CryptoRng,
    participant_generators: &[ParticipantIdGenerator<S::Identifier>],
    out: &mut [S],
) -> VsssResult<()> {
    <Vec<S> as Shamir<S>>::split_secret_with_participant_generators_in_place(
        threshold,
        secret,
        rng,
        participant_generators,
        out,
    )
}

#[cfg(any(feature = "alloc", feature = "std"))]
/// Create shares from a secret and an iterator of participant number generators.
pub fn split_secret_with_participant_generators_iter<'a, S>(
    threshold: usize,
    limit: usize,
    secret: &S::Value,
    rng: impl CryptoRng,
    participant_generators: impl IntoIterator<Item = ParticipantIdGenerator<'a, S::Identifier>>,
) -> VsssResult<Vec<S>>
where
    S: Share,
    S::Identifier: 'a,
{
    let participant_generators: Vec<_> = participant_generators.into_iter().collect();
    split_secret_with_participant_generators(threshold, limit, secret, rng, &participant_generators)
}

#[cfg(any(feature = "alloc", feature = "std"))]
/// Create shares from a secret and an iterator of participant identifiers.
pub fn split_secret_with_participant_ids_iter<S: Share>(
    threshold: usize,
    limit: usize,
    secret: &S::Value,
    rng: impl CryptoRng,
    participant_ids: impl IntoIterator<Item = S::Identifier>,
) -> VsssResult<Vec<S>> {
    <Vec<S> as Shamir<S>>::split_secret_with_participant_ids_iter(
        threshold,
        limit,
        secret,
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
pub async fn split_secret_with_participant_ids_stream<S: Share>(
    threshold: usize,
    limit: usize,
    secret: &S::Value,
    rng: impl CryptoRng,
    participant_ids: impl futures_core::Stream<Item = S::Identifier>,
) -> VsssResult<Vec<S>> {
    <Vec<S> as Shamir<S>>::split_secret_with_participant_ids_stream(
        threshold,
        limit,
        secret,
        rng,
        participant_ids,
    )
    .await
}

#[cfg(any(feature = "alloc", feature = "std"))]
/// Create shares from a secret and an iterator of participant identifiers, writing into `out`.
pub fn split_secret_with_participant_ids_iter_in_place<S: Share>(
    threshold: usize,
    secret: &S::Value,
    rng: impl CryptoRng,
    participant_ids: impl IntoIterator<Item = S::Identifier>,
    out: &mut [S],
) -> VsssResult<()> {
    <Vec<S> as Shamir<S>>::split_secret_with_participant_ids_iter_in_place(
        threshold,
        secret,
        rng,
        participant_ids,
        out,
    )
}

#[cfg(feature = "stream")]
#[cfg_attr(docsrs, doc(cfg(feature = "stream")))]
/// Create shares from a secret and an asynchronous stream of participant identifiers,
/// writing into `out`.
///
/// Exactly `out.len()` identifiers are consumed. Returns
/// [`Error::NotEnoughShareIdentifiers`] if the stream ends early.
pub async fn split_secret_with_participant_ids_stream_in_place<S: Share>(
    threshold: usize,
    secret: &S::Value,
    rng: impl CryptoRng,
    participant_ids: impl futures_core::Stream<Item = S::Identifier>,
    out: &mut [S],
) -> VsssResult<()> {
    <Vec<S> as Shamir<S>>::split_secret_with_participant_ids_stream_in_place(
        threshold,
        secret,
        rng,
        participant_ids,
        out,
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::{
        Shamir, check_params, create_shares_from_polynomial,
        create_shares_from_polynomial_in_place,
        create_shares_from_polynomial_with_participant_generators_in_place, split_secret,
        split_secret_in_place, split_secret_with_participant_generators,
        split_secret_with_participant_generators_in_place,
        split_secret_with_participant_generators_iter, split_secret_with_participant_ids_iter,
        split_secret_with_participant_ids_iter_in_place,
    };
    use crate::tests::utils::{TestShare, id, share};
    use crate::{Error, ParticipantIdGenerator, ReadableShareSet};
    use k256::Scalar;
    use rand::{SeedableRng, rngs::StdRng};
    use rstest::rstest;
    use std::vec::Vec;

    #[rstest]
    #[case::threshold_below_two(1, 3, Err(Error::SharingMinThreshold))]
    #[case::limit_below_threshold(3, 2, Err(Error::SharingLimitLessThanThreshold))]
    #[case::threshold_equals_limit(2, 2, Ok(()))]
    fn check_params_reports_threshold_and_limit_errors(
        #[case] threshold: usize,
        #[case] limit: usize,
        #[case] expected: Result<(), Error>,
    ) {
        assert_eq!(check_params(threshold, limit), expected);
    }

    #[test]
    fn shamir_free_functions_split_and_combine() {
        let mut rng = StdRng::from_seed([0x51u8; 32]);
        let secret = id(33);
        let shares = split_secret::<TestShare>(2, 3, &secret, &mut rng).unwrap();
        assert_eq!(shares.combine(), Ok(secret));

        let mut shares = [TestShare::default(); 3];
        split_secret_in_place::<TestShare>(2, &secret, &mut rng, &mut shares).unwrap();
        assert_eq!(shares.combine(), Ok(secret));

        let ids = [10u64, 11, 12].map(id);
        let mut shares =
            split_secret_with_participant_ids_iter::<TestShare>(2, 3, &secret, &mut rng, ids)
                .unwrap();
        assert_eq!(shares[0].identifier.0, Scalar::from(10u64));
        assert_eq!(shares.combine(), Ok(secret));

        let ids = [13u64, 14, 15].map(id);
        split_secret_with_participant_ids_iter_in_place::<TestShare>(
            2,
            &secret,
            &mut rng,
            ids,
            &mut shares,
        )
        .unwrap();
        assert_eq!(shares[0].identifier.0, Scalar::from(13u64));
        assert_eq!(shares.combine(), Ok(secret));

        let generator = ParticipantIdGenerator::Sequential {
            start: id(20),
            increment: id(1),
            count: 3,
        };
        let shares = split_secret_with_participant_generators::<TestShare>(
            2,
            3,
            &secret,
            &mut rng,
            &[generator],
        )
        .unwrap();
        assert_eq!(shares[0].identifier.0, Scalar::from(20u64));
        assert_eq!(shares.combine(), Ok(secret));

        let generator = ParticipantIdGenerator::Sequential {
            start: id(40),
            increment: id(1),
            count: 3,
        };
        let mut shares = [TestShare::default(); 3];
        split_secret_with_participant_generators_in_place::<TestShare>(
            2,
            &secret,
            &mut rng,
            &[generator],
            &mut shares,
        )
        .unwrap();
        assert_eq!(shares[0].identifier.0, Scalar::from(40u64));
        assert_eq!(shares.combine(), Ok(secret));
    }

    #[test]
    fn shares_from_existing_polynomial_match_its_evaluation() {
        let secret = id(33);
        let polynomial = [share(0, 33), share(2, 0)];
        let mut shares = [TestShare::default(); 3];
        create_shares_from_polynomial_in_place(&polynomial, 2, [1u64, 2, 3].map(id), &mut shares)
            .unwrap();
        assert_eq!(shares[0], share(1, 35));
        assert_eq!(shares.combine(), Ok(secret));

        let shares: Vec<TestShare> =
            create_shares_from_polynomial(&polynomial, 2, 3, [4u64, 5, 6].map(id)).unwrap();
        assert_eq!(shares[0], share(4, 41));

        let generator = ParticipantIdGenerator::Sequential {
            start: id(9),
            increment: id(1),
            count: 3,
        };
        let mut shares = [TestShare::default(); 3];
        create_shares_from_polynomial_with_participant_generators_in_place(
            &polynomial,
            2,
            &[generator],
            &mut shares,
        )
        .unwrap();
        assert_eq!(shares[0], share(9, 51));
    }

    #[test]
    fn shamir_iterator_generator_wrapper_works() {
        let mut rng = StdRng::from_seed([0x52u8; 32]);
        let secret = id(33);
        let generator = ParticipantIdGenerator::Sequential {
            start: id(30),
            increment: id(1),
            count: 3,
        };
        let shares = split_secret_with_participant_generators_iter::<TestShare>(
            2,
            3,
            &secret,
            &mut rng,
            [generator],
        )
        .unwrap();
        assert_eq!(shares[0].identifier.0, Scalar::from(30u64));
        assert_eq!(shares.combine(), Ok(secret));
    }

    #[rstest]
    #[case::too_few_ids(2, 3, 1, Error::NotEnoughShareIdentifiers)]
    #[case::threshold_below_two(1, 3, 3, Error::SharingMinThreshold)]
    #[case::limit_below_threshold(3, 2, 2, Error::SharingLimitLessThanThreshold)]
    fn shamir_split_reports_bad_inputs(
        #[case] threshold: usize,
        #[case] limit: usize,
        #[case] id_count: u64,
        #[case] expected: Error,
    ) {
        let mut rng = StdRng::from_seed([0x52u8; 32]);
        let secret = id(33);
        let ids = (1..=id_count).map(id);
        assert_eq!(
            split_secret_with_participant_ids_iter::<TestShare>(
                threshold, limit, &secret, &mut rng, ids
            ),
            Err(expected)
        );
    }

    #[test]
    fn fixed_share_set_smaller_than_limit_is_rejected() {
        let mut rng = StdRng::from_seed([0x55u8; 32]);
        let secret = id(33);
        assert_eq!(
            <[TestShare; 3] as Shamir<TestShare>>::split_secret(2, 4, &secret, &mut rng),
            Err(Error::InvalidSizeRequest)
        );
        let polynomial = [share(0, 33), share(2, 0)];
        assert_eq!(
            create_shares_from_polynomial::<_, _, [TestShare; 3]>(
                &polynomial,
                3,
                3,
                [1u64, 2, 3].map(id)
            ),
            Err(Error::InvalidSizeRequest)
        );
    }

    #[cfg(feature = "stream")]
    #[test]
    fn shamir_stream_entrypoints_work_and_report_short_streams() {
        use crate::tests::utils::{TestStream, block_on};

        let mut rng = StdRng::from_seed([0x54u8; 32]);
        let secret = id(44);
        let ids = [10u64, 11, 12].map(id);
        let shares = block_on(
            super::split_secret_with_participant_ids_stream::<TestShare>(
                2,
                3,
                &secret,
                &mut rng,
                TestStream::new(ids.into_iter()),
            ),
        )
        .unwrap();
        assert_eq!(shares[0].identifier.0, Scalar::from(10u64));
        assert_eq!(shares.combine(), Ok(secret));

        let ids = [13u64, 14, 15].map(id);
        let mut out = [TestShare::default(); 3];
        block_on(super::split_secret_with_participant_ids_stream_in_place::<
            TestShare,
        >(
            2,
            &secret,
            &mut rng,
            TestStream::new(ids.into_iter()),
            &mut out,
        ))
        .unwrap();
        assert_eq!(out[0].identifier.0, Scalar::from(13u64));
        assert_eq!(out.combine(), Ok(secret));

        let short_ids = [id(1)];
        assert_eq!(
            block_on(
                super::split_secret_with_participant_ids_stream::<TestShare>(
                    2,
                    3,
                    &secret,
                    &mut rng,
                    TestStream::new(short_ids.into_iter()),
                )
            ),
            Err(Error::NotEnoughShareIdentifiers)
        );

        let polynomial = [share(0, 44), share(2, 0)];
        let ids = [1u64, 2, 3].map(id);
        let generated: Vec<TestShare> = block_on(super::create_shares_from_polynomial_stream(
            &polynomial,
            2,
            3,
            TestStream::new(ids.into_iter()),
        ))
        .unwrap();
        assert_eq!(generated[0], share(1, 46));

        let mut out = [TestShare::default(); 3];
        block_on(super::create_shares_from_polynomial_stream_in_place(
            &polynomial,
            2,
            TestStream::new([4u64, 5, 6].map(id).into_iter()),
            &mut out,
        ))
        .unwrap();
        assert_eq!(out[0], share(4, 52));
    }
}
