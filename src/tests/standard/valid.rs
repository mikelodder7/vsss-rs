/*
    Copyright Michael Lodder. All Rights Reserved.
    SPDX-License-Identifier: Apache-2.0
*/
use super::*;
use crate::pedersen::PedersenOptions;
use crate::tests::utils::MockRng;
use elliptic_curve::{
    ff::{Field, PrimeField},
    group::{Group, GroupEncoding},
};

#[cfg(any(feature = "alloc", feature = "std"))]
pub use all::combine_all;

pub fn combine_single<G: Group + GroupEncoding + Default>() {
    let mut repr = <G::Scalar as PrimeField>::Repr::default();
    repr.as_mut()[..5].copy_from_slice(b"hello");
    let secret = G::Scalar::from_repr(repr).unwrap();
    let mut rng = MockRng::default();
    assert_shamir_combines::<G>(secret, 3, &mut rng);

    // Feldman test
    let (shares, _) = assert_feldman_verifies::<G>(secret, &mut rng);
    assert_combines(secret, &shares[..2]);

    // Pedersen test
    assert_pedersen_verifies::<G>(secret, &mut rng);
    assert_combines(secret, &shares[..2]);

    // Zero is a special case so make sure it works
    combine_single_zero::<G>(&mut rng);
}

fn combine_single_zero<G: Group + GroupEncoding + Default>(rng: &mut MockRng) {
    let secret = G::Scalar::ZERO;
    assert_shamir_combines::<G>(secret, 2, rng);

    // Feldman test
    let (shares, verifier) = assert_feldman_verifies::<G>(secret, rng);
    // make sure no malicious share works
    let mut bad_share = shares[0];
    let mut repr = <G::Scalar as PrimeField>::Repr::default();
    repr.as_mut().iter_mut().for_each(|b| *b = 1u8);
    *bad_share.value_mut() = IdentifierPrimeField(G::Scalar::from_repr(repr).unwrap());
    assert!(verifier.verify_share(&bad_share).is_err());
    assert_combines(secret, &shares[..2]);

    // Pedersen test
    let p_res = assert_pedersen_verifies::<G>(secret, rng);
    assert!(
        p_res
            .pedersen_verifier_set
            .verify_share_and_blinder(&bad_share, &bad_share)
            .is_err()
    );
    assert_combines(secret, &shares[..2]);
}

/// Combines `shares` and asserts the result equals `secret`.
fn assert_combines<F: PrimeField>(secret: F, shares: &[TestShare<F>]) {
    let res = shares.combine();
    assert!(res.is_ok());
    let secret_1 = res.unwrap();
    assert_eq!(secret, *secret_1);
}

/// Shamir-splits `secret` 2-of-3 and asserts the first `count` shares combine back to it.
fn assert_shamir_combines<G: Group + GroupEncoding + Default>(
    secret: G::Scalar,
    count: usize,
    rng: &mut MockRng,
) {
    let res = shamir_split::<G>(2, 3, secret, rng);
    assert!(res.is_ok());
    let shares = res.unwrap();
    assert_combines(secret, &shares[..count]);
}

/// Feldman-splits `secret` 2-of-3 and asserts every share verifies.
fn assert_feldman_verifies<G: Group + GroupEncoding + Default>(
    secret: G::Scalar,
    rng: &mut MockRng,
) -> FeldmanSplit<G> {
    let res = feldman_split::<G>(2, 3, secret, rng);
    assert!(res.is_ok());
    let (shares, verifier) = res.unwrap();
    for s in &shares[..3] {
        assert!(verifier.verify_share(s).is_ok());
    }
    (shares, verifier)
}

/// Pedersen-splits `secret` 2-of-3 and asserts every share and blinder pair verifies.
fn assert_pedersen_verifies<G: Group + GroupEncoding + Default>(
    secret: G::Scalar,
    rng: &mut MockRng,
) -> FixedArrayPedersenResult8Of15<TestShare<G::Scalar>, ValueGroup<G>> {
    let res = pedersen_split::<G>(2, 3, secret, rng);
    assert!(res.is_ok());
    let p_res = res.unwrap();
    for (s, b) in p_res.secret_shares[..3]
        .iter()
        .zip(p_res.blinder_shares[..3].iter())
    {
        assert!(
            p_res
                .pedersen_verifier_set
                .verify_share_and_blinder(s, b)
                .is_ok()
        );
    }
    p_res
}

#[cfg(any(feature = "alloc", feature = "std"))]
mod all {
    use super::*;
    use rand::{SeedableRng, rngs::StdRng};

    const THRESHOLD: usize = 3;
    const LIMIT: usize = 5;

    type Id<G> = IdentifierPrimeField<<G as Group>::Scalar>;
    type Shares<G> = Vec<TestShare<<G as Group>::Scalar>>;
    type PedResult<G> = StdPedersenResult<TestShare<<G as Group>::Scalar>, ValueGroup<G>>;

    pub fn combine_all<G: Group + GroupEncoding + Default>() {
        let mut rng = StdRng::from_seed([3u8; 32]);
        let secret = IdentifierPrimeField::from(G::Scalar::random(&mut rng));

        let res = shamir::split_secret::<TestShare<G::Scalar>>(THRESHOLD, LIMIT, &secret, &mut rng);
        assert!(res.is_ok());
        let shares = res.unwrap();

        let participant_generator = ParticipantIdGenerator::default();
        let participant_generators = [participant_generator];
        let participant_ids: Vec<_> =
            ParticipantIdGeneratorCollection::from(&participant_generators)
                .iter()
                .take(LIMIT)
                .collect();

        shamir_participants::<G>(&secret, &mut rng, &participant_ids, participant_generator);

        let res = feldman::split_secret::<TestShare<G::Scalar>, ValueGroup<G>>(
            THRESHOLD, LIMIT, &secret, None, &mut rng,
        );
        assert!(res.is_ok());
        let (feldman_shares, verifier) = res.unwrap();

        feldman_participant_ids::<G>(&secret, &mut rng, &participant_ids);
        feldman_participant_generators::<G>(&secret, &mut rng, participant_generator);

        let res = pedersen::split_secret::<TestShare<G::Scalar>, ValueGroup<G>>(
            THRESHOLD, LIMIT, &secret, None, None, None, &mut rng,
        );
        assert!(res.is_ok());
        let ped_res = res.unwrap();

        pedersen_participants::<G>(&secret, &mut rng, &participant_ids, participant_generator);

        for (i, s) in shares.iter().enumerate() {
            assert!(verifier.verify_share(s).is_err());
            assert!(ped_res.feldman_verifier_set().verify_share(s).is_err());

            assert!(verifier.verify_share(&feldman_shares[i]).is_ok());
            assert!(
                ped_res
                    .pedersen_verifier_set()
                    .verify_share_and_blinder(
                        &ped_res.secret_shares()[i],
                        &ped_res.blinder_shares()[i]
                    )
                    .is_ok()
            );
        }

        // There are 5 * 4 * 3 possible choices.
        // Try them all. This may take a while.
        for idx in ordered_triples(LIMIT) {
            assert_triple_combines(&secret, &shares, idx);
            assert_triple_combines(&secret, &feldman_shares, idx);
            assert_triple_combines(&secret, ped_res.secret_shares(), idx);
        }
    }

    /// Every ordered selection of three distinct indices below `n`.
    fn ordered_triples(n: usize) -> impl Iterator<Item = [usize; 3]> {
        (0..n)
            .flat_map(move |i| (0..n).flat_map(move |j| (0..n).map(move |k| [i, j, k])))
            .filter(|&[i, j, k]| i != j && k != i && k != j)
    }

    /// Combines the shares at `idx` and asserts the result equals `secret`.
    fn assert_triple_combines<F: PrimeField>(
        secret: &IdentifierPrimeField<F>,
        shares: &[TestShare<F>],
        idx: [usize; 3],
    ) {
        let parts = idx.map(|i| shares[i]);

        let res = parts.combine();
        assert!(res.is_ok());
        let secret_1 = res.unwrap();
        assert_eq!(*secret, secret_1);
    }

    /// Asserts the first `THRESHOLD` shares combine back to `secret`.
    fn assert_threshold_combines<G: Group>(secret: &Id<G>, shares: &Shares<G>) {
        assert_eq!(*secret, (&shares[..THRESHOLD]).combine().unwrap());
    }

    fn shamir_participants<G: Group + GroupEncoding + Default>(
        secret: &Id<G>,
        rng: &mut StdRng,
        participant_ids: &[Id<G>],
        participant_generator: ParticipantIdGenerator<'_, Id<G>>,
    ) {
        let res = shamir::split_secret_with_participant_ids_iter::<TestShare<G::Scalar>>(
            THRESHOLD,
            LIMIT,
            secret,
            &mut *rng,
            participant_ids.iter().copied(),
        );
        assert!(res.is_ok());
        assert_threshold_combines::<G>(secret, &res.unwrap());

        let res = shamir::split_secret_with_participant_generators_iter::<TestShare<G::Scalar>>(
            THRESHOLD,
            LIMIT,
            secret,
            rng,
            [participant_generator],
        );
        assert!(res.is_ok());
        assert_threshold_combines::<G>(secret, &res.unwrap());
    }

    fn feldman_participant_ids<G: Group + GroupEncoding + Default>(
        secret: &Id<G>,
        rng: &mut StdRng,
        participant_ids: &[Id<G>],
    ) {
        let res =
            feldman::split_secret_with_participant_ids_iter::<TestShare<G::Scalar>, ValueGroup<G>>(
                THRESHOLD,
                LIMIT,
                secret,
                None,
                rng,
                participant_ids.iter().copied(),
            );
        assert!(res.is_ok());
        let (shares_from_ids, verifier_from_ids) = res.unwrap();
        for share in &shares_from_ids {
            assert!(verifier_from_ids.verify_share(share).is_ok());
        }
        assert_threshold_combines::<G>(secret, &shares_from_ids);
    }

    fn feldman_participant_generators<G: Group + GroupEncoding + Default>(
        secret: &Id<G>,
        rng: &mut StdRng,
        participant_generator: ParticipantIdGenerator<'_, Id<G>>,
    ) {
        let res = feldman::split_secret_with_participant_generators_iter::<
            TestShare<G::Scalar>,
            ValueGroup<G>,
        >(THRESHOLD, LIMIT, secret, None, rng, [participant_generator]);
        assert!(res.is_ok());
        let (shares_from_generators, verifier_from_generators) = res.unwrap();
        for share in &shares_from_generators {
            assert!(verifier_from_generators.verify_share(share).is_ok());
        }
        assert_threshold_combines::<G>(secret, &shares_from_generators);
    }

    fn pedersen_participants<G: Group + GroupEncoding + Default>(
        secret: &Id<G>,
        rng: &mut StdRng,
        participant_ids: &[Id<G>],
        participant_generator: ParticipantIdGenerator<'_, Id<G>>,
    ) {
        let pedersen_options = PedersenOptions {
            secret,
            blinder: None,
            secret_generator: None,
            blinder_generator: None,
        };
        let res = pedersen::split_secret_with_participant_ids_iter::<
            TestShare<G::Scalar>,
            ValueGroup<G>,
        >(
            THRESHOLD,
            LIMIT,
            &pedersen_options,
            &mut *rng,
            participant_ids.iter().copied(),
        );
        assert!(res.is_ok());
        assert_pedersen_result_verifies::<G>(&res.unwrap());

        let res = pedersen::split_secret_with_participant_generators_iter::<
            TestShare<G::Scalar>,
            ValueGroup<G>,
        >(
            THRESHOLD,
            LIMIT,
            &pedersen_options,
            rng,
            [participant_generator],
        );
        assert!(res.is_ok());
        assert_pedersen_result_verifies::<G>(&res.unwrap());
    }

    /// Asserts every share and blinder pair in `result` verifies.
    fn assert_pedersen_result_verifies<G: Group + GroupEncoding + Default>(result: &PedResult<G>) {
        for (share, blinder) in result
            .secret_shares()
            .iter()
            .zip(result.blinder_shares().iter())
        {
            assert!(
                result
                    .pedersen_verifier_set()
                    .verify_share_and_blinder(share, blinder)
                    .is_ok()
            );
        }
    }
}

fn shamir_split<G: Group + GroupEncoding + Default>(
    threshold: usize,
    limit: usize,
    secret: G::Scalar,
    rng: &mut MockRng,
) -> VsssResult<FixedArrayVsss8Of15ShareSet<TestShare<G::Scalar>, ValueGroup<G>>> {
    let secret = IdentifierPrimeField::from(secret);
    FixedArrayVsss8Of15::<TestShare<G::Scalar>, ValueGroup<G>>::split_secret(
        threshold, limit, &secret, rng,
    )
}

type FeldmanSplit<G> = (
    FixedArrayVsss8Of15ShareSet<TestShare<<G as Group>::Scalar>, ValueGroup<G>>,
    FixedArrayVsss8Of15FeldmanVerifierSet<TestShare<<G as Group>::Scalar>, ValueGroup<G>>,
);

type FeldmanSplitResult<G> = VsssResult<FeldmanSplit<G>>;

fn feldman_split<G: Group + GroupEncoding + Default>(
    threshold: usize,
    limit: usize,
    secret: G::Scalar,
    rng: &mut MockRng,
) -> FeldmanSplitResult<G> {
    let secret = IdentifierPrimeField::from(secret);
    FixedArrayVsss8Of15::split_secret_with_verifier(threshold, limit, &secret, None, rng)
}

fn pedersen_split<G: Group + GroupEncoding + Default>(
    threshold: usize,
    limit: usize,
    secret: G::Scalar,
    rng: &mut MockRng,
) -> VsssResult<FixedArrayPedersenResult8Of15<TestShare<G::Scalar>, ValueGroup<G>>> {
    let secret = IdentifierPrimeField::from(secret);
    let options = PedersenOptions {
        secret: &secret,
        blinder: None,
        secret_generator: None,
        blinder_generator: None,
    };
    FixedArrayVsss8Of15::split_secret_with_blind_verifiers(threshold, limit, &options, rng)
}
