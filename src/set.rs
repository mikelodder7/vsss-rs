//! Sets store shares and other data associated with secret sharing operations,
//! such as splitting, combining, and verifying. Sizes greater than 32 should
//! probably use `Vec` instead of fixed-size storage because of stack allocations.
use crate::*;
use generic_array::{ArrayLength, GenericArray};
use hybrid_array::{Array, ArraySize};

/// Represents a readable data store for secret shares
pub trait ReadableShareSet<S>: AsRef<[S]>
where
    S: Share,
{
    /// Convert the given shares into a field element
    fn combine(&self) -> VsssResult<S::Value> {
        let mut secret = S::Value::default();
        self.combine_in_place(&mut secret)?;
        Ok(secret)
    }

    /// Convert the given shares into a field element, writing into `out`.
    fn combine_in_place(&self, out: &mut S::Value) -> VsssResult<()> {
        let shares = self.as_ref();
        validate_share_set(shares)?;
        interpolate_in_place(shares, out)
    }
}

/// Validate that a share set has enough shares, non-zero identifiers, and no duplicate identifiers.
pub fn validate_share_set<S>(shares: &[S]) -> VsssResult<()>
where
    S: Share,
{
    if shares.len() < 2 {
        return Err(Error::SharingMinThreshold);
    }
    validate_identifiers(shares.iter().map(Share::identifier))
}

/// Reject zero identifiers, which would expose the secret, with
/// [`Error::SharingInvalidIdentifier`], then repeated ones with
/// [`Error::SharingDuplicateIdentifier`].
pub(crate) fn validate_identifiers<'a, I: ShareIdentifier + 'a>(
    ids: impl Iterator<Item = &'a I> + Clone,
) -> VsssResult<()> {
    if ids.clone().any(|id| bool::from(id.is_zero())) {
        return Err(Error::SharingInvalidIdentifier);
    }
    if has_duplicates(ids) {
        return Err(Error::SharingDuplicateIdentifier);
    }
    Ok(())
}

/// Whether any two identifiers are equal, in `O(n log n)` by sorting their
/// canonical encodings.
#[cfg(any(feature = "alloc", feature = "std"))]
fn has_duplicates<'a, I: ShareIdentifier + 'a>(ids: impl Iterator<Item = &'a I>) -> bool {
    let mut encodings: Vec<I::Serialization> = ids.map(ShareElement::serialize).collect();
    encodings.sort_unstable_by(|a, b| a.as_ref().cmp(b.as_ref()));
    encodings
        .windows(2)
        .any(|pair| matches!(pair, [a, b] if a.as_ref() == b.as_ref()))
}

/// Whether any two identifiers are equal. Without an allocator there is
/// nowhere to sort, so every pair is compared.
#[cfg(not(any(feature = "alloc", feature = "std")))]
fn has_duplicates<'a, I: ShareIdentifier + 'a>(ids: impl Iterator<Item = &'a I> + Clone) -> bool {
    ids.clone()
        .enumerate()
        .any(|(i, a)| ids.clone().skip(i + 1).any(|b| a == b))
}

/// Represents a data store for secret shares
pub trait WriteableShareSet<S>: ReadableShareSet<S> + AsMut<[S]>
where
    S: Share,
{
    /// Create a new writable share set
    fn create(size_hint: usize) -> Self;
}

impl<S, B: AsRef<[S]>> ReadableShareSet<S> for B where S: Share {}

/// Every slice-backed [`Polynomial`] container stores shares the same way it
/// stores coefficients, so it is a writeable share set too.
impl<S, P> WriteableShareSet<S> for P
where
    S: Share,
    P: Polynomial<S> + AsRef<[S]> + AsMut<[S]>,
{
    fn create(size_hint: usize) -> Self {
        <P as Polynomial<S>>::create(size_hint)
    }
}

/// Combine an iterator of owned shares into a secret.
///
/// All shares yielded by the iterator are retained until interpolation completes.
#[cfg(any(feature = "alloc", feature = "std"))]
pub fn combine_iter<S>(shares: impl IntoIterator<Item = S>) -> VsssResult<S::Value>
where
    S: Share,
{
    let shares: Vec<_> = shares.into_iter().collect();
    shares.combine()
}

/// Combine an iterator of owned shares into a secret, writing into `out`.
///
/// All shares yielded by the iterator are retained until interpolation completes.
#[cfg(any(feature = "alloc", feature = "std"))]
pub fn combine_iter_in_place<S>(
    shares: impl IntoIterator<Item = S>,
    out: &mut S::Value,
) -> VsssResult<()>
where
    S: Share,
{
    let shares: Vec<_> = shares.into_iter().collect();
    shares.combine_in_place(out)
}

/// Combine exactly `share_count` shares from an asynchronous stream into a secret.
///
/// Returns [`Error::NotEnoughShares`] if the stream ends before yielding
/// `share_count` shares. Items after `share_count` are left in the stream.
#[cfg(feature = "stream")]
#[cfg_attr(docsrs, doc(cfg(feature = "stream")))]
pub async fn combine_stream<S>(
    share_count: usize,
    shares: impl futures_core::Stream<Item = S>,
) -> VsssResult<S::Value>
where
    S: Share,
{
    if share_count < 2 {
        return Err(Error::SharingMinThreshold);
    }
    let shares = collect_stream_exact(share_count, shares, Error::NotEnoughShares).await?;
    shares.combine()
}

/// Combine exactly `share_count` shares from an asynchronous stream, writing into `out`.
///
/// Returns [`Error::NotEnoughShares`] if the stream ends before yielding
/// `share_count` shares. Items after `share_count` are left in the stream.
#[cfg(feature = "stream")]
#[cfg_attr(docsrs, doc(cfg(feature = "stream")))]
pub async fn combine_stream_in_place<S>(
    share_count: usize,
    shares: impl futures_core::Stream<Item = S>,
    out: &mut S::Value,
) -> VsssResult<()>
where
    S: Share,
{
    if share_count < 2 {
        return Err(Error::SharingMinThreshold);
    }
    let shares = collect_stream_exact(share_count, shares, Error::NotEnoughShares).await?;
    shares.combine_in_place(out)
}

fn interpolate_in_place<S>(shares: &[S], secret: &mut S::Value) -> VsssResult<()>
where
    S: Share,
{
    *secret = S::Value::default();
    // Calculate Lagrange interpolation.
    for (i, x_i) in shares.iter().enumerate() {
        let mut num = S::Identifier::one();
        let mut den = S::Identifier::one();
        for (j, x_j) in shares.iter().enumerate() {
            if i == j {
                continue;
            }

            // x_j / (x_j - x_i) * ...
            let d = x_j.identifier().as_ref().clone() - x_i.identifier().as_ref();
            *den.as_mut() *= d;
            *num.as_mut() *= x_j.identifier().as_ref();
        }

        let den = den.invert()?;
        let basis: S::Identifier = (num.as_ref().clone() * den.as_ref()).into();
        let t = x_i.value().clone() * &basis;
        *secret.as_mut() += t.as_ref();
    }

    Ok(())
}

/// Objects that represent the ability to verify Shamir shares using
/// Feldman verifiers.
///
/// The backing slice holds the generator at index 0 and the polynomial
/// commitments after it.
pub trait FeldmanVerifierSet<S, G>: Sized + AsRef<[G]> + AsMut<[G]>
where
    S: Share,
    G: ShareVerifier<S>,
{
    /// Create a new verifier set
    fn empty_feldman_set_with_capacity(size_hint: usize, generator: G) -> Self;

    /// Create a verifier set from an existing set of verifiers and generator
    fn feldman_set_with_generator_and_verifiers(generator: G, verifiers: &[G]) -> Self {
        let mut set = Self::empty_feldman_set_with_capacity(verifiers.len(), generator);
        set.verifiers_mut().copy_from_slice(verifiers);
        set
    }

    /// The generator used for the verifiers
    fn generator(&self) -> G {
        self.as_ref()[0]
    }

    /// The verifiers
    fn verifiers(&self) -> &[G] {
        &self.as_ref()[1..]
    }

    /// The writable verifiers
    fn verifiers_mut(&mut self) -> &mut [G] {
        &mut self.as_mut()[1..]
    }

    /// Evaluate this verifier set at a share identifier.
    fn evaluate_verifier_at(&self, identifier: &S::Identifier) -> VsssResult<G> {
        if identifier.is_zero().into() {
            return Err(Error::InvalidShare);
        }
        if self.generator().is_zero().into() {
            return Err(Error::InvalidGenerator("Generator is identity"));
        }

        evaluate_commitments_at::<S, G>(self.verifiers(), identifier)
    }

    /// Verify a share with this set
    fn verify_share(&self, share: &S) -> VsssResult<()> {
        if share.value().is_zero().into() {
            return Err(Error::InvalidShare);
        }

        let rhs = self.evaluate_verifier_at(share.identifier())?;
        let lhs = self.generator() * share.value();

        let res: G = rhs - lhs;

        if res.is_zero().into() {
            Ok(())
        } else {
            Err(Error::InvalidShare)
        }
    }
}

/// Objects that represent the ability to verify Shamir shares using
/// Pedersen verifiers.
///
/// The backing slice holds the secret generator at index 0, the blinder
/// generator at index 1, and the blinded commitments after them.
pub trait PedersenVerifierSet<S, G>: Sized + AsRef<[G]> + AsMut<[G]>
where
    S: Share,
    G: ShareVerifier<S>,
{
    /// Create a new verifier set
    fn empty_pedersen_set_with_capacity(
        size_hint: usize,
        secret_generator: G,
        blinder_generator: G,
    ) -> Self;

    /// Create a verifier set from an existing set of verifiers and generators
    fn pedersen_set_with_generators_and_verifiers(
        secret_generator: G,
        blinder_generator: G,
        verifiers: &[G],
    ) -> Self {
        let mut set = Self::empty_pedersen_set_with_capacity(
            verifiers.len(),
            secret_generator,
            blinder_generator,
        );
        set.blind_verifiers_mut().copy_from_slice(verifiers);
        set
    }

    /// The generator used for the verifiers of secrets
    fn secret_generator(&self) -> G {
        self.as_ref()[0]
    }

    /// The generator used for the verifiers of blinders
    fn blinder_generator(&self) -> G {
        self.as_ref()[1]
    }

    /// The verifiers
    fn blind_verifiers(&self) -> &[G] {
        &self.as_ref()[2..]
    }

    /// The writable verifiers
    fn blind_verifiers_mut(&mut self) -> &mut [G] {
        &mut self.as_mut()[2..]
    }

    /// Evaluate this verifier set at a share identifier.
    fn evaluate_verifier_at(&self, identifier: &S::Identifier) -> VsssResult<G> {
        if identifier.is_zero().into() {
            return Err(Error::InvalidShare);
        }
        if (self.secret_generator().is_zero() | self.blinder_generator().is_zero()).into() {
            return Err(Error::InvalidGenerator(
                "Generator or Blind generator is an identity",
            ));
        }

        evaluate_commitments_at::<S, G>(self.blind_verifiers(), identifier)
    }

    /// Verify a share and blinder with this set
    fn verify_share_and_blinder(&self, share: &S, blinder: &S) -> VsssResult<()> {
        if (share.value().is_zero() | blinder.value().is_zero()).into() {
            return Err(Error::InvalidShare);
        }

        let rhs = self.evaluate_verifier_at(share.identifier())?;
        let g: G = self.secret_generator() * share.value();
        let h: G = self.blinder_generator() * blinder.value();

        let res = rhs - g - h;

        if res.is_zero().into() {
            Ok(())
        } else {
            Err(Error::InvalidShare)
        }
    }
}

/// Horner evaluation of the commitment polynomial at `identifier`. The
/// multiplications run in sequence rather than as one simultaneous
/// multi-scalar multiplication; the inputs are all public.
fn evaluate_commitments_at<S, G>(commitments: &[G], identifier: &S::Identifier) -> VsssResult<G>
where
    S: Share,
    G: ShareVerifier<S>,
{
    let [first, rest @ ..] = commitments else {
        return Err(Error::InvalidSizeRequest);
    };

    let mut i = S::Identifier::one();
    let mut rhs = *first;
    for v in rest {
        *i.as_mut() *= identifier.as_ref();
        rhs += *v * &i;
    }
    Ok(rhs)
}

/// Overwrite the front of `set` with `leading`.
fn with_leading<G: Copy, T: AsMut<[G]>>(mut set: T, leading: &[G]) -> T {
    set.as_mut()[..leading.len()].copy_from_slice(leading);
    set
}

impl<S: Share, G: ShareVerifier<S>, const L: usize> FeldmanVerifierSet<S, G> for [G; L] {
    fn empty_feldman_set_with_capacity(_size_hint: usize, generator: G) -> Self {
        with_leading([G::default(); L], &[generator])
    }
}

impl<S: Share, G: ShareVerifier<S>, L: ArrayLength> FeldmanVerifierSet<S, G>
    for GenericArray<G, L>
{
    fn empty_feldman_set_with_capacity(_size_hint: usize, generator: G) -> Self {
        with_leading(Self::default(), &[generator])
    }
}

impl<S: Share, G: ShareVerifier<S>, L: ArraySize> FeldmanVerifierSet<S, G> for Array<G, L> {
    fn empty_feldman_set_with_capacity(_size_hint: usize, generator: G) -> Self {
        with_leading(Self::default(), &[generator])
    }
}

#[cfg(any(feature = "alloc", feature = "std"))]
impl<S: Share, G: ShareVerifier<S>> FeldmanVerifierSet<S, G> for Vec<G> {
    fn empty_feldman_set_with_capacity(size_hint: usize, generator: G) -> Self {
        vec![generator; size_hint + 1]
    }
}

impl<S: Share, G: ShareVerifier<S>, const L: usize> PedersenVerifierSet<S, G> for [G; L] {
    fn empty_pedersen_set_with_capacity(
        _size_hint: usize,
        secret_generator: G,
        blinder_generator: G,
    ) -> Self {
        with_leading([G::default(); L], &[secret_generator, blinder_generator])
    }
}

impl<S: Share, G: ShareVerifier<S>, L: ArrayLength> PedersenVerifierSet<S, G>
    for GenericArray<G, L>
{
    fn empty_pedersen_set_with_capacity(
        _size_hint: usize,
        secret_generator: G,
        blinder_generator: G,
    ) -> Self {
        with_leading(Self::default(), &[secret_generator, blinder_generator])
    }
}

impl<S: Share, G: ShareVerifier<S>, L: ArraySize> PedersenVerifierSet<S, G> for Array<G, L> {
    fn empty_pedersen_set_with_capacity(
        _size_hint: usize,
        secret_generator: G,
        blinder_generator: G,
    ) -> Self {
        with_leading(Self::default(), &[secret_generator, blinder_generator])
    }
}

#[cfg(any(feature = "alloc", feature = "std"))]
impl<S: Share, G: ShareVerifier<S>> PedersenVerifierSet<S, G> for Vec<G> {
    fn empty_pedersen_set_with_capacity(
        size_hint: usize,
        secret_generator: G,
        blinder_generator: G,
    ) -> Self {
        with_leading(vec![blinder_generator; size_hint + 2], &[secret_generator])
    }
}

#[cfg(test)]
mod tests {
    use super::{
        FeldmanVerifierSet, PedersenVerifierSet, ReadableShareSet, WriteableShareSet,
        validate_identifiers, validate_share_set,
    };
    use crate::{Error, IdentifierPrimeField, PrimeFieldShare, Share, ShareElement, ValueGroup};
    use generic_array::{GenericArray, typenum::U4 as GenericU4};
    use hybrid_array::{Array, typenum::U4 as HybridU4};
    use k256::{ProjectivePoint, Scalar};
    use std::{vec, vec::Vec};

    type TestShare = PrimeFieldShare<Scalar>;
    type TestVerifier = ValueGroup<ProjectivePoint>;

    fn share(identifier: u64, value: u64) -> TestShare {
        TestShare::with_identifier_and_value(
            IdentifierPrimeField(Scalar::from(identifier)),
            IdentifierPrimeField(Scalar::from(value)),
        )
    }

    fn verifier(value: u64) -> TestVerifier {
        ValueGroup(ProjectivePoint::GENERATOR * Scalar::from(value))
    }

    #[test]
    fn writable_share_sets_create_default_storage() {
        let array = <[TestShare; 3] as WriteableShareSet<TestShare>>::create(99);
        assert_eq!(array.len(), 3);

        let generic =
            <GenericArray<TestShare, GenericU4> as WriteableShareSet<TestShare>>::create(99);
        assert_eq!(generic.len(), 4);

        let hybrid = <Array<TestShare, HybridU4> as WriteableShareSet<TestShare>>::create(99);
        assert_eq!(hybrid.len(), 4);

        let vec = <Vec<TestShare> as WriteableShareSet<TestShare>>::create(4);
        assert_eq!(vec.len(), 4);
    }

    #[test]
    fn combine_iterator_entrypoints_work() {
        let shares = [share(1, 45), share(2, 47)];
        let expected = IdentifierPrimeField(Scalar::from(43u64));

        assert_eq!(super::combine_iter(shares), Ok(expected));

        let mut out = IdentifierPrimeField::default();
        super::combine_iter_in_place(shares, &mut out).unwrap();
        assert_eq!(out, expected);
    }

    #[cfg(feature = "stream")]
    #[test]
    fn combine_stream_entrypoints_are_exact_and_report_errors() {
        use crate::tests::utils::{TestStream, block_on};

        let shares = [share(1, 45), share(2, 47), share(3, 49)];
        let expected = IdentifierPrimeField(Scalar::from(43u64));
        let stream = TestStream::new(shares.into_iter());
        assert_eq!(block_on(super::combine_stream(2, stream)), Ok(expected));

        let stream = TestStream::new(shares.into_iter());
        let mut out = IdentifierPrimeField::default();
        block_on(super::combine_stream_in_place(2, stream, &mut out)).unwrap();
        assert_eq!(out, expected);

        let stream = TestStream::new(shares[..2].iter().cloned());
        assert_eq!(
            block_on(super::combine_stream(3, stream)),
            Err(Error::NotEnoughShares)
        );

        let stream = TestStream::new([share(1, 45), share(1, 47)].into_iter());
        assert_eq!(
            block_on(super::combine_stream(2, stream)),
            Err(Error::SharingDuplicateIdentifier)
        );
    }

    #[test]
    fn readable_share_set_combine_handles_success_and_errors() {
        let good = vec![share(1, 7), share(2, 7), share(3, 7)];
        assert_eq!(validate_share_set(&good), Ok(()));
        assert_eq!(good.combine(), Ok(IdentifierPrimeField(Scalar::from(7u64))));

        let mut out = IdentifierPrimeField(Scalar::from(99u64));
        assert_eq!(good.combine_in_place(&mut out), Ok(()));
        assert_eq!(out, IdentifierPrimeField(Scalar::from(7u64)));

        let mut out = IdentifierPrimeField(Scalar::from(99u64));
        assert_eq!(
            vec![share(1, 7)].combine_in_place(&mut out),
            Err(Error::SharingMinThreshold)
        );
        assert_eq!(out, IdentifierPrimeField(Scalar::from(99u64)));

        assert_eq!(vec![share(1, 7)].combine(), Err(Error::SharingMinThreshold));
        assert_eq!(
            validate_share_set(&[share(1, 7)]),
            Err(Error::SharingMinThreshold)
        );
        assert_eq!(
            vec![share(0, 7), share(2, 7)].combine(),
            Err(Error::SharingInvalidIdentifier)
        );
        assert_eq!(
            vec![share(1, 7), share(1, 8)].combine(),
            Err(Error::SharingDuplicateIdentifier)
        );
    }

    #[test]
    fn validate_identifiers_rejects_zero_first_then_duplicates() {
        let id = |n: u64| IdentifierPrimeField(Scalar::from(n));
        let ids = |ns: &[u64]| ns.iter().map(|&n| id(n)).collect::<Vec<_>>();
        assert_eq!(validate_identifiers(ids(&[3, 1, 2]).iter()), Ok(()));
        assert_eq!(validate_identifiers(ids(&[]).iter()), Ok(()));
        assert_eq!(
            validate_identifiers(ids(&[3, 1, 3]).iter()),
            Err(Error::SharingDuplicateIdentifier)
        );
        // A zero identifier is reported even when there is also a repeat.
        assert_eq!(
            validate_identifiers(ids(&[1, 1, 0]).iter()),
            Err(Error::SharingInvalidIdentifier)
        );
    }

    #[test]
    fn feldman_sets_expose_generator_and_verifiers_for_every_container() {
        let mut array = [verifier(9), verifier(1), verifier(2)];
        assert_eq!(
            FeldmanVerifierSet::<TestShare, _>::generator(&array),
            verifier(9)
        );
        assert_eq!(
            FeldmanVerifierSet::<TestShare, _>::verifiers(&array),
            &[verifier(1), verifier(2)]
        );
        FeldmanVerifierSet::<TestShare, _>::verifiers_mut(&mut array)[0] = verifier(3);
        assert_eq!(array[1], verifier(3));

        let empty = <[TestVerifier; 3] as FeldmanVerifierSet<TestShare, _>>::empty_feldman_set_with_capacity(
            2,
            verifier(4),
        );
        assert_eq!(empty, [verifier(4), verifier(0), verifier(0)]);

        let from_verifiers = <[TestVerifier; 3] as FeldmanVerifierSet<TestShare, _>>::feldman_set_with_generator_and_verifiers(
            verifier(6),
            &[verifier(7), verifier(8)],
        );
        assert_eq!(from_verifiers, [verifier(6), verifier(7), verifier(8)]);

        let generic = <GenericArray<TestVerifier, GenericU4> as FeldmanVerifierSet<TestShare, _>>::feldman_set_with_generator_and_verifiers(
            verifier(1),
            &[verifier(2), verifier(3), verifier(4)],
        );
        assert_eq!(
            FeldmanVerifierSet::<TestShare, _>::generator(&generic),
            verifier(1)
        );
        assert_eq!(
            FeldmanVerifierSet::<TestShare, _>::verifiers(&generic),
            &[verifier(2), verifier(3), verifier(4)]
        );

        let hybrid = <Array<TestVerifier, HybridU4> as FeldmanVerifierSet<TestShare, _>>::feldman_set_with_generator_and_verifiers(
            verifier(1),
            &[verifier(2), verifier(3), verifier(4)],
        );
        assert_eq!(
            FeldmanVerifierSet::<TestShare, _>::generator(&hybrid),
            verifier(1)
        );
        assert_eq!(
            FeldmanVerifierSet::<TestShare, _>::verifiers(&hybrid),
            &[verifier(2), verifier(3), verifier(4)]
        );

        let mut vec = <Vec<TestVerifier> as FeldmanVerifierSet<TestShare, _>>::empty_feldman_set_with_capacity(
            2,
            verifier(3),
        );
        assert_eq!(vec, vec![verifier(3); 3]);
        FeldmanVerifierSet::<TestShare, _>::verifiers_mut(&mut vec)[0] = verifier(4);
        assert_eq!(
            FeldmanVerifierSet::<TestShare, _>::verifiers(&vec),
            &[verifier(4), verifier(3)]
        );
    }

    #[test]
    fn pedersen_sets_expose_generators_and_verifiers_for_every_container() {
        let mut array = [verifier(9), verifier(8), verifier(1), verifier(2)];
        assert_eq!(
            PedersenVerifierSet::<TestShare, _>::secret_generator(&array),
            verifier(9)
        );
        assert_eq!(
            PedersenVerifierSet::<TestShare, _>::blinder_generator(&array),
            verifier(8)
        );
        assert_eq!(
            PedersenVerifierSet::<TestShare, _>::blind_verifiers(&array),
            &[verifier(1), verifier(2)]
        );
        PedersenVerifierSet::<TestShare, _>::blind_verifiers_mut(&mut array)[0] = verifier(3);
        assert_eq!(array[2], verifier(3));

        let empty = <[TestVerifier; 4] as PedersenVerifierSet<TestShare, _>>::empty_pedersen_set_with_capacity(
            2,
            verifier(7),
            verifier(6),
        );
        assert_eq!(empty, [verifier(7), verifier(6), verifier(0), verifier(0)]);

        let generic = <GenericArray<TestVerifier, GenericU4> as PedersenVerifierSet<
            TestShare,
            _,
        >>::pedersen_set_with_generators_and_verifiers(
            verifier(7),
            verifier(6),
            &[verifier(5), verifier(4)],
        );
        assert_eq!(
            PedersenVerifierSet::<TestShare, _>::secret_generator(&generic),
            verifier(7)
        );
        assert_eq!(
            PedersenVerifierSet::<TestShare, _>::blinder_generator(&generic),
            verifier(6)
        );
        assert_eq!(
            PedersenVerifierSet::<TestShare, _>::blind_verifiers(&generic),
            &[verifier(5), verifier(4)]
        );

        let hybrid = <Array<TestVerifier, HybridU4> as PedersenVerifierSet<TestShare, _>>::pedersen_set_with_generators_and_verifiers(
            verifier(5),
            verifier(4),
            &[verifier(3), verifier(2)],
        );
        assert_eq!(
            PedersenVerifierSet::<TestShare, _>::secret_generator(&hybrid),
            verifier(5)
        );
        assert_eq!(
            PedersenVerifierSet::<TestShare, _>::blinder_generator(&hybrid),
            verifier(4)
        );
        assert_eq!(
            PedersenVerifierSet::<TestShare, _>::blind_verifiers(&hybrid),
            &[verifier(3), verifier(2)]
        );

        let mut vec = <Vec<TestVerifier> as PedersenVerifierSet<TestShare, _>>::empty_pedersen_set_with_capacity(
            2,
            verifier(8),
            verifier(9),
        );
        assert_eq!(
            vec,
            vec![verifier(8), verifier(9), verifier(9), verifier(9)]
        );
        PedersenVerifierSet::<TestShare, _>::blind_verifiers_mut(&mut vec)[1] = verifier(10);
        assert_eq!(
            PedersenVerifierSet::<TestShare, _>::blind_verifiers(&vec),
            &[verifier(9), verifier(10)]
        );
    }

    #[test]
    fn verifier_sets_return_errors_for_invalid_inputs() {
        let feldman = vec![TestVerifier::identity(), verifier(1)];
        assert_eq!(
            FeldmanVerifierSet::<TestShare, _>::verify_share(&feldman, &share(0, 7)),
            Err(Error::InvalidShare)
        );
        assert_eq!(
            FeldmanVerifierSet::<TestShare, _>::verify_share(&feldman, &share(1, 7)),
            Err(Error::InvalidGenerator("Generator is identity"))
        );
        assert_eq!(
            FeldmanVerifierSet::<TestShare, _>::verify_share(&feldman, &share(1, 0)),
            Err(Error::InvalidShare)
        );
        assert_eq!(
            FeldmanVerifierSet::<TestShare, _>::evaluate_verifier_at(
                &vec![verifier(1)],
                &IdentifierPrimeField(Scalar::from(2u64))
            ),
            Err(Error::InvalidSizeRequest)
        );

        let pedersen = vec![TestVerifier::identity(), verifier(8), verifier(1)];
        assert_eq!(
            PedersenVerifierSet::<TestShare, _>::verify_share_and_blinder(
                &pedersen,
                &share(1, 7),
                &share(1, 3)
            ),
            Err(Error::InvalidGenerator(
                "Generator or Blind generator is an identity"
            ))
        );
        let pedersen = vec![verifier(8), TestVerifier::identity(), verifier(1)];
        assert_eq!(
            PedersenVerifierSet::<TestShare, _>::verify_share_and_blinder(
                &pedersen,
                &share(1, 7),
                &share(1, 3)
            ),
            Err(Error::InvalidGenerator(
                "Generator or Blind generator is an identity"
            ))
        );
        assert_eq!(
            PedersenVerifierSet::<TestShare, _>::verify_share_and_blinder(
                &pedersen,
                &share(1, 0),
                &share(1, 3)
            ),
            Err(Error::InvalidShare)
        );
    }

    #[test]
    fn verifier_sets_evaluate_at_identifier() {
        let id = IdentifierPrimeField(Scalar::from(3u64));
        let feldman = vec![verifier(1), verifier(5), verifier(2)];
        assert_eq!(
            FeldmanVerifierSet::<TestShare, _>::evaluate_verifier_at(&feldman, &id),
            Ok(verifier(11))
        );
        assert_eq!(
            FeldmanVerifierSet::<TestShare, _>::evaluate_verifier_at(
                &feldman,
                &IdentifierPrimeField::zero()
            ),
            Err(Error::InvalidShare)
        );

        let pedersen = vec![verifier(1), verifier(2), verifier(5), verifier(2)];
        assert_eq!(
            PedersenVerifierSet::<TestShare, _>::evaluate_verifier_at(&pedersen, &id),
            Ok(verifier(11))
        );
        assert_eq!(
            PedersenVerifierSet::<TestShare, _>::evaluate_verifier_at(
                &pedersen,
                &IdentifierPrimeField::zero()
            ),
            Err(Error::InvalidShare)
        );
    }

    #[test]
    fn verifier_sets_accept_consistent_shares() {
        // Commitments to f(x) = 7 + 2x with generator G: [G, 7G, 2G].
        let feldman = vec![verifier(1), verifier(7), verifier(2)];
        assert_eq!(
            FeldmanVerifierSet::<TestShare, _>::verify_share(&feldman, &share(3, 13)),
            Ok(())
        );
        assert_eq!(
            FeldmanVerifierSet::<TestShare, _>::verify_share(&feldman, &share(3, 14)),
            Err(Error::InvalidShare)
        );

        // Pedersen commitments with G and H = 2G to f(x) = 7 + 2x blinded by
        // g(x) = 3 + x: [G, H, 7G + 3H, 2G + H].
        let pedersen = vec![verifier(1), verifier(2), verifier(13), verifier(4)];
        assert_eq!(
            PedersenVerifierSet::<TestShare, _>::verify_share_and_blinder(
                &pedersen,
                &share(3, 13),
                &share(3, 6)
            ),
            Ok(())
        );
        assert_eq!(
            PedersenVerifierSet::<TestShare, _>::verify_share_and_blinder(
                &pedersen,
                &share(3, 13),
                &share(3, 7)
            ),
            Err(Error::InvalidShare)
        );
    }
}
