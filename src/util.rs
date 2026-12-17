/*
    Copyright Michael Lodder. All Rights Reserved.
    SPDX-License-Identifier: Apache-2.0
*/

#[cfg(any(feature = "alloc", feature = "std"))]
use crate::{Error, Vec, VsssResult};
#[cfg(feature = "stream")]
use futures_core::Stream;

#[cfg(feature = "stream")]
pub(crate) async fn collect_stream_exact<T>(
    count: usize,
    stream: impl Stream<Item = T>,
    exhausted: Error,
) -> VsssResult<Vec<T>> {
    let mut stream = core::pin::pin!(stream);
    let mut items = Vec::with_capacity(count);
    for _ in 0..count {
        let item = core::future::poll_fn(|cx| stream.as_mut().poll_next(cx))
            .await
            .ok_or(exhausted)?;
        items.push(item);
    }
    Ok(items)
}

/// Checks the shape of byte shares before combining them: at least two
/// shares, each at least two bytes (an identifier byte plus one value byte),
/// all the same length.
#[cfg(any(feature = "alloc", feature = "std"))]
pub(crate) fn are_shares_valid(shares: &[Vec<u8>]) -> VsssResult<()> {
    let [first, rest @ ..] = shares else {
        return Err(Error::SharingMinThreshold);
    };
    if rest.is_empty() {
        return Err(Error::SharingMinThreshold);
    }
    if first.len() < 2 || rest.iter().any(|share| share.len() != first.len()) {
        return Err(Error::InvalidShare);
    }
    Ok(())
}

/// Uniform non-zero sample in `1..=modulus` from a 32-bit RNG word.
///
/// Used by small-field share-identifier samplers (GF(256) with
/// `modulus = 255`, GF(16) with `modulus = 15`) where the zero element
/// is reserved for the secret and must never be produced. Modulo bias
/// is `(2^32 mod modulus) / 2^32` — at most ~2^-32, cryptographically
/// negligible for public identifiers.
#[inline]
pub(crate) fn uniform_nonzero_u8(bits: u32, modulus: u32) -> u8 {
    (bits % modulus + 1) as u8
}

/// Branch-free field-bounded add: returns `a + b` if the sum is in
/// `0..field_size`, otherwise `0`.
///
/// The zero return is a halt marker: `ParticipantIdGeneratorCollection::iter`
/// detects a zero identifier via `is_zero()` and ends the current
/// generator. Used by small-field `ShareIdentifier::inc` implementations
/// to terminate the sequential x-identifier stream at field exhaustion
/// instead of silently emitting duplicates (audit finding #3).
///
/// `field_size` is `u16` to cover the full `1..=256` range needed for
/// GF(256); the GF(16) caller passes `16`.
#[inline]
pub(crate) fn field_bounded_add(a: u8, b: u8, field_size: u16) -> u8 {
    let sum = a as u16 + b as u16;
    let in_range = ((sum < field_size) as u8).wrapping_neg();
    (sum as u8) & in_range
}

#[cfg(test)]
mod tests {
    use super::{field_bounded_add, uniform_nonzero_u8};

    #[cfg(any(feature = "alloc", feature = "std"))]
    #[test]
    fn are_shares_valid_checks_count_and_lengths() {
        use super::are_shares_valid;
        use crate::Error;
        assert_eq!(are_shares_valid(&[]), Err(Error::SharingMinThreshold));
        assert_eq!(
            are_shares_valid(&[vec![1, 2]]),
            Err(Error::SharingMinThreshold)
        );
        assert_eq!(
            are_shares_valid(&[vec![1], vec![2]]),
            Err(Error::InvalidShare)
        );
        assert_eq!(
            are_shares_valid(&[vec![1, 2], vec![2, 3, 4]]),
            Err(Error::InvalidShare)
        );
        assert_eq!(are_shares_valid(&[vec![1, 2], vec![2, 3]]), Ok(()));
    }

    #[test]
    fn uniform_nonzero_u8_maps_into_one_through_modulus() {
        assert_eq!(uniform_nonzero_u8(0, 15), 1);
        assert_eq!(uniform_nonzero_u8(14, 15), 15);
        assert_eq!(uniform_nonzero_u8(15, 15), 1);
        assert_eq!(uniform_nonzero_u8(u32::MAX, 255), 1);
    }

    #[test]
    fn field_bounded_add_returns_zero_on_exhaustion() {
        assert_eq!(field_bounded_add(1, 2, 16), 3);
        assert_eq!(field_bounded_add(14, 1, 16), 15);
        assert_eq!(field_bounded_add(15, 1, 16), 0);
        assert_eq!(field_bounded_add(255, 1, 256), 0);
    }
}
