/*
    Copyright Michael Lodder. All Rights Reserved.
    SPDX-License-Identifier: Apache-2.0
*/

use crate::{IdentifierPrimeField, PrimeFieldShare, Share, ValueGroup};
use k256::{ProjectivePoint, Scalar};
use rand_core::{Infallible, SeedableRng, TryCryptoRng, TryRng};

/// The k256 share most unit tests split.
pub type TestShare = PrimeFieldShare<Scalar>;
/// The k256 verifier most unit tests commit with.
pub type TestVerifier = ValueGroup<ProjectivePoint>;

/// A k256 field element from a small integer.
pub fn id(value: u64) -> IdentifierPrimeField<Scalar> {
    IdentifierPrimeField(Scalar::from(value))
}

/// A k256 share from small integers.
pub fn share(identifier: u64, value: u64) -> TestShare {
    TestShare::with_identifier_and_value(id(identifier), id(value))
}

#[cfg(feature = "stream")]
use core::{
    future::Future,
    pin::Pin,
    task::{Context, Poll, Waker},
};
#[cfg(feature = "stream")]
use futures_core::Stream;

#[cfg(feature = "stream")]
pub fn block_on<F: Future>(future: F) -> F::Output {
    let waker = Waker::noop();
    let mut context = Context::from_waker(waker);
    let mut future = core::pin::pin!(future);
    loop {
        if let Poll::Ready(output) = future.as_mut().poll(&mut context) {
            return output;
        }
    }
}

#[cfg(feature = "stream")]
pub struct TestStream<I> {
    iter: I,
    pending: bool,
}

#[cfg(feature = "stream")]
impl<I> TestStream<I> {
    pub fn new(iter: I) -> Self {
        Self {
            iter,
            pending: true,
        }
    }
}

#[cfg(feature = "stream")]
impl<I> Stream for TestStream<I>
where
    I: Iterator + Unpin,
{
    type Item = I::Item;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        if self.pending {
            self.pending = false;
            cx.waker().wake_by_ref();
            Poll::Pending
        } else {
            self.pending = true;
            Poll::Ready(self.iter.next())
        }
    }
}

pub struct MockRng(rand_xorshift::XorShiftRng);

impl Default for MockRng {
    fn default() -> Self {
        Self::from_seed([7u8; 16])
    }
}

impl SeedableRng for MockRng {
    type Seed = [u8; 16];

    fn from_seed(seed: Self::Seed) -> Self {
        Self(rand_xorshift::XorShiftRng::from_seed(seed))
    }
}

impl TryCryptoRng for MockRng {}

impl TryRng for MockRng {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        self.0.try_next_u32()
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        self.0.try_next_u64()
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Self::Error> {
        self.0.try_fill_bytes(dest)
    }
}

/// Wraps a value so TOML, which needs a table at the top level, can
/// serialize any type.
#[cfg(feature = "serde")]
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(bound(
    serialize = "T: serde::Serialize",
    deserialize = "T: serde::de::DeserializeOwned"
))]
struct TomlTable<T> {
    value: T,
}

/// Round-trip `value` through every serde format the crate tests: json,
/// postcard, cbor, bare, toml, and yaml.
#[cfg(feature = "serde")]
pub fn assert_serde_round_trip<T>(value: &T)
where
    T: serde::Serialize + serde::de::DeserializeOwned + PartialEq + core::fmt::Debug,
{
    assert_serde_round_trip_by(value, |a, b| assert_eq!(a, b));
}

/// Like [`assert_serde_round_trip`] for types without `PartialEq`:
/// `check(decoded, original)` must assert the two are equal.
#[cfg(feature = "serde")]
pub fn assert_serde_round_trip_by<T>(value: &T, check: impl Fn(&T, &T))
where
    T: serde::Serialize + serde::de::DeserializeOwned,
{
    let json = serde_json::to_string(value).expect("json");
    check(&serde_json::from_str::<T>(&json).expect("json"), value);

    let bytes = postcard::to_stdvec(value).expect("postcard");
    check(&postcard::from_bytes::<T>(&bytes).expect("postcard"), value);

    let cbor = serde_cbor_2::to_vec(value).expect("cbor");
    check(&serde_cbor_2::from_slice::<T>(&cbor).expect("cbor"), value);

    let bare = serde_bare::to_vec(value).expect("bare");
    check(&serde_bare::from_slice::<T>(&bare).expect("bare"), value);

    let toml = toml::to_string(&TomlTable { value }).expect("toml");
    check(
        &toml::from_str::<TomlTable<T>>(&toml).expect("toml").value,
        value,
    );

    let yaml = yaml_serde::to_string(value).expect("yaml");
    check(&yaml_serde::from_str::<T>(&yaml).expect("yaml"), value);
}
