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

/// One binary operator for a `GF(2^K)` newtype in all four value/reference
/// combinations plus both assignment forms, every one routed through
/// `$inner: fn(u8, u8) -> u8` on the raw bytes. Calling the byte operation
/// by path (never by operator) keeps `clippy::suspicious_arithmetic_impl`
/// quiet without an `allow`: in a characteristic-2 field addition and
/// subtraction really are XOR.
macro_rules! binary_field_binop {
    (
        $(#[$doc:meta])*
        $name:ident, $op:ident :: $method:ident, $assign:ident :: $assign_method:ident, $inner:path
    ) => {
        $(#[$doc])*
        impl ::core::ops::$op for $name {
            type Output = Self;

            fn $method(self, rhs: Self) -> Self {
                Self($inner(self.0, rhs.0))
            }
        }

        $(#[$doc])*
        impl ::core::ops::$op<&$name> for $name {
            type Output = $name;

            fn $method(self, rhs: &$name) -> $name {
                ::core::ops::$op::$method(self, *rhs)
            }
        }

        $(#[$doc])*
        impl ::core::ops::$op<$name> for &$name {
            type Output = $name;

            fn $method(self, rhs: $name) -> $name {
                ::core::ops::$op::$method(*self, rhs)
            }
        }

        $(#[$doc])*
        impl ::core::ops::$op<&$name> for &$name {
            type Output = $name;

            fn $method(self, rhs: &$name) -> $name {
                ::core::ops::$op::$method(*self, *rhs)
            }
        }

        $(#[$doc])*
        impl ::core::ops::$assign for $name {
            fn $assign_method(&mut self, rhs: Self) {
                *self = ::core::ops::$op::$method(*self, rhs);
            }
        }

        $(#[$doc])*
        impl ::core::ops::$assign<&$name> for $name {
            fn $assign_method(&mut self, rhs: &$name) {
                *self = ::core::ops::$op::$method(*self, *rhs);
            }
        }
    };
}

/// Lossy `From` conversions between a `GF(2^K)` newtype and the wider
/// unsigned integers: into the field keeps the low byte, out of the field
/// widens.
macro_rules! binary_field_int_conversions {
    ($name:ident; $($int:ty),+ $(,)?) => {
        $(
            impl From<$int> for $name {
                fn from(val: $int) -> Self {
                    Self(val as u8)
                }
            }

            impl From<$name> for $int {
                fn from(val: $name) -> $int {
                    val.0 as $int
                }
            }
        )+
    };
}

/// A binary field `GF(2^K)` stored in a `u8` ([`Gf16`], [`Gf256`]) and its
/// share-identifier newtype, generated from the field's constant-time
/// multiplication `mul` and its bit width `bits`. Everything else is derived:
/// the element mask, the share limit `2^K − 1`, formatting widths, and how
/// many elements pack into one byte of a shared secret (`8 / K`, little-endian
/// within the byte). `prime_field` supplies the [`ff::PrimeField`] constants
/// that differ between fields. Every arithmetic routine runs a fixed number
/// of multiplications, independent of the operands.
macro_rules! binary_field {
    (
        $(#[$meta:meta])*
        pub struct $name:ident;
        $(#[$id_meta:meta])*
        pub struct $id:ident;
        mul: $mul:ident,
        bits: $k:literal,
        prime_field: { $($pf:tt)* } $(,)?
    ) => {
        $(#[$meta])*
        #[derive(Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        #[cfg_attr(feature = "serde", derive(::serde::Serialize, ::serde::Deserialize))]
        #[repr(transparent)]
        pub struct $name(pub u8);

        #[cfg(feature = "zeroize")]
        impl ::zeroize::DefaultIsZeroes for $name {}

        impl ::core::fmt::Display for $name {
            fn fmt(&self, f: &mut ::core::fmt::Formatter<'_>) -> ::core::fmt::Result {
                write!(f, "{}", self.0)
            }
        }

        impl ::core::fmt::LowerHex for $name {
            fn fmt(&self, f: &mut ::core::fmt::Formatter<'_>) -> ::core::fmt::Result {
                write!(f, "{:0w$x}", self.0, w = $k / 4)
            }
        }

        impl ::core::fmt::UpperHex for $name {
            fn fmt(&self, f: &mut ::core::fmt::Formatter<'_>) -> ::core::fmt::Result {
                write!(f, "{:0w$X}", self.0, w = $k / 4)
            }
        }

        impl ::core::fmt::Binary for $name {
            fn fmt(&self, f: &mut ::core::fmt::Formatter<'_>) -> ::core::fmt::Result {
                write!(f, "{:0w$b}", self.0, w = $k)
            }
        }

        binary_field_binop!($name, Add::add, AddAssign::add_assign, ::core::ops::BitXor::bitxor);
        binary_field_binop!($name, Sub::sub, SubAssign::sub_assign, ::core::ops::BitXor::bitxor);
        binary_field_binop!($name, Mul::mul, MulAssign::mul_assign, $mul);
        binary_field_binop!(
            /// Division by zero yields zero; use [`ff::Field::invert`] to detect
            /// a zero divisor.
            $name, Div::div, DivAssign::div_assign, $name::div_bytes
        );
        binary_field_binop!($name, BitAnd::bitand, BitAndAssign::bitand_assign, ::core::ops::BitAnd::bitand);
        binary_field_binop!($name, BitOr::bitor, BitOrAssign::bitor_assign, ::core::ops::BitOr::bitor);
        binary_field_binop!($name, BitXor::bitxor, BitXorAssign::bitxor_assign, ::core::ops::BitXor::bitxor);

        /// Negation is the identity in characteristic 2.
        impl ::core::ops::Neg for $name {
            type Output = Self;

            fn neg(self) -> Self {
                self
            }
        }

        impl<T: ::core::borrow::Borrow<$name>> ::core::iter::Sum<T> for $name {
            fn sum<I: Iterator<Item = T>>(iter: I) -> Self {
                iter.fold(Self(0), |acc, x| acc + x.borrow())
            }
        }

        impl<T: ::core::borrow::Borrow<$name>> ::core::iter::Product<T> for $name {
            fn product<I: Iterator<Item = T>>(iter: I) -> Self {
                iter.fold(Self(1), |acc, x| acc * x.borrow())
            }
        }

        impl From<u8> for $name {
            fn from(val: u8) -> Self {
                Self(val)
            }
        }

        impl From<$name> for u8 {
            fn from(val: $name) -> u8 {
                val.0
            }
        }

        binary_field_int_conversions!($name; u16, u32, u64, u128);

        impl ::ff::PrimeField for $name {
            type Repr = [u8; 1];

            fn from_repr(repr: Self::Repr) -> ::subtle::CtOption<Self> {
                ::subtle::CtOption::new(Self(repr[0]), ::subtle::Choice::from(1u8))
            }

            fn to_repr(&self) -> Self::Repr {
                [self.0]
            }

            fn is_odd(&self) -> ::subtle::Choice {
                ::ctutils::CtEq::ct_eq(&(self.0 & 1), &1).into()
            }

            const MODULUS: &'static str = "";
            const NUM_BITS: u32 = $k;
            const CAPACITY: u32 = $k - 1;
            $($pf)*
        }

        impl $name {
            /// The field order `2^K`; elements are the integers below it.
            const ORDER: u16 = 1 << $k;
            /// Selects one element from a byte. Also the largest element and,
            /// since every non-zero element can serve as a share identifier,
            /// the maximum number of shares.
            const MASK: u8 = (Self::ORDER - 1) as u8;

            /// The multiplicative inverse, or zero for zero: `a^(2^K − 2)` by
            /// the addition chain `z ← z²·a` repeated `K − 2` times from
            /// `z = a`, then one squaring. Runs in constant time;
            /// [`ff::Field::invert`] reports the zero case.
            fn inverse_or_zero(self) -> Self {
                let mut z = self.0;
                for _ in 0..$k - 2 {
                    z = $mul(z, z);
                    z = $mul(z, self.0);
                }
                Self($mul(z, z))
            }

            /// `a / b` on raw bytes, with `a / 0 = 0`.
            fn div_bytes(a: u8, b: u8) -> u8 {
                $mul(a, Self(b).inverse_or_zero().0)
            }

            /// Raise the element to the power of `exp`, by square-and-multiply
            /// over all eight exponent bits, most significant first, in
            /// constant time.
            pub fn pow(&self, exp: u8) -> Self {
                let mut result = 1u8;
                for i in (0..8).rev() {
                    result = $mul(result, result);
                    let tmp = $mul(result, self.0);
                    let allow = ::ctutils::CtEq::ct_eq(&((exp >> i) & 1), &1);
                    ::ctutils::CtAssign::ct_assign(&mut result, &tmp, allow);
                }
                Self(result)
            }

            /// The square root `a^(2^(K−1))`, by `K − 1` squarings. Squaring is
            /// a bijection of `GF(2^K)`, so every element has exactly one.
            fn frobenius_root(self) -> Self {
                let mut r = self.0;
                for _ in 0..$k - 1 {
                    r = $mul(r, r);
                }
                Self(r)
            }
        }

        impl ::ff::Field for $name {
            const ZERO: Self = Self(0);
            const ONE: Self = Self(1);

            /// Uniform over the whole field, zero included. An earlier
            /// sampler forced the low bit, which leaked entropy out of the
            /// polynomial coefficients used by Shamir secret sharing (audit
            /// finding #1).
            fn try_random<R: ::rand_core::TryRng + ?Sized>(rng: &mut R) -> Result<Self, R::Error> {
                rng.try_next_u32().map(|v| Self(v as u8 & Self::MASK))
            }

            fn square(&self) -> Self {
                self * self
            }

            fn double(&self) -> Self {
                self + self
            }

            fn invert(&self) -> ::subtle::CtOption<Self> {
                ::subtle::CtOption::new(
                    self.inverse_or_zero(),
                    ::ctutils::CtEq::ct_ne(&self.0, &0).into(),
                )
            }

            /// Every element of a binary field is a square; see
            /// `frobenius_root`. Defined unless `div = 0 ≠ num`.
            fn sqrt_ratio(num: &Self, div: &Self) -> (::subtle::Choice, Self) {
                let root = (*num / *div).frobenius_root();
                let defined =
                    ::ctutils::CtEq::ct_eq(&num.0, &0) | ::ctutils::CtEq::ct_ne(&div.0, &0);
                (defined.into(), root)
            }
        }

        impl ::ctutils::CtEq for $name {
            fn ct_eq(&self, other: &Self) -> ::ctutils::Choice {
                ::ctutils::CtEq::ct_eq(&self.0, &other.0)
            }
        }

        impl ::ctutils::CtSelect for $name {
            fn ct_select(&self, other: &Self, choice: ::ctutils::Choice) -> Self {
                Self(::ctutils::CtSelect::ct_select(&self.0, &other.0, choice))
            }
        }

        impl ::subtle::ConstantTimeEq for $name {
            fn ct_eq(&self, other: &Self) -> ::subtle::Choice {
                ::ctutils::CtEq::ct_eq(self, other).into()
            }
        }

        impl ::subtle::ConditionallySelectable for $name {
            fn conditional_select(a: &Self, b: &Self, choice: ::subtle::Choice) -> Self {
                ::ctutils::CtSelect::ct_select(a, b, choice.into())
            }
        }

        $(#[$id_meta])*
        #[derive(Debug, Copy, Clone, Default, Eq, PartialEq, Ord, PartialOrd, Hash)]
        #[cfg_attr(feature = "serde", derive(::serde::Serialize, ::serde::Deserialize))]
        #[repr(transparent)]
        pub struct $id(pub $name);

        impl ::core::fmt::Display for $id {
            fn fmt(&self, f: &mut ::core::fmt::Formatter<'_>) -> ::core::fmt::Result {
                write!(f, "{}", self.0)
            }
        }

        #[cfg(feature = "zeroize")]
        impl ::zeroize::DefaultIsZeroes for $id {}

        impl ::core::ops::Deref for $id {
            type Target = $name;

            fn deref(&self) -> &Self::Target {
                &self.0
            }
        }

        impl ::core::ops::DerefMut for $id {
            fn deref_mut(&mut self) -> &mut Self::Target {
                &mut self.0
            }
        }

        impl AsRef<$name> for $id {
            fn as_ref(&self) -> &$name {
                &self.0
            }
        }

        impl AsMut<$name> for $id {
            fn as_mut(&mut self) -> &mut $name {
                &mut self.0
            }
        }

        impl From<$name> for $id {
            fn from(val: $name) -> Self {
                Self(val)
            }
        }

        impl From<&$id> for $id {
            fn from(val: &$id) -> Self {
                *val
            }
        }

        impl ::core::ops::Mul<&$id> for $id {
            type Output = $id;

            fn mul(self, rhs: &$id) -> $id {
                $id(self.0 * rhs.0)
            }
        }

        impl $crate::ShareElement for $id {
            type Serialization = [u8; 1];

            type Inner = $name;

            /// The x-coordinate of a Shamir evaluation point: zero is reserved
            /// for the secret `f(0)`, so the sample is uniform over
            /// `1..=2^K − 1`.
            fn random(mut rng: impl ::rand_core::CryptoRng) -> Self {
                Self($name($crate::util::uniform_nonzero_u8(
                    ::rand_core::Rng::next_u32(&mut rng),
                    u32::from($name::MASK),
                )))
            }

            fn zero() -> Self {
                Self::ZERO
            }

            fn one() -> Self {
                Self::ONE
            }

            fn is_zero(&self) -> ::ctutils::Choice {
                ::ctutils::CtEq::ct_eq(&self.0, &<$name as ::ff::Field>::ZERO)
            }

            fn serialize(&self) -> Self::Serialization {
                [self.0.0]
            }

            fn deserialize(serialized: &Self::Serialization) -> $crate::VsssResult<Self> {
                Ok(Self($name(serialized[0])))
            }

            fn from_slice(slice: &[u8]) -> $crate::VsssResult<Self> {
                match slice {
                    [byte] => Ok(Self($name(*byte))),
                    _ => Err($crate::Error::InvalidShareElement),
                }
            }

            #[cfg(any(feature = "alloc", feature = "std"))]
            fn to_vec(&self) -> $crate::Vec<u8> {
                vec![self.0.0]
            }
        }

        impl $crate::ShareIdentifier for $id {
            /// Zero on overflow (audit finding #3): an earlier `saturating_add`
            /// pinned the cursor at the largest element and emitted duplicate
            /// x-values. The zero is a halt marker that
            /// `ParticipantIdGeneratorCollection::iter` detects via `is_zero`,
            /// ending the sequential stream cleanly at field exhaustion.
            fn inc(&mut self, increment: &Self) {
                self.0.0 = $crate::util::field_bounded_add(self.0.0, increment.0.0, $name::ORDER);
            }

            fn invert(&self) -> $crate::VsssResult<Self> {
                Option::from(::ff::Field::invert(&self.0))
                    .map(Self)
                    .ok_or($crate::Error::InvalidShareElement)
            }

            /// Bypasses the non-zero sampler in [`ShareElement::random`](
            /// $crate::ShareElement::random) and draws uniformly over the whole
            /// field, zero included.
            fn random_coefficient(mut rng: impl ::rand_core::CryptoRng) -> Self {
                Self(<$name as ::ff::Field>::random(&mut rng))
            }
        }

        impl $id {
            /// Returns additive identity.
            pub const ZERO: Self = Self($name(0));
            /// Returns multiplicative identity.
            pub const ONE: Self = Self($name(1));
        }

        #[cfg(any(feature = "alloc", feature = "std"))]
        type GfShare = $crate::DefaultShare<$id, $id>;

        #[cfg(any(feature = "alloc", feature = "std"))]
        type GfPolynomial = $crate::ZeroizingPolynomial<GfShare, $crate::Vec<GfShare>>;

        #[cfg(any(feature = "alloc", feature = "std"))]
        impl $name {
            /// How many field elements one byte of secret holds (`8 / K`).
            const ELEMENTS_PER_BYTE: usize = 8 / $k;

            /// The elements packed in `byte`, least significant first.
            fn unpack_byte(byte: u8) -> [u8; Self::ELEMENTS_PER_BYTE] {
                ::core::array::from_fn(|i| (byte >> (i * $k)) & Self::MASK)
            }

            /// The inverse of [`Self::unpack_byte`].
            fn pack_byte(elements: [u8; Self::ELEMENTS_PER_BYTE]) -> u8 {
                elements
                    .iter()
                    .enumerate()
                    .fold(0, |byte, (i, element)| byte | (element << (i * $k)))
            }

            #[doc = concat!(
                "Split bytes into `limit` shares, any `threshold` of which reconstruct the secret, ",
                "with sequential participant identifiers starting at 1.\n\n",
                "Each byte is shared as `8 / ", stringify!($k), "` independent `GF(2^", stringify!($k),
                ")` elements and the share bytes are packed the same way, so every share is ",
                "`secret.len() + 1` bytes: the identifier followed by one byte per secret byte. ",
                "At most `2^", stringify!($k), " − 1` shares can be made, one per non-zero field element."
            )]
            pub fn split_bytes<B: AsRef<[u8]>>(
                threshold: usize,
                limit: usize,
                secret: B,
                rng: impl ::rand_core::CryptoRng,
            ) -> $crate::VsssResult<$crate::Vec<$crate::Vec<u8>>> {
                Self::split_bytes_with_participant_generators(
                    threshold,
                    limit,
                    secret,
                    rng,
                    &[$crate::ParticipantIdGenerator::default()],
                )
            }

            /// Split bytes into shares whose identifiers come from
            /// `participant_generators`, consumed in order. See
            /// [`Self::split_bytes`] for the share layout.
            ///
            /// Returns [`Error::NotEnoughShareIdentifiers`]($crate::Error::NotEnoughShareIdentifiers)
            /// if the generators yield fewer than `limit` identifiers.
            pub fn split_bytes_with_participant_generators<B: AsRef<[u8]>>(
                threshold: usize,
                limit: usize,
                secret: B,
                rng: impl ::rand_core::CryptoRng,
                participant_generators: &[$crate::ParticipantIdGenerator<$id>],
            ) -> $crate::VsssResult<$crate::Vec<$crate::Vec<u8>>> {
                let collection =
                    $crate::ParticipantIdGeneratorCollection::from(participant_generators);
                Self::split_bytes_impl(threshold, limit, secret.as_ref(), rng, collection.iter())
            }

            /// Split bytes into shares using an iterator of participant
            /// identifiers; exactly `limit` are consumed. See
            /// [`Self::split_bytes`] for the share layout.
            ///
            /// Returns [`Error::SharingInvalidIdentifier`]($crate::Error::SharingInvalidIdentifier)
            /// for a zero identifier and
            /// [`Error::NotEnoughShareIdentifiers`]($crate::Error::NotEnoughShareIdentifiers)
            /// if the iterator ends early.
            pub fn split_bytes_with_participant_ids_iter<B, I>(
                threshold: usize,
                limit: usize,
                secret: B,
                rng: impl ::rand_core::CryptoRng,
                participant_ids: I,
            ) -> $crate::VsssResult<$crate::Vec<$crate::Vec<u8>>>
            where
                B: AsRef<[u8]>,
                I: IntoIterator<Item = $id>,
            {
                Self::split_bytes_impl(
                    threshold,
                    limit,
                    secret.as_ref(),
                    rng,
                    participant_ids.into_iter(),
                )
            }

            /// Split bytes into shares using an asynchronous stream of
            /// participant identifiers. See [`Self::split_bytes`] for the
            /// share layout.
            ///
            /// Exactly `limit` identifiers are consumed. Returns
            /// [`Error::NotEnoughShareIdentifiers`]($crate::Error::NotEnoughShareIdentifiers)
            /// if the stream ends early.
            #[cfg(feature = "stream")]
            #[cfg_attr(docsrs, doc(cfg(feature = "stream")))]
            pub async fn split_bytes_with_participant_ids_stream<B: AsRef<[u8]>>(
                threshold: usize,
                limit: usize,
                secret: B,
                rng: impl ::rand_core::CryptoRng,
                participant_ids: impl ::futures_core::Stream<Item = $id>,
            ) -> $crate::VsssResult<$crate::Vec<$crate::Vec<u8>>> {
                // Reject bad parameters before draining the stream.
                Self::check_split_params(threshold, limit, secret.as_ref())?;
                let participant_ids = $crate::util::collect_stream_exact(
                    limit,
                    participant_ids,
                    $crate::Error::NotEnoughShareIdentifiers,
                )
                .await?;
                Self::split_bytes_impl(
                    threshold,
                    limit,
                    secret.as_ref(),
                    rng,
                    participant_ids.into_iter(),
                )
            }

            /// Combine shares produced by [`Self::split_bytes`] back into the
            /// secret bytes. Every share must have the same length, at least
            /// two bytes, with a distinct non-zero identifier byte.
            pub fn combine_bytes<B: AsRef<[$crate::Vec<u8>]>>(
                shares: B,
            ) -> $crate::VsssResult<$crate::Vec<u8>> {
                let shares = shares.as_ref();
                $crate::util::are_shares_valid(shares)?;
                let coefficients = Self::lagrange_coefficients(shares)?;
                let secret = (1..shares[0].len())
                    .map(|i| {
                        let mut elements = [Self(0); Self::ELEMENTS_PER_BYTE];
                        for (share, coefficient) in shares.iter().zip(&coefficients) {
                            for (acc, element) in elements.iter_mut().zip(Self::unpack_byte(share[i])) {
                                *acc += Self(element) * *coefficient;
                            }
                        }
                        Self::pack_byte(elements.map(|element| element.0))
                    })
                    .collect();
                Ok(secret)
            }

            /// Combine an iterator of owned byte shares; see [`Self::combine_bytes`].
            pub fn combine_bytes_iter(
                shares: impl IntoIterator<Item = $crate::Vec<u8>>,
            ) -> $crate::VsssResult<$crate::Vec<u8>> {
                let shares: $crate::Vec<_> = shares.into_iter().collect();
                Self::combine_bytes(shares)
            }

            /// Combine exactly `share_count` byte shares from an asynchronous
            /// stream; see [`Self::combine_bytes`].
            ///
            /// Returns [`Error::NotEnoughShares`]($crate::Error::NotEnoughShares)
            /// if the stream ends before yielding `share_count` shares. Items
            /// after `share_count` are left in the stream.
            #[cfg(feature = "stream")]
            #[cfg_attr(docsrs, doc(cfg(feature = "stream")))]
            pub async fn combine_bytes_stream(
                share_count: usize,
                shares: impl ::futures_core::Stream<Item = $crate::Vec<u8>>,
            ) -> $crate::VsssResult<$crate::Vec<u8>> {
                if share_count < 2 {
                    return Err($crate::Error::SharingMinThreshold);
                }
                let shares = $crate::util::collect_stream_exact(
                    share_count,
                    shares,
                    $crate::Error::NotEnoughShares,
                )
                .await?;
                Self::combine_bytes(shares)
            }

            /// Alias for [`Self::split_bytes`].
            pub fn split_array<B: AsRef<[u8]>>(
                threshold: usize,
                limit: usize,
                secret: B,
                rng: impl ::rand_core::CryptoRng,
            ) -> $crate::VsssResult<$crate::Vec<$crate::Vec<u8>>> {
                Self::split_bytes(threshold, limit, secret, rng)
            }

            /// Alias for [`Self::split_bytes_with_participant_generators`].
            pub fn split_array_with_participant_generators<B: AsRef<[u8]>>(
                threshold: usize,
                limit: usize,
                secret: B,
                rng: impl ::rand_core::CryptoRng,
                participant_generators: &[$crate::ParticipantIdGenerator<$id>],
            ) -> $crate::VsssResult<$crate::Vec<$crate::Vec<u8>>> {
                Self::split_bytes_with_participant_generators(
                    threshold,
                    limit,
                    secret,
                    rng,
                    participant_generators,
                )
            }

            /// Alias for [`Self::combine_bytes`].
            pub fn combine_array<B: AsRef<[$crate::Vec<u8>]>>(
                shares: B,
            ) -> $crate::VsssResult<$crate::Vec<u8>> {
                Self::combine_bytes(shares)
            }

            /// Alias for [`Self::combine_bytes_stream`].
            #[cfg(feature = "stream")]
            #[cfg_attr(docsrs, doc(cfg(feature = "stream")))]
            pub async fn combine_array_stream(
                share_count: usize,
                shares: impl ::futures_core::Stream<Item = $crate::Vec<u8>>,
            ) -> $crate::VsssResult<$crate::Vec<u8>> {
                Self::combine_bytes_stream(share_count, shares).await
            }

            /// The parameter checks shared by every split entry point, in the
            /// order they are reported: share limit, empty secret, then
            /// threshold versus limit.
            fn check_split_params(
                threshold: usize,
                limit: usize,
                secret: &[u8],
            ) -> $crate::VsssResult<()> {
                if limit > usize::from(Self::MASK) {
                    return Err($crate::Error::InvalidSizeRequest);
                }
                if secret.is_empty() {
                    return Err($crate::Error::InvalidSecret);
                }
                $crate::shamir::check_params(threshold, limit)
            }

            /// Shares `secret` at the first `limit` identifiers of
            /// `participant_ids`, one fresh polynomial per field element of
            /// each byte.
            fn split_bytes_impl(
                threshold: usize,
                limit: usize,
                secret: &[u8],
                mut rng: impl ::rand_core::CryptoRng,
                participant_ids: impl Iterator<Item = $id>,
            ) -> $crate::VsssResult<$crate::Vec<$crate::Vec<u8>>> {
                use $crate::Polynomial as _;

                Self::check_split_params(threshold, limit, secret)?;
                let mut ids = $crate::Vec::with_capacity(limit);
                let mut shares = $crate::Vec::with_capacity(limit);
                for id in participant_ids.take(limit) {
                    if $crate::ShareElement::is_zero(&id).to_bool() {
                        return Err($crate::Error::SharingInvalidIdentifier);
                    }
                    let mut share = $crate::Vec::with_capacity(secret.len() + 1);
                    share.push(id.0.0);
                    ids.push(id);
                    shares.push(share);
                }
                if ids.len() != limit {
                    return Err($crate::Error::NotEnoughShareIdentifiers);
                }

                let mut polynomials: [GfPolynomial; Self::ELEMENTS_PER_BYTE] =
                    ::core::array::from_fn(|_| GfPolynomial::create(threshold));
                for byte in secret {
                    for (polynomial, element) in polynomials.iter_mut().zip(Self::unpack_byte(*byte)) {
                        polynomial.fill(&$id(Self(element)), &mut rng, threshold)?;
                    }
                    for (share, id) in shares.iter_mut().zip(&ids) {
                        let mut elements = [0u8; Self::ELEMENTS_PER_BYTE];
                        for (element, polynomial) in elements.iter_mut().zip(&polynomials) {
                            let mut value = $id::default();
                            polynomial.evaluate_in_place(id, threshold, &mut value);
                            *element = value.0.0;
                        }
                        share.push(Self::pack_byte(elements));
                    }
                }
                Ok(shares)
            }

            /// The Lagrange basis evaluated at zero for the identifiers in
            /// `shares[..][0]`, which must be non-zero and distinct.
            fn lagrange_coefficients(
                shares: &[$crate::Vec<u8>],
            ) -> $crate::VsssResult<$crate::Vec<Self>> {
                let xs: $crate::Vec<Self> = shares.iter().map(|share| Self(share[0])).collect();
                if xs.iter().any(|x| ::ctutils::CtEq::ct_eq(&x.0, &0).to_bool()) {
                    return Err($crate::Error::SharingInvalidIdentifier);
                }
                if xs.iter().enumerate().any(|(i, x)| xs[i + 1..].contains(x)) {
                    return Err($crate::Error::SharingDuplicateIdentifier);
                }
                xs.iter()
                    .enumerate()
                    .map(|(i, x_i)| {
                        let (num, den) = xs
                            .iter()
                            .enumerate()
                            .filter(|(j, _)| *j != i)
                            .fold((Self(1), Self(1)), |(num, den), (_, x_j)| {
                                (num * *x_j, den * (*x_j - *x_i))
                            });
                        Option::<Self>::from(::ff::Field::invert(&den))
                            .map(|inv| num * inv)
                            .ok_or($crate::Error::SharingDuplicateIdentifier)
                    })
                    .collect()
            }
        }
    };
}

/// Asserts that a binary operator gives `$expected` for every value and
/// reference combination of its operands.
#[cfg(test)]
macro_rules! assert_binop_ref_forms {
    ($a:expr, $b:expr, $op:ident :: $method:ident, $expected:expr) => {{
        let (a, b, expected) = ($a, $b, $expected);
        assert_eq!(::core::ops::$op::$method(a, b), expected);
        assert_eq!(::core::ops::$op::$method(a, &b), expected);
        assert_eq!(::core::ops::$op::$method(&a, b), expected);
        assert_eq!(::core::ops::$op::$method(&a, &b), expected);
    }};
}

/// The tests every [`binary_field!`] type must pass, expanded inside the
/// field module's `tests` module. The expansion also brings the imports the
/// shared tests need into that module, so a field's own tests can rely on
/// them. `reference_mul`/`reference_inv` are the independent reference
/// implementations to compare against, and `formatted` is one sample
/// element with its decimal, lower hex, upper hex, and binary renderings.
#[cfg(test)]
macro_rules! binary_field_tests {
    (
        $name:ident, $id:ident,
        mul: $mul:path,
        reference_mul: $cmp_mul:path,
        reference_inv: $cmp_inv:expr,
        bits: $k:literal,
        max: $max:literal,
        formatted: ($fmt_raw:literal, $fmt_dec:literal, $fmt_lhex:literal, $fmt_uhex:literal, $fmt_bin:literal) $(,)?
    ) => {
        use $crate::*;
        use ::ff::{Field, PrimeField};
        use ::rand::{RngExt, SeedableRng};
        use ::rand_chacha::ChaCha8Rng;

        #[cfg(feature = "serde")]
        #[test]
        fn element_and_identifier_serde_round_trip() {
            use $crate::tests::utils::assert_serde_round_trip;
            for v in [0, 1, $max] {
                assert_serde_round_trip(&$name(v));
                assert_serde_round_trip(&$id($name(v)));
            }
        }

        #[test]
        fn pow_matches_repeated_multiplication() {
            for base in 0..=$max {
                let mut expected = 1u8;
                for exp in 0..=255u8 {
                    assert_eq!($name(base).pow(exp).0, expected, "{base}^{exp}");
                    expected = $mul(expected, base);
                }
            }
        }

        #[test]
        fn sqrt_ratio_follows_the_ff_contract() {
            for a in 0..=$max {
                let x = $name(a);
                let (is_square, root) = <$name as Field>::sqrt_ratio(&x, &$name(1));
                assert!(bool::from(is_square));
                assert_eq!(root * root, x);
            }
            let (ok, root) = <$name as Field>::sqrt_ratio(&$name(0), &$name(0));
            assert!(bool::from(ok));
            assert_eq!(root, $name(0));
            let (ok, root) = <$name as Field>::sqrt_ratio(&$name(3), &$name(0));
            assert!(!bool::from(ok));
            assert_eq!(root, $name(0));
            let (ok, root) = <$name as Field>::sqrt_ratio(&$name(3), &$name(5));
            assert!(bool::from(ok));
            assert_eq!(root * root * $name(5), $name(3));
        }

        #[test]
        fn generated_field_ops_match_exhaustive_references() {
            let all = || (0..=$max).map($name);
            // The inverse is the unique y with x·y = 1, or zero for zero.
            let inverses: Vec<$name> = all()
                .map(|x| all().find(|&y| x * y == $name(1)).unwrap_or($name(0)))
                .collect();
            for x in all() {
                assert_eq!(x.inverse_or_zero(), inverses[usize::from(x.0)], "{x:?}");
                // The square root is the unique r with r² = x.
                let root = all()
                    .find(|&r| r * r == x)
                    .expect("every element is a square");
                assert_eq!(x.frobenius_root(), root, "{x:?}");
                assert_eq!(x.pow(2), x * x);
                for d in all() {
                    let quotient = x * inverses[usize::from(d.0)];
                    assert_eq!(x / d, quotient);
                    let (ok, r) = <$name as Field>::sqrt_ratio(&x, &d);
                    assert_eq!(bool::from(ok), x.0 == 0 || d.0 != 0);
                    assert_eq!(r * r, quotient);
                }
            }
        }

        #[test]
        fn native_ctutils_traits_match_the_subtle_bridges() {
            use ::ctutils::{CtEq, CtSelect};
            use ::subtle::{ConditionallySelectable, ConstantTimeEq};
            for a in (0..=$max).step_by(5).map($name) {
                for b in (0..=$max).step_by(7).map($name) {
                    assert_eq!(CtEq::ct_eq(&a, &b).to_bool(), a == b);
                    assert_eq!(bool::from(ConstantTimeEq::ct_eq(&a, &b)), a == b);
                    assert_eq!(a.ct_select(&b, ::ctutils::Choice::FALSE), a);
                    assert_eq!(a.ct_select(&b, ::ctutils::Choice::TRUE), b);
                    assert_eq!($name::conditional_select(&a, &b, ::subtle::Choice::from(1)), b);
                    assert_eq!($name::conditional_select(&a, &b, ::subtle::Choice::from(0)), a);
                }
            }
            assert!($id::ZERO.is_zero().to_bool());
            assert!(!$id::ONE.is_zero().to_bool());
        }

        #[test]
        fn division_by_zero_yields_zero_and_inverses_round_trip() {
            for a in 1..=$max {
                let x = $name(a);
                assert_eq!(x / x, $name(1));
                assert_eq!(x * x.inverse_or_zero(), $name(1));
            }
            assert_eq!($name(0).inverse_or_zero(), $name(0));
            assert_eq!($name(7) / $name(0), $name(0));
            let mut y = $name(7);
            y /= $name(0);
            assert_eq!(y, $name(0));
            assert!(bool::from(Field::invert(&$name(0)).is_none()));
        }

        #[test]
        fn compatibility() {
            for seed in [57u8, 99] {
                let mut rng = ChaCha8Rng::from_seed([seed; 32]);
                for _ in 0..1000 {
                    let a: u8 = rng.random_range(0..=$max);
                    let b: u8 = rng.random_range(0..=$max);
                    assert_eq!(($name(a) * $name(b)).0, $cmp_mul(a, b));
                }
            }
            // Every non-zero product, exhaustively.
            for a in 1..=$max {
                for b in 1..=$max {
                    assert_eq!($mul(a, b), $cmp_mul(a, b), "mul({a}, {b}) mismatch");
                }
            }

            let mut rng = ChaCha8Rng::from_seed([57u8; 32]);
            for _ in 0..1000 {
                let a: u8 = rng.random_range(1..=$max);
                assert_eq!($name(a).invert().unwrap().0, ($cmp_inv)(a));
            }
        }

        #[test]
        fn shamir() {
            for seed in [57u8, 99] {
                let mut rng = ChaCha8Rng::from_seed([seed; 32]);
                for i in 1..=$max {
                    let secret = $id($name(i));
                    let shares = $crate::shamir::split_secret::<GfShare>(3, 5, &secret, &mut rng).unwrap();
                    let identifiers: Vec<u8> = shares.iter().map(|s| s.identifier.0.0).collect();
                    assert_eq!(identifiers, [1, 2, 3, 4, 5]);
                    let res = shares[0..3].to_vec().combine();
                    assert_eq!(res, Ok(secret), "Failed at iteration {i}, secret: {}", secret.0.0);
                    let res = shares[2..].to_vec().combine();
                    assert_eq!(res, Ok(secret), "Failed at iteration {i}, secret: {}", secret.0.0);
                }
            }
        }

        #[test]
        fn split_array() {
            let mut rng = ChaCha8Rng::from_seed([57u8; 32]);
            let secret = b"Hello World!";
            let shares = $name::split_array(3, 5, secret, &mut rng).unwrap();
            assert_eq!(shares.len(), 5);

            let res = $name::combine_array(&shares[..3]);
            assert_eq!(res.unwrap(), secret);

            let shares = $name::split_bytes(3, 5, secret, &mut rng).unwrap();
            assert_eq!(shares.len(), 5);

            let res = $name::combine_bytes(&shares[..3]);
            assert_eq!(res.unwrap(), secret);

            let p = ParticipantIdGenerator::Sequential {
                start: $id($name(10)),
                increment: $id($name(1)),
                count: 5,
            };
            let shares =
                $name::split_array_with_participant_generators(3, 5, secret, &mut rng, &[p]).unwrap();
            assert_eq!(shares.len(), 5);

            let res = $name::combine_array(&shares[..3]);
            assert_eq!(res.unwrap(), secret);

            let ids = (1u8..=5).map(|id| $id($name(id)));
            let shares =
                $name::split_bytes_with_participant_ids_iter(3, 5, secret, &mut rng, ids).unwrap();
            assert_eq!(shares.len(), 5);

            let res = $name::combine_bytes(&shares[..3]);
            assert_eq!(res.unwrap(), secret);

            let res = $name::combine_array(&[shares[4].clone(), shares[1].clone(), shares[3].clone()]);
            assert_eq!(res.unwrap(), secret);
        }

        #[cfg(feature = "stream")]
        #[test]
        fn split_and_combine_byte_streams() {
            use $crate::tests::utils::{TestStream, block_on};

            let mut rng = ChaCha8Rng::from_seed([58u8; 32]);
            let secret = b"streamed secret";
            let ids = (1u8..=5).map(|id| $id($name(id)));
            let shares = block_on($name::split_bytes_with_participant_ids_stream(
                3,
                5,
                secret,
                &mut rng,
                TestStream::new(ids),
            ))
            .unwrap();

            assert_eq!(
                $name::combine_bytes_iter(shares[..3].iter().cloned()).unwrap(),
                secret
            );
            let stream = TestStream::new(shares[..3].iter().cloned());
            assert_eq!(
                block_on($name::combine_bytes_stream(3, stream)).unwrap(),
                secret
            );

            let stream = TestStream::new(shares[..2].iter().cloned());
            assert_eq!(
                block_on($name::combine_bytes_stream(3, stream)),
                Err(Error::NotEnoughShares)
            );
        }

        #[test]
        fn combine_fuzz() {
            let res = $name::combine_array(&[vec![], vec![]]);
            assert!(res.is_err());
            let res = $name::combine_array(&[vec![1u8, 8u8], vec![2u8]]);
            assert!(res.is_err());

            let mut rng = ChaCha8Rng::from_seed([99u8; 32]);
            for _ in 0..25 {
                let threshold = rng.random::<u8>().saturating_add(1);

                let mut shares = Vec::with_capacity(threshold as usize);
                for i in 0..threshold {
                    let share = vec![i; (rng.random::<u8>() as usize % 64) + 1];
                    shares.push(share);
                }
                assert!($name::combine_array(shares).is_err());
            }
        }

        /// Audit finding #1 — regression test: `random` must be uniform
        /// over the entire field, including even values and zero. The prior
        /// sampler forced the low bit and only produced odd values.
        #[test]
        fn poc1_biased_random() {
            // 512 draws comfortably exceeds the ~30 needed to see even/odd/zero
            // each with overwhelming probability under a uniform distribution.
            let draws = 512;
            let mut rng = ChaCha8Rng::from_seed([57u8; 32]);
            let mut seen_even = false;
            let mut seen_odd = false;
            let mut seen_zero = false;
            for _ in 0..draws {
                let x = <$name as Field>::random(&mut rng).0;
                assert!(usize::from(x) <= $max, "random out of range: {x}");
                if x % 2 == 0 {
                    seen_even = true;
                } else {
                    seen_odd = true;
                }
                if x == 0 {
                    seen_zero = true;
                }
            }
            assert!(seen_even, "random produced no even values — bias regression");
            assert!(seen_odd, "random produced no odd values");
            assert!(
                seen_zero,
                "random produced no zero values over {draws} draws — field coverage regression"
            );
        }

        /// Audit finding #1 — companion: the x-identifier sampler must never
        /// yield zero (reserved for the secret) and must stay in the field,
        /// across a large sample.
        #[test]
        fn poc1_identifier_nonzero() {
            // 2048 draws — large enough that a biased sampler producing zero
            // with any meaningful probability would be caught, small enough
            // to keep the test cheap.
            let mut rng = ChaCha8Rng::from_seed([0xA5u8; 32]);
            for _ in 0..2048 {
                let id = $id::random(&mut rng);
                assert_ne!(id.0.0, 0, "identifier random yielded zero");
                assert!(
                    usize::from(id.0.0) <= $max,
                    "identifier random out of range: {}",
                    id.0.0
                );
            }
        }

        /// Direct observation of audit finding #2: `Polynomial::fill` must
        /// produce zero coefficients across many runs. Probes the polynomial
        /// state directly rather than inferring via share values.
        #[test]
        fn zero_coefficients_actually_occur() {
            let mut rng = ChaCha8Rng::from_seed([0x7Fu8; 32]);
            let intercept = $id($name(5));
            let threshold = 10usize;
            let runs = 200;
            let mut zero_coef_count = 0usize;
            for _ in 0..runs {
                let mut poly: Vec<GfShare> = <Vec<GfShare> as Polynomial<GfShare>>::create(threshold);
                poly.fill(&intercept, &mut rng, threshold).unwrap();
                // Slots 1..threshold are random coefficients; slot 0 is the intercept.
                zero_coef_count += poly[1..threshold]
                    .iter()
                    .filter(|coef| coef.identifier.0.0 == 0)
                    .count();
            }
            // 200 runs × 9 coefficients = 1800 draws; under uniform sampling
            // expected zeros ≈ 1800 / 2^K. Prior biased fill would produce 0.
            assert!(
                zero_coef_count > 0,
                "No zero coefficient across {runs} fills × {} slots — coefficient sampling still biased against zero",
                threshold - 1,
            );
        }

        /// A secret of zero must split and reconstruct correctly. The
        /// `shamir` test only iterates non-zero secrets, so this covers the
        /// f(0) = 0 edge case.
        #[test]
        fn zero_secret_round_trip() {
            let mut rng = ChaCha8Rng::from_seed([0xC3u8; 32]);
            let zero_secret = $id($name(0));
            let shares = $crate::shamir::split_secret::<GfShare>(3, 5, &zero_secret, &mut rng).unwrap();
            let recovered = shares[..3].to_vec().combine().unwrap();
            assert_eq!(recovered, zero_secret, "zero-secret round-trip failed");
            // Also combine from a different threshold subset.
            let recovered2 = shares[2..].to_vec().combine().unwrap();
            assert_eq!(recovered2, zero_secret);
        }

        /// Shares whose value element is zero (the polynomial happened to
        /// evaluate to zero at that x) must still round-trip. With a
        /// multi-byte secret and many reps, zero-valued share elements occur
        /// frequently; combine must accept them.
        #[test]
        fn zero_valued_shares_round_trip() {
            let mut rng = ChaCha8Rng::from_seed([0x5Au8; 32]);
            let secret = b"The quick brown fox jumps over the lazy dog";
            let runs = 50;
            let mut saw_zero_element = false;
            for _ in 0..runs {
                let shares = $name::split_array(5, 8, secret, &mut rng).unwrap();
                // Inspect share bytes (index 0 is the identifier; 1.. are values).
                if shares
                    .iter()
                    .flat_map(|s| &s[1..])
                    .any(|&b| $name::unpack_byte(b).contains(&0))
                {
                    saw_zero_element = true;
                }
                let recovered = $name::combine_array(&shares[..5]).unwrap();
                assert_eq!(
                    &recovered[..],
                    secret,
                    "combine failed with zero-valued shares in set"
                );
            }
            assert!(
                saw_zero_element,
                "No zero element appeared in any share value across {runs} runs — statistical regression",
            );
        }

        /// Every share identifier emitted by `split_secret` must be
        /// non-zero (the zero element is reserved for the secret f(0)).
        #[test]
        fn no_share_identifier_is_zero() {
            let mut rng = ChaCha8Rng::from_seed([0xDEu8; 32]);
            for _ in 0..100 {
                let secret = $id($name(rng.random_range(0..=$max)));
                let shares = $crate::shamir::split_secret::<GfShare>(3, 5, &secret, &mut rng).unwrap();
                for s in &shares {
                    assert_ne!(
                        s.identifier.0.0, 0,
                        "zero identifier produced by split_secret",
                    );
                }
            }
        }

        #[test]
        fn formatting_conversions_and_field_methods_work() {
            use ::std::string::ToString;
            use ::subtle::{Choice, ConditionallySelectable, ConstantTimeEq};

            let value = $name($fmt_raw);
            assert_eq!(value.to_string(), $fmt_dec);
            assert_eq!(::std::format!("{value:x}"), $fmt_lhex);
            assert_eq!(::std::format!("{value:X}"), $fmt_uhex);
            assert_eq!(::std::format!("{value:b}"), $fmt_bin);
            assert_eq!(
                $name::conditional_select(&$name(1), &$name(2), Choice::from(1)),
                $name(2)
            );
            assert_eq!(ConstantTimeEq::ct_eq(&$name(7), &$name(7)).unwrap_u8(), 1);

            assert_eq!(u8::from($name::from(0x12u8)), 0x12);
            assert_eq!(u16::from($name::from(0x12u16)), 0x12);
            assert_eq!(u32::from($name::from(0x12u32)), 0x12);
            assert_eq!(u64::from($name::from(0x12u64)), 0x12);
            assert_eq!(u128::from($name::from(0x12u128)), 0x12);

            assert_eq!($name::from_repr([0x0b]).unwrap(), $name(0x0b));
            assert_eq!($name(0x0b).to_repr(), [0x0b]);
            assert_eq!($name(3).is_odd().unwrap_u8(), 1);
            assert_eq!($name(2).is_odd().unwrap_u8(), 0);
            assert_eq!($name(3).square(), $name(3) * $name(3));
            assert_eq!($name(3).double(), $name(0));
            assert_eq!($name(3).invert().unwrap() * $name(3), $name(1));
            assert!(bool::from($name(0).invert().is_none()));
            assert_eq!($name(2).pow(3), $name(8));
            let (_, sqrt) = $name::sqrt_ratio(&$name(1), &$name(1));
            assert_eq!(sqrt.square(), sqrt);
        }

        #[test]
        fn operator_reference_forms_assignments_sum_and_product_work() {
            let a = $name(0x03);
            let b = $name(0x05);
            let top_bit = $name(1u8 << ($k - 1));
            assert_binop_ref_forms!(a, b, Add::add, $name(0x06));
            assert_binop_ref_forms!(a, b, Sub::sub, $name(0x06));
            assert_binop_ref_forms!(a, b, Mul::mul, $name($cmp_mul(3, 5)));
            assert_binop_ref_forms!(a, b, Div::div, a * b.invert().unwrap());
            assert_binop_ref_forms!(a, b, BitAnd::bitand, $name(0x01));
            assert_binop_ref_forms!(a, b, BitOr::bitor, $name(0x07));
            assert_binop_ref_forms!(a, b, BitXor::bitxor, $name(0x06));
            assert_eq!(::core::ops::Neg::neg(a), a);

            let mut assigned = a;
            assigned += b;
            assert_eq!(assigned, $name(0x06));
            assigned -= &b;
            assert_eq!(assigned, a);
            assigned *= b;
            assert_eq!(assigned, a * b);
            assigned /= &b;
            assert_eq!(assigned, a);
            assigned &= b;
            assert_eq!(assigned, $name(0x01));
            assigned |= &top_bit;
            assert_eq!(assigned, $name(0x01 | top_bit.0));
            assigned ^= b;
            assert_eq!(assigned, $name((0x01 | top_bit.0) ^ 0x05));

            assert_eq!(
                [$name(1), $name(2), $name(3)].iter().sum::<$name>(),
                $name(0)
            );
            assert_eq!(
                [$name(2), $name(3)].iter().product::<$name>(),
                $name($cmp_mul(2, 3))
            );
        }

        #[test]
        fn identifier_share_element_and_error_paths_work() {
            let identifier = $id($name(7));
            assert_eq!($id::from($name(7)), identifier);
            assert_eq!($id::from(&identifier), identifier);
            assert_eq!(identifier.serialize(), [7]);
            assert_eq!($id::deserialize(&[7]), Ok(identifier));
            assert_eq!($id::from_slice(&[7]), Ok(identifier));
            assert_eq!(
                $id::from_slice(&[1, 2]),
                Err(Error::InvalidShareElement)
            );
            assert_eq!(identifier.to_vec(), vec![7]);
            assert_eq!($id::zero().is_zero().to_u8(), 1);
            assert_eq!($id::one().is_zero().to_u8(), 0);
            assert_eq!($id::one().invert(), Ok($id::one()));
            assert_eq!(
                $id::zero().invert(),
                Err(Error::InvalidShareElement)
            );

            let mut incremented = $id($name($max - 1));
            incremented.inc(&$id($name(1)));
            assert_eq!(incremented, $id($name($max)));
            incremented.inc(&$id($name(1)));
            assert_eq!(incremented, $id($name(0)));

            assert_eq!(
                $name::combine_bytes(Vec::<Vec<u8>>::new()),
                Err(Error::SharingMinThreshold)
            );
            assert_eq!(
                $name::combine_bytes(vec![vec![1]]),
                Err(Error::SharingMinThreshold)
            );
            assert_eq!(
                $name::combine_bytes(vec![vec![1], vec![2, 3]]),
                Err(Error::InvalidShare)
            );
            assert_eq!(
                $name::combine_bytes(vec![vec![0, 1], vec![2, 3]]),
                Err(Error::SharingInvalidIdentifier)
            );
            assert_eq!(
                $name::combine_bytes(vec![vec![1, 1], vec![1, 3]]),
                Err(Error::SharingDuplicateIdentifier)
            );
            let mut rng = ChaCha8Rng::from_seed([0x22u8; 32]);
            assert_eq!(
                $name::split_bytes(2, $max + 1, b"x", &mut rng),
                Err(Error::InvalidSizeRequest)
            );
            assert_eq!(
                $name::split_bytes(2, 2, b"", &mut rng),
                Err(Error::InvalidSecret)
            );
            assert_eq!(
                $name::split_bytes(3, 2, b"x", &mut rng),
                Err(Error::SharingLimitLessThanThreshold)
            );
            assert_eq!(
                $name::split_bytes_with_participant_ids_iter(
                    2,
                    2,
                    b"x",
                    &mut rng,
                    [$id($name(0)), $id($name(1))]
                ),
                Err(Error::SharingInvalidIdentifier)
            );
            assert_eq!(
                $name::split_bytes_with_participant_ids_iter(2, 3, b"x", &mut rng, [$id($name(1))]),
                Err(Error::NotEnoughShareIdentifiers)
            );
        }

        #[cfg(feature = "zeroize")]
        #[test]
        fn split_polynomial_zeroizes() {
            use ::zeroize::Zeroize;
            let mut rng = ChaCha8Rng::from_seed([0x5Au8; 32]);
            let mut polynomial = <Vec<GfShare> as Polynomial<GfShare>>::create(3);
            polynomial
                .fill(&$id($name(4)), &mut rng, 3)
                .expect("fill");
            assert!(
                polynomial
                    .iter()
                    .any(|s| s.value != $id::default())
            );

            polynomial.iter_mut().for_each(Zeroize::zeroize);

            assert_eq!(polynomial.len(), 3);
            assert!(polynomial.iter().all(|s| {
                s.identifier == $id::default() && s.value == $id::default()
            }));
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
