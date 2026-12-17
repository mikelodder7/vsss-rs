use core::fmt::Display;
use core::{
    fmt::{self, Formatter},
    num::NonZeroUsize,
};
#[cfg(feature = "random-participant-ids")]
use rand_core::{Infallible, TryCryptoRng, TryRng};
#[cfg(feature = "random-participant-ids")]
use sha3::digest::{ExtendableOutput, Update, XofReader};
#[cfg(feature = "random-participant-ids")]
use shake::Shake256;

use crate::{Error, ShareIdentifier, VsssResult};

/// The types of participant number generators.
#[derive(Debug, Clone, Copy)]
pub enum ParticipantIdGenerator<'a, I: ShareIdentifier> {
    /// Generate `count` participant numbers sequentially, beginning at `start` and
    /// incrementing by `increment`.
    Sequential {
        /// The starting identifier
        start: I,
        /// The amount to increment each time a new identifier is needed
        increment: I,
        /// The total number of identifiers to generate
        count: usize,
    },
    /// Generate `count` participant numbers randomly using the provided `seed`.
    #[cfg(feature = "random-participant-ids")]
    Random {
        /// The seed to use for the random number generator
        seed: [u8; 32],
        /// The total number of identifiers to generate
        count: usize,
    },
    /// Use the provided list of identifiers
    List {
        /// The list of identifiers to use. Once all have been used, the generator will stop
        list: &'a [I],
    },
}

impl<I: ShareIdentifier + Display> Display for ParticipantIdGenerator<'_, I> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::Sequential {
                start,
                increment,
                count,
            } => write!(
                f,
                "Sequential {{ start: {}, increment: {}, count: {} }}",
                start, increment, count
            ),
            #[cfg(feature = "random-participant-ids")]
            Self::Random { seed, count } => {
                write!(f, "Random {{ seed: ")?;
                for &b in seed {
                    write!(f, "{:02x}", b)?;
                }
                write!(f, ", count: {} }}", count)
            }
            Self::List { list } => {
                write!(f, "List {{ list: ")?;
                for id in list.iter() {
                    write!(f, "{}, ", id)?;
                }
                write!(f, "}}")
            }
        }
    }
}

impl<I: ShareIdentifier> Default for ParticipantIdGenerator<'_, I> {
    fn default() -> Self {
        Self::Sequential {
            start: I::one(),
            increment: I::one(),
            count: u16::MAX as usize,
        }
    }
}

impl<'a, I: ShareIdentifier> From<&'a [I]> for ParticipantIdGenerator<'a, I> {
    fn from(list: &'a [I]) -> Self {
        Self::List { list }
    }
}

impl<'a, I: ShareIdentifier> ParticipantIdGenerator<'a, I> {
    /// Create a new sequential participant number generator
    pub fn sequential(start: Option<I>, increment: Option<I>, count: NonZeroUsize) -> Self {
        Self::Sequential {
            start: start.unwrap_or_else(I::one),
            increment: increment.unwrap_or_else(I::one),
            count: count.get(),
        }
    }

    /// Create a new random participant number generator
    #[cfg(feature = "random-participant-ids")]
    pub fn random(seed: [u8; 32], count: NonZeroUsize) -> Self {
        Self::Random {
            seed,
            count: count.get(),
        }
    }

    /// Create a new participant number generator backed by a list
    pub fn list(list: &'a [I]) -> Self {
        Self::List { list }
    }

    /// The identifiers this generator describes, or
    /// [`Error::InvalidGenerator`] when a counted variant was built with a
    /// zero `count`.
    pub(crate) fn try_iter(&self) -> VsssResult<ParticipantIdIter<'_, I>> {
        let counted_empty = match self {
            Self::Sequential { count, .. } => *count == 0,
            #[cfg(feature = "random-participant-ids")]
            Self::Random { count, .. } => *count == 0,
            Self::List { .. } => false,
        };
        if counted_empty {
            return Err(Error::InvalidGenerator(
                "The count must be greater than zero",
            ));
        }
        let next = match self {
            Self::Sequential { start, .. } => start.clone(),
            _ => I::default(),
        };
        Ok(ParticipantIdIter {
            generator: self,
            index: 0,
            next,
        })
    }
}

/// A collection of participant number generators
#[derive(Debug, Clone, Copy)]
pub struct ParticipantIdGeneratorCollection<'a, 'b, I: ShareIdentifier> {
    /// The collection of participant ID generators
    pub generators: &'a [ParticipantIdGenerator<'b, I>],
}

impl<'a, 'b, I: ShareIdentifier> From<&'a [ParticipantIdGenerator<'b, I>]>
    for ParticipantIdGeneratorCollection<'a, 'b, I>
{
    fn from(generators: &'a [ParticipantIdGenerator<'b, I>]) -> Self {
        Self { generators }
    }
}

impl<'a, 'b, I: ShareIdentifier, const L: usize> From<&'a [ParticipantIdGenerator<'b, I>; L]>
    for ParticipantIdGeneratorCollection<'a, 'b, I>
{
    fn from(generators: &'a [ParticipantIdGenerator<'b, I>; L]) -> Self {
        Self { generators }
    }
}

impl<I: ShareIdentifier> ParticipantIdGeneratorCollection<'_, '_, I> {
    /// Returns an iterator that generates participant identifiers, drawing
    /// from each generator in turn.
    ///
    /// A zero identifier ends the generator that produced it and iteration
    /// moves on to the next one. A generator that cannot be built (a counted
    /// variant with `count == 0`) ends iteration for good: the iterator is
    /// fused, so every later call also yields `None`.
    pub fn iter(&self) -> impl Iterator<Item = I> + '_ {
        self.generators
            .iter()
            .map_while(|generator| generator.try_iter().ok())
            .flat_map(|ids| ids.take_while(|id| !bool::from(id.is_zero())))
            .fuse()
    }
}

/// The identifiers of one [`ParticipantIdGenerator`], in order.
pub(crate) struct ParticipantIdIter<'a, I: ShareIdentifier> {
    generator: &'a ParticipantIdGenerator<'a, I>,
    /// How many identifiers have been produced so far.
    index: usize,
    /// The next sequential identifier; unused by the other variants.
    next: I,
}

impl<I: ShareIdentifier> Iterator for ParticipantIdIter<'_, I> {
    type Item = I;

    fn next(&mut self) -> Option<Self::Item> {
        let id = match self.generator {
            ParticipantIdGenerator::Sequential {
                increment, count, ..
            } => {
                if self.index >= *count {
                    return None;
                }
                let value = self.next.clone();
                self.next.inc(increment);
                value
            }
            #[cfg(feature = "random-participant-ids")]
            ParticipantIdGenerator::Random { seed, count } => {
                if self.index >= *count {
                    return None;
                }
                I::random(xof_rng(seed, self.index + 1, *count))
            }
            ParticipantIdGenerator::List { list } => list.get(self.index)?.clone(),
        };
        self.index += 1;
        Some(id)
    }
}

/// A SHAKE-256 stream keyed by the seed, the 1-based position, and the total
/// count, so every identifier of a random generator is derived independently.
#[cfg(feature = "random-participant-ids")]
fn xof_rng(seed: &[u8; 32], index: usize, count: usize) -> XofRng {
    let mut hasher = Shake256::default();
    hasher.update(seed);
    hasher.update(&index.to_be_bytes());
    hasher.update(&count.to_be_bytes());
    XofRng(hasher.finalize_xof())
}

#[repr(transparent)]
#[cfg(feature = "random-participant-ids")]
struct XofRng(<Shake256 as ExtendableOutput>::Reader);

#[cfg(feature = "random-participant-ids")]
impl TryRng for XofRng {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        let mut buf = [0u8; 4];
        self.0.read(&mut buf);
        Ok(u32::from_be_bytes(buf))
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut buf = [0u8; 8];
        self.0.read(&mut buf);
        Ok(u64::from_be_bytes(buf))
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Self::Error> {
        self.0.read(dest);
        Ok(())
    }
}

#[cfg(feature = "random-participant-ids")]
impl TryCryptoRng for XofRng {}

#[cfg(all(test, any(feature = "alloc", feature = "std")))]
mod tests {
    use super::*;
    use crate::*;
    use elliptic_curve::PrimeField;
    use k256::{FieldBytes, Scalar};
    use rand_core::{Rng, SeedableRng};
    use std::string::ToString;

    type Id = IdentifierPrimeField<Scalar>;

    fn id(n: u64) -> Id {
        Id::from(Scalar::from(n))
    }

    fn ids(ns: impl IntoIterator<Item = u64>) -> Vec<Id> {
        ns.into_iter().map(id).collect()
    }

    fn id_from_hex(hex: &str) -> Id {
        let mut repr = FieldBytes::default();
        repr.copy_from_slice(&hex::decode(hex).unwrap());
        Id::from(Scalar::from_repr(repr).unwrap())
    }

    /// The identifiers `ParticipantIdGenerator::random` derives from the
    /// seed `random_seed()` with `count = 5`.
    const RANDOM_IDS: [&str; 5] = [
        "134de46908fd0867a9c14ed96e90cd34be47e2b052ca266499687adae4cfe445",
        "5b182d31afa277bcfb5d6316c31e231004d29f2c99e4dec0c384d7a46439c8ca",
        "cb15c36dfe7b15c253e3f9fde1fd9ccfbd75839ff6dccca49700cb831dc5802e",
        "bb3a92d716f6a8d94d82295fd120b23d42ec8543a405ecd82e519ab0fe4ef965",
        "a0fff4c9e992f0d1acc8bc90fe6ae31dee280a0175a028a6333dde56de2121ec",
    ];

    fn random_seed() -> [u8; 32] {
        let mut rng = rand_chacha::ChaCha8Rng::from_seed([1u8; 32]);
        let mut seed = [0u8; 32];
        rng.fill_bytes(&mut seed);
        seed
    }

    fn five() -> NonZeroUsize {
        NonZeroUsize::new(5).unwrap()
    }

    #[test]
    fn test_sequential_participant_number_generator() {
        let generator = ParticipantIdGenerator::sequential(Some(Id::ONE), Some(Id::ONE), five());
        let list: Vec<_> = generator.try_iter().unwrap().collect();
        assert_eq!(list, ids(1..=5));
    }

    #[test]
    fn test_random_participant_number_generator() {
        let generator = ParticipantIdGenerator::<Id>::random(random_seed(), five());
        let list: Vec<_> = generator.try_iter().unwrap().collect();
        let expected: Vec<_> = RANDOM_IDS.iter().map(|hex| id_from_hex(hex)).collect();
        assert_eq!(list, expected);
    }

    #[test]
    fn test_list_participant_number_generator() {
        let list = ids([10, 20, 30, 40, 50]);
        let generator = ParticipantIdGenerator::list(&list);
        let produced: Vec<_> = generator.try_iter().unwrap().collect();
        assert_eq!(produced, list);
    }

    #[test]
    fn test_list_and_sequential_number_generator() {
        let list = ids([10, 20, 30, 40, 50]);
        let set = [
            ParticipantIdGenerator::list(&list),
            ParticipantIdGenerator::sequential(Some(id(51)), Some(Id::ONE), five()),
        ];
        let collection = ParticipantIdGeneratorCollection::from(&set[..]);

        let expected = ids([10, 20, 30, 40, 50, 51, 52, 53, 54, 55]);
        assert!(collection.iter().eq(expected));
    }

    #[test]
    fn test_list_and_random_number_generator() {
        let list = ids([10, 20, 30, 40, 50]);
        let set = [
            ParticipantIdGenerator::list(&list),
            ParticipantIdGenerator::random(random_seed(), five()),
        ];
        let collection = ParticipantIdGeneratorCollection::from(&set);

        let expected = list
            .iter()
            .cloned()
            .chain(RANDOM_IDS.iter().map(|hex| id_from_hex(hex)));
        assert!(collection.iter().eq(expected));
    }

    #[test]
    fn test_empty_list_and_sequential_number_generator() {
        let list: [Id; 0] = [];
        let generators = [
            ParticipantIdGenerator::list(&list),
            ParticipantIdGenerator::sequential(None, None, five()),
        ];
        let collection = ParticipantIdGeneratorCollection::from(&generators);
        let list: Vec<_> = collection.iter().collect();
        assert_eq!(list, ids(1..=5));
    }

    #[test]
    fn participant_id_generator_constructors_and_display_work() {
        let default = ParticipantIdGenerator::<Id>::default();
        assert_eq!(
            default.to_string(),
            "Sequential { start: 0000000000000000000000000000000000000000000000000000000000000001, increment: 0000000000000000000000000000000000000000000000000000000000000001, count: 65535 }"
        );

        let sequential = ParticipantIdGenerator::sequential(
            Some(id(2)),
            Some(id(3)),
            NonZeroUsize::new(2).unwrap(),
        );
        assert_eq!(
            sequential.to_string(),
            "Sequential { start: 0000000000000000000000000000000000000000000000000000000000000002, increment: 0000000000000000000000000000000000000000000000000000000000000003, count: 2 }"
        );

        let random =
            ParticipantIdGenerator::<Id>::random([0xab; 32], NonZeroUsize::new(1).unwrap());
        assert_eq!(
            random.to_string(),
            "Random { seed: abababababababababababababababababababababababababababababababab, count: 1 }"
        );

        let list = ids([4, 5]);
        assert_eq!(
            ParticipantIdGenerator::list(&list).to_string(),
            "List { list: 0000000000000000000000000000000000000000000000000000000000000004, 0000000000000000000000000000000000000000000000000000000000000005, }"
        );
    }

    #[test]
    fn participant_id_generator_collection_accepts_vec_sources() {
        let list = ids([8, 9]);
        let list_generator = ParticipantIdGenerator::from(list.as_slice());
        let generators = vec![list_generator];
        let collection = ParticipantIdGeneratorCollection::from(generators.as_slice());

        assert_eq!(collection.iter().collect::<Vec<_>>(), list);
    }

    #[test]
    fn invalid_generators_stop_collection_iteration_for_good() {
        let list = ids([2]);
        let generators = [
            ParticipantIdGenerator::Sequential {
                start: id(1),
                increment: id(1),
                count: 0,
            },
            ParticipantIdGenerator::list(&list),
        ];
        let collection = ParticipantIdGeneratorCollection::from(&generators);

        let mut iter = collection.iter();
        assert_eq!(iter.next(), None);
        // Fused: the list generator after the broken one is never reached.
        assert_eq!(iter.next(), None);

        assert_eq!(
            generators[0].try_iter().err(),
            Some(Error::InvalidGenerator(
                "The count must be greater than zero"
            ))
        );
    }

    #[test]
    fn zero_identifier_ends_only_its_own_generator() {
        let list = ids([3, 0, 4]);
        let generators = [
            ParticipantIdGenerator::list(&list),
            ParticipantIdGenerator::sequential(Some(id(7)), None, NonZeroUsize::new(2).unwrap()),
        ];
        let collection = ParticipantIdGeneratorCollection::from(&generators);
        assert_eq!(collection.iter().collect::<Vec<_>>(), ids([3, 7, 8]));
    }
}
