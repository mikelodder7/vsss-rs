use core::{
    fmt::{Debug, Display},
    hash::Hash,
};
use num_traits::{
    ConstOne, ConstZero, FromBytes, NumAssign, NumAssignRef, NumRef, PrimInt, ToBytes,
};

/// An extension trait for primitive integers that are used as share identifiers.
///
/// `BYTES` is the big-endian encoded width of the integer.
pub trait Primitive<const BYTES: usize>:
    PrimInt
    + NumRef
    + NumAssignRef
    + NumAssign
    + ConstOne
    + ConstZero
    + ToBytes<Bytes = [u8; BYTES]>
    + FromBytes<Bytes = [u8; BYTES]>
    + Default
    + Debug
    + Display
    + 'static
    + Hash
{
}

impl<
    P: PrimInt
        + NumRef
        + NumAssignRef
        + NumAssign
        + ConstOne
        + ConstZero
        + ToBytes<Bytes = [u8; BYTES]>
        + FromBytes<Bytes = [u8; BYTES]>
        + Default
        + Debug
        + Display
        + 'static
        + Hash,
    const BYTES: usize,
> Primitive<BYTES> for P
{
}
