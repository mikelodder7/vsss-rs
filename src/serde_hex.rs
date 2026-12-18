/*
    Copyright Michael Lodder. All Rights Reserved.
    SPDX-License-Identifier: Apache-2.0
*/
//! Serde helpers for byte fields: a lowercase hex string in human-readable
//! formats and raw bytes in binary formats.
//!
//! Use with `#[serde(with = "crate::serde_hex")]` on a `Vec<u8>` or
//! `[u8; N]` field. Deserialization also accepts a sequence of `u8`, the
//! encoding produced before these helpers existed.
use crate::Vec;
use core::{fmt, marker::PhantomData};
use serde::{
    Deserializer, Serializer,
    de::{self, SeqAccess, Visitor},
};

/// Serialize `bytes` as hex when the format is human-readable, else as raw bytes.
pub(crate) fn serialize<T, S>(bytes: &T, serializer: S) -> Result<S::Ok, S::Error>
where
    T: AsRef<[u8]> + ?Sized,
    S: Serializer,
{
    let bytes = bytes.as_ref();
    if serializer.is_human_readable() {
        serializer.collect_str(&HexDisplay(bytes))
    } else {
        serializer.serialize_bytes(bytes)
    }
}

/// Deserialize bytes written by [`serialize`], or a legacy sequence of `u8`.
pub(crate) fn deserialize<'de, T, D>(deserializer: D) -> Result<T, D::Error>
where
    T: FromHexBytes,
    D: Deserializer<'de>,
{
    let visitor = BytesVisitor(PhantomData);
    if deserializer.is_human_readable() {
        deserializer.deserialize_any(visitor)
    } else {
        deserializer.deserialize_byte_buf(visitor)
    }
}

/// A byte container [`deserialize`] can build.
pub(crate) trait FromHexBytes: Sized {
    /// Describes the expected input for error messages.
    fn expecting(f: &mut fmt::Formatter<'_>) -> fmt::Result;
    /// Decode from a hex string.
    fn from_hex<E: de::Error>(hex: &str) -> Result<Self, E>;
    /// Copy from a byte slice.
    fn from_slice<E: de::Error>(bytes: &[u8]) -> Result<Self, E>;
    /// Collect from a sequence of `u8`.
    fn from_seq<'de, A: SeqAccess<'de>>(seq: A) -> Result<Self, A::Error>;
    /// Take ownership of a byte buffer.
    fn from_vec<E: de::Error>(bytes: Vec<u8>) -> Result<Self, E> {
        Self::from_slice(&bytes)
    }
}

impl FromHexBytes for Vec<u8> {
    fn expecting(f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a hex string or a byte sequence")
    }

    fn from_hex<E: de::Error>(hex: &str) -> Result<Self, E> {
        let mut out = vec![0u8; hex.len() / 2];
        decode_hex_into(hex, &mut out).map_err(E::custom)?;
        Ok(out)
    }

    fn from_slice<E: de::Error>(bytes: &[u8]) -> Result<Self, E> {
        Ok(bytes.to_vec())
    }

    fn from_seq<'de, A: SeqAccess<'de>>(mut seq: A) -> Result<Self, A::Error> {
        let mut out = Vec::with_capacity(seq.size_hint().unwrap_or(0));
        while let Some(b) = seq.next_element::<u8>()? {
            out.push(b);
        }
        Ok(out)
    }

    fn from_vec<E: de::Error>(bytes: Vec<u8>) -> Result<Self, E> {
        Ok(bytes)
    }
}

impl<const N: usize> FromHexBytes for [u8; N] {
    fn expecting(f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "a hex string or a sequence of {N} bytes")
    }

    fn from_hex<E: de::Error>(hex: &str) -> Result<Self, E> {
        let mut out = [0u8; N];
        decode_hex_into(hex, &mut out).map_err(E::custom)?;
        Ok(out)
    }

    fn from_slice<E: de::Error>(bytes: &[u8]) -> Result<Self, E> {
        bytes
            .try_into()
            .map_err(|_| E::invalid_length(bytes.len(), &Len(N)))
    }

    fn from_seq<'de, A: SeqAccess<'de>>(mut seq: A) -> Result<Self, A::Error> {
        let mut out = [0u8; N];
        for (i, slot) in out.iter_mut().enumerate() {
            *slot = seq
                .next_element::<u8>()?
                .ok_or_else(|| de::Error::invalid_length(i, &Len(N)))?;
        }
        if seq.next_element::<u8>()?.is_some() {
            return Err(de::Error::invalid_length(N + 1, &Len(N)));
        }
        Ok(out)
    }
}

/// Decodes `hex` into `out`, which must hold exactly `hex.len() / 2` bytes.
/// Accepts both cases; rejects odd lengths, non-hex characters, and length
/// mismatches with a static message suitable for `de::Error::custom`.
fn decode_hex_into(hex: &str, out: &mut [u8]) -> Result<(), &'static str> {
    let digits = hex.as_bytes();
    if !digits.len().is_multiple_of(2) {
        return Err("hex string has an odd length");
    }
    if digits.len() / 2 != out.len() {
        return Err("hex string has the wrong length");
    }
    let nibble = |d: u8| -> Result<u8, &'static str> {
        match d {
            b'0'..=b'9' => Ok(d - b'0'),
            b'a'..=b'f' => Ok(d - b'a' + 10),
            b'A'..=b'F' => Ok(d - b'A' + 10),
            _ => Err("hex string has a non-hex character"),
        }
    };
    for (byte, pair) in out.iter_mut().zip(digits.as_chunks::<2>().0) {
        *byte = (nibble(pair[0])? << 4) | nibble(pair[1])?;
    }
    Ok(())
}

/// Formats bytes as lowercase hex without allocating.
struct HexDisplay<'a>(&'a [u8]);

impl fmt::Display for HexDisplay<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.iter().try_for_each(|b| write!(f, "{b:02x}"))
    }
}

/// The expected byte length, for `invalid_length` errors.
struct Len(usize);

impl de::Expected for Len {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} bytes", self.0)
    }
}

struct BytesVisitor<T>(PhantomData<T>);

impl<'de, T: FromHexBytes> Visitor<'de> for BytesVisitor<T> {
    type Value = T;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        T::expecting(f)
    }

    fn visit_str<E: de::Error>(self, v: &str) -> Result<T, E> {
        T::from_hex(v)
    }

    fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<T, E> {
        T::from_slice(v)
    }

    fn visit_byte_buf<E: de::Error>(self, v: Vec<u8>) -> Result<T, E> {
        T::from_vec(v)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, seq: A) -> Result<T, A::Error> {
        T::from_seq(seq)
    }
}

#[cfg(test)]
mod tests {
    use crate::tests::utils::assert_serde_round_trip;
    use std::{
        string::{String, ToString},
        vec,
        vec::Vec,
    };

    #[derive(Debug, PartialEq, serde::Serialize, serde::Deserialize)]
    struct Fields {
        #[serde(with = "super")]
        dynamic: Vec<u8>,
        #[serde(with = "super")]
        fixed: [u8; 4],
    }

    fn sample() -> Fields {
        Fields {
            dynamic: vec![0x00, 0xab, 0xff],
            fixed: [0xde, 0xad, 0xbe, 0xef],
        }
    }

    #[test]
    fn human_readable_formats_write_hex() {
        let json = serde_json::to_string(&sample()).unwrap();
        assert_eq!(json, r#"{"dynamic":"00abff","fixed":"deadbeef"}"#);
        let yaml = yaml_serde::to_string(&sample()).unwrap();
        assert!(
            yaml.contains("00abff") && yaml.contains("deadbeef"),
            "{yaml}"
        );
        let toml = toml::to_string(&sample()).unwrap();
        assert!(toml.contains(r#"dynamic = "00abff""#), "{toml}");
    }

    #[test]
    fn binary_formats_write_raw_bytes() {
        let bytes = postcard::to_stdvec(&sample()).unwrap();
        assert_eq!(bytes, [3, 0x00, 0xab, 0xff, 4, 0xde, 0xad, 0xbe, 0xef]);
    }

    #[test]
    fn round_trips_through_every_format() {
        assert_serde_round_trip(&sample());
        assert_serde_round_trip(&Fields {
            dynamic: Vec::new(),
            fixed: [0; 4],
        });
    }

    #[test]
    fn legacy_integer_arrays_still_decode() {
        let json = r#"{"dynamic":[0,171,255],"fixed":[222,173,190,239]}"#;
        assert_eq!(serde_json::from_str::<Fields>(json).unwrap(), sample());
    }

    #[test]
    fn wrong_lengths_and_bad_hex_are_errors() {
        for json in [
            r#"{"dynamic":"00","fixed":"deadbe"}"#,
            r#"{"dynamic":"00","fixed":"deadbeef00"}"#,
            r#"{"dynamic":"00","fixed":[1,2,3]}"#,
            r#"{"dynamic":"00","fixed":[1,2,3,4,5]}"#,
            r#"{"dynamic":"0","fixed":"deadbeef"}"#,
            r#"{"dynamic":"zz","fixed":"deadbeef"}"#,
            r#"{"dynamic":7,"fixed":"deadbeef"}"#,
        ] {
            assert!(serde_json::from_str::<Fields>(json).is_err(), "{json}");
        }
        let short = postcard::to_stdvec(&(vec![0u8], vec![1u8, 2, 3])).unwrap();
        assert!(postcard::from_bytes::<Fields>(&short).is_err());
        let msg: String = serde_json::from_str::<Fields>(r#"{"dynamic":"","fixed":[1]}"#)
            .unwrap_err()
            .to_string();
        assert!(msg.contains("4 bytes"), "{msg}");
    }
}
