//! Represents the Galois field of 2^4 elements. This implementation uses
//! constant-time operations throughout Shamir secret sharing. Many implementations
//! use lookup tables, which improve speed but leak secret information.
//! No lookup tables are used because cryptographic operations should:
//!
//! 1. Ensure runtime is independent of secret data.
//! 2. Ensure code access patterns are independent of secret data.
//! 3. Ensure data access patterns are independent of secret data.

binary_field! {
    /// Represents the finite field GF(2^4) with 16 elements.
    /// Elements are stored in the lower nibble of a `u8` (values `0x00..=0x0F`).
    /// Uses the irreducible polynomial x^4 + x + 1 for multiplication.
    pub struct Gf16;
    /// Represents an identifier in the Galois Field GF(2^4).
    ///
    /// Used solely for sequential participant ID generation because addition in
    /// GF(16) is XOR; otherwise, identifiers would oscillate between the starting
    /// number and the incremented number instead of increasing.
    pub struct IdentifierGf16;
    mul: gf16_mul,
    bits: 4,
    prime_field: {
        /// TWO_INV = 2^(-1) in GF(2^4): 2 * 9 = 1, so TWO_INV = 9.
        const TWO_INV: Self = Self(9);
        /// x = 2 is a primitive root of GF(2^4): powers of 2 generate all 15 non-zero elements.
        const MULTIPLICATIVE_GENERATOR: Self = Self(2);
        /// S = 0 since |GF(16)*| = 15 is odd (2-adic valuation of 15 is 0).
        const S: u32 = 0;
        /// The 2^S = 1-st root of unity is 1 (trivially).
        const ROOT_OF_UNITY: Self = Self(1);
        const ROOT_OF_UNITY_INV: Self = Self(1);
        /// DELTA = MULTIPLICATIVE_GENERATOR^(2^S) = 2^1 = 2.
        const DELTA: Self = Self(2);
    }
}

/// Constant-time multiplication in GF(2^4) modulo x^4 + x + 1.
///
/// Uses the `i8` arithmetic trick for constant-time operation:
/// `-(b & 1)` in signed arithmetic gives 0 (b even) or -1/0xFF (b odd),
/// serving as a branchless conditional mask.
/// Reduction: when bit 3 overflows on left-shift, XOR with 0x03 (= x + 1,
/// the non-leading terms of the irreducible polynomial x^4 + x + 1).
fn gf16_mul(a: u8, b: u8) -> u8 {
    let mut a = (a & 0x0f) as i8;
    let mut b = (b & 0x0f) as i8;
    let mut r = 0i8;
    for _ in 0..4 {
        // If the LSB of b is 1, XOR a into the accumulator (constant-time via -(b&1)).
        r ^= a & -(b & 1);
        b >>= 1;
        // Extract bit 3 of a (the overflow bit after a left-shift).
        let hi = (a as u8 >> 3) as i8 & 1;
        // Create an all-ones mask if bit 3 was set, zero otherwise.
        let t = -hi;
        // Shift a left by 1, masking to 4 bits.
        a = (a << 1) & 0x0f;
        // If bit 3 was set, reduce by XOR with x+1 = 0x03 (the non-leading
        // terms of the irreducible polynomial x^4 + x + 1).
        a ^= 0x03i8 & t;
    }
    (r & 0x0f) as u8
}

#[cfg(test)]
#[cfg(any(feature = "alloc", feature = "std"))]
mod tests {
    use super::*;
    use std::collections::HashSet;

    binary_field_tests! {
        Gf16, IdentifierGf16,
        mul: gf16_mul,
        reference_mul: gf16_cmp::gf16_mul,
        reference_inv: gf16_cmp::gf16_inv,
        bits: 4,
        max: 15,
        formatted: (0x0a, "10", "a", "A", "1010"),
    }

    #[test]
    fn known_values() {
        // Powers of 2 (= x) in GF(2^4) with poly x^4+x+1:
        // x^1=2, x^2=4, x^3=8, x^4=3, x^5=6, x^6=12, x^7=11,
        // x^8=5, x^9=10, x^10=7, x^11=14, x^12=15, x^13=13, x^14=9, x^15=1
        let powers: [u8; 15] = [2, 4, 8, 3, 6, 12, 11, 5, 10, 7, 14, 15, 13, 9, 1];
        let mut val = Gf16(1);
        let generator = Gf16(2);
        for &expected in &powers {
            val *= generator;
            assert_eq!(val.0, expected);
        }

        // 2^(-1) = 9
        assert_eq!(Gf16(2).invert().unwrap().0, 9);
        // 3^(-1): 3 = x^4, so 3^(-1) = 2^(-4) = 2^11 = 14
        assert_eq!(Gf16(3).invert().unwrap().0, 14);
        // 1^(-1) = 1
        assert_eq!(Gf16(1).invert().unwrap().0, 1);
        // 0 has no inverse
        assert!(bool::from(Gf16(0).invert().is_none()));
    }

    /// Audit finding #3 (GF(16) analogue): sequential identifier
    /// generation must halt cleanly at 15 instead of saturating to
    /// an out-of-field value or pinning at 15.
    #[test]
    fn poc3_gf16_inc_bounds_check() {
        // Start near the upper boundary. Old saturating code would
        // pin at 15 (or leak values outside GF(16) with larger
        // increments); new code halts the stream after 15.
        let start = IdentifierGf16(Gf16(13));
        let inc = IdentifierGf16(Gf16(1));
        let seq = ParticipantIdGenerator::Sequential {
            start,
            increment: inc,
            count: 10,
        };
        let generators = [seq];
        let collection = ParticipantIdGeneratorCollection::from(&generators[..]);
        let ids: Vec<_> = collection.iter().collect();

        let mut seen = HashSet::new();
        for id in &ids {
            assert!(
                seen.insert(id.0.0),
                "duplicate identifier emitted: {}",
                id.0.0
            );
            assert!(
                id.0.0 > 0 && id.0.0 < 16,
                "id out of GF(16) range: {}",
                id.0.0
            );
        }
        assert!(
            ids.len() <= 3,
            "generator emitted {} ids past GF(16) boundary — saturating_add regression",
            ids.len()
        );
    }
}

#[cfg(test)]
#[cfg(any(feature = "alloc", feature = "std"))]
mod gf16_cmp {
    // Reference implementation using carryless multiplication with explicit reduction.
    // Based on: https://github.com/mikelodder7/mayo/blob/main/src/gf16.rs
    // Irreducible polynomial: x^4 + x + 1.
    // Reduction rule: x^4 = x + 1, x^5 = x^2 + x, x^6 = x^3 + x^2.
    // For the degree-6 product of two degree-3 polynomials, high nibble bits 4-6
    // each reduce to two lower-bit contributions:
    //   bit 4 -> bits 0,1 (x^4 = x+1)
    //   bit 5 -> bits 1,2 (x^5 = x^2+x)
    //   bit 6 -> bits 2,3 (x^6 = x^3+x^2)
    // So: result = (low nibble) ^ (high_nibble >> 4) ^ (high_nibble >> 3).

    /// Multiply two GF(16) elements mod x^4 + x + 1.
    pub fn gf16_mul(a: u8, b: u8) -> u8 {
        let mut p: u8 = 0;
        p ^= (a & 1).wrapping_mul(b);
        p ^= (a & 2).wrapping_mul(b);
        p ^= (a & 4).wrapping_mul(b);
        p ^= (a & 8).wrapping_mul(b);
        let top_p = p & 0xf0;
        (p ^ (top_p >> 4) ^ (top_p >> 3)) & 0x0f
    }

    /// Compute a^(-1) in GF(16) via a^14 = a^8 * a^4 * a^2.
    pub fn gf16_inv(a: u8) -> u8 {
        let a2 = gf16_mul(a, a);
        let a4 = gf16_mul(a2, a2);
        let a8 = gf16_mul(a4, a4);
        let a6 = gf16_mul(a2, a4);
        gf16_mul(a8, a6)
    }
}
