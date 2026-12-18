/*
    Copyright Michael Lodder. All Rights Reserved.
    SPDX-License-Identifier: Apache-2.0
*/
//! NTRU trapdoor generation (the IBE `KeyGen`, App. B.3 of ePrint 2026/813).
use super::fft::{fft_of, pair_norm_sq};
use super::gaussian::{sample_poly, skip_poly};
use super::ring::{PolyQ, PolyZ};
use super::sampler::TrapdoorSampler;
use super::{GS_NORM_BOUND, Q, SIGMA_EXTRACT, ntru};
use crate::{Error, VsssResult};
use core::fmt::{self, Debug, Formatter};
use rand_core::CryptoRng;

/// Candidate `(f, g)` pairs tried before key generation gives up. In a
/// 200-candidate measurement, 49% had `f(1)` odd, 7.5% met the norm bound,
/// and 3 passed every check (about 1.5%), so 10 000 attempts fail with
/// probability near `e^-150`. Rejected candidates are cheap: only those that
/// pass the parity and norm tests reach the NTRU solver.
const MAX_KEYGEN_ATTEMPTS: usize = 10_000;

/// The master secret key: the NTRU trapdoor basis
/// `B = [[A(g), −A(f)], [A(G), −A(F)]]`, stored as `f, g, F, G` with
/// `f·G − g·F = q` over `Z[x]/(x^N + 1)`, together with the extraction
/// sampler built from them.
#[derive(Clone)]
#[cfg_attr(feature = "zeroize", derive(zeroize::Zeroize, zeroize::ZeroizeOnDrop))]
pub struct MasterSecretKey {
    f: PolyZ,
    g: PolyZ,
    big_f: PolyZ,
    big_g: PolyZ,
    /// The extraction sampler at width [`SIGMA_EXTRACT`], built once by
    /// [`keygen`] and wiped with the key.
    sampler: TrapdoorSampler,
}

impl Debug for MasterSecretKey {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str("MasterSecretKey { .. }")
    }
}

impl MasterSecretKey {
    /// The trapdoor polynomial `f`.
    pub fn f(&self) -> &PolyZ {
        &self.f
    }

    /// The trapdoor polynomial `g`.
    pub fn g(&self) -> &PolyZ {
        &self.g
    }

    /// The trapdoor polynomial `F`.
    pub fn big_f(&self) -> &PolyZ {
        &self.big_f
    }

    /// The trapdoor polynomial `G`.
    pub fn big_g(&self) -> &PolyZ {
        &self.big_g
    }

    /// The extraction sampler, precomputed at [`SIGMA_EXTRACT`].
    pub(crate) fn sampler(&self) -> &TrapdoorSampler {
        &self.sampler
    }

    /// The matching public key `h = g·f⁻¹ mod q`.
    pub fn public_key(&self) -> VsssResult<MasterPublicKey> {
        let f_inv = PolyQ::from(&self.f).inverse()?;
        Ok(MasterPublicKey {
            h: &PolyQ::from(&self.g) * &f_inv,
        })
    }
}

/// The master public key `h = g·f⁻¹ mod q`.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct MasterPublicKey {
    h: PolyQ,
}

impl MasterPublicKey {
    /// The public polynomial `h`.
    pub fn h(&self) -> &PolyQ {
        &self.h
    }
}

/// `‖B̃_{f,g}‖`, the larger Gram–Schmidt norm of the trapdoor basis:
/// `max(‖(g, −f)‖, ‖(q·f*/(f·f* + g·g*), q·g*/(f·f* + g·g*))‖)`.
///
/// The second term is computed in the FFT domain, where by Parseval it is
/// `q·√(Σ_j 1/(|f(ζ_j)|² + |g(ζ_j)|²) / N)`.
pub fn gram_schmidt_norm(f: &PolyZ, g: &PolyZ) -> VsssResult<f64> {
    let first = (f.norm_sq() + g.norm_sq()) as f64;
    let inv_sum: f64 = pair_norm_sq(&fft_of(f)?, &fft_of(g)?)
        .iter()
        .map(|d| 1.0 / d)
        .sum();
    let q = f64::from(Q);
    let second = q * q * inv_sum / f.coeffs().len() as f64;
    let norm = first.max(second).sqrt();
    if norm.is_finite() {
        Ok(norm)
    } else {
        Err(Error::Lattice("degenerate trapdoor"))
    }
}

/// Generate an NTRU trapdoor `(msk, mpk)` per the paper's `KeyGen(N, q)`.
///
/// Samples `f, g ← D_{N,σ_f}` and rejects until `f(1)` is odd (so `f` is
/// invertible mod `q`), `‖B̃_{f,g}‖ ≤ 1.17·√q`, and `gcd(R_f, R_g) = 1`;
/// then solves `f·G − g·F = q` and sets `h = g·f⁻¹ mod q`. As Falcon does,
/// it also builds the extraction sampler's tree and rejects the trapdoor
/// unless every leaf width `σ/‖b̃_i‖` lies in `[σ_min, σ_max]`; the norm
/// bound implies this in exact arithmetic, and the check pins it down in
/// floating point so [`extract`](super::extract) never meets a width the
/// sampler's tables do not cover.
///
/// # Timing
///
/// `f` and `g` come from the isochronous [`sample_poly`](super::sample_poly);
/// its timing is covered in `gaussian`. The NTRU solver runs on
/// fixed-width integers with public loop counts (see `ntru`). The rejection
/// loop itself is variable-time: the candidate count, `f(1)`'s parity, the
/// Gram–Schmidt norm, the solver's success, and the leaf-width check decide
/// whether a candidate is kept, but each rejected `(f, g)` is an
/// independent sample that never becomes part of the key, so they reveal
/// nothing about the key returned.
///
/// # Security
///
/// About 110-bit classical security, below 128; see the
/// [module docs](crate::lattice#security-level).
pub fn keygen(mut rng: impl CryptoRng) -> VsssResult<(MasterSecretKey, MasterPublicKey)> {
    for _ in 0..MAX_KEYGEN_ATTEMPTS {
        if let Some(keys) = keygen_attempt(&mut rng)? {
            return Ok(keys);
        }
    }
    Err(Error::Lattice("key generation exhausted its attempts"))
}

/// One candidate `(f, g)`: `Ok(None)` when it is rejected, `Ok(Some)` when
/// it yields a key pair. Every rejection consumes the same RNG draws as an
/// acceptance up to the point of rejection.
fn keygen_attempt(
    mut rng: impl CryptoRng,
) -> VsssResult<Option<(MasterSecretKey, MasterPublicKey)>> {
    let f = sample_poly(&mut rng)?;
    // gcd(R_f, 2^29) = 1 ⇔ R_f odd ⇔ f(1) odd. Checked before `g` is
    // drawn because it is the cheapest test; a rejected `f` still
    // advances the RNG past `g`'s draws, so the stream, and the key, are
    // the same as testing after both are sampled.
    if f.eval_at_one() % 2 == 0 {
        skip_poly(&mut rng);
        return Ok(None);
    }
    let g = sample_poly(&mut rng)?;
    if gram_schmidt_norm(&f, &g)? > GS_NORM_BOUND {
        return Ok(None);
    }
    // `Some` guarantees f·G − g·F = q.
    let Some((mut big_f, mut big_g)) = ntru::solve(f.coeffs(), g.coeffs(), Q) else {
        return Ok(None);
    };
    let big_f = PolyZ::from_coeffs(core::mem::take(&mut *big_f))?;
    let big_g = PolyZ::from_coeffs(core::mem::take(&mut *big_g))?;
    let Ok(sampler) = TrapdoorSampler::new(&f, &g, &big_f, &big_g, SIGMA_EXTRACT) else {
        return Ok(None);
    };
    let msk = MasterSecretKey {
        f,
        g,
        big_f,
        big_g,
        sampler,
    };
    let mpk = msk.public_key()?;
    Ok(Some((msk, mpk)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::{SeedableRng, rngs::StdRng};

    #[test]
    fn keygen_produces_a_valid_trapdoor() {
        let (msk, mpk) = keygen(StdRng::from_seed([41u8; 32])).expect("keygen");

        // f·G − g·F == q exactly over Z[x]/(x^N + 1).
        let lhs = msk
            .f()
            .checked_mul(msk.big_g())
            .and_then(|fg| fg.checked_sub(&msk.g().checked_mul(msk.big_f())?))
            .expect("small coefficients");
        assert_eq!(lhs, PolyZ::constant(i64::from(Q)).expect("in range"));

        // h·f == g mod q.
        assert_eq!(mpk.h() * &PolyQ::from(msk.f()), PolyQ::from(msk.g()));

        // Gram–Schmidt norm bound, f(1) odd, and leaf widths in range.
        let norm = gram_schmidt_norm(msk.f(), msk.g()).expect("finite");
        assert!(norm <= GS_NORM_BOUND, "norm {norm}");
        assert_eq!(msk.f().eval_at_one().rem_euclid(2), 1);
        assert!(
            TrapdoorSampler::new(msk.f(), msk.g(), msk.big_f(), msk.big_g(), SIGMA_EXTRACT).is_ok()
        );

        // F, G are size-reduced: comparable to the Gram–Schmidt bound, far
        // below q.
        let reduced = |p: &PolyZ| p.coeffs().iter().all(|c| c.unsigned_abs() < 1 << 20);
        assert!(reduced(msk.big_f()) && reduced(msk.big_g()));

        assert_eq!(msk.public_key().expect("invertible"), mpk);
        assert_eq!(std::format!("{msk:?}"), "MasterSecretKey { .. }");
    }

    #[test]
    fn gram_schmidt_norm_matches_the_direct_formula_on_a_tiny_example() {
        // With f = 1, g = 0 the second term is q·‖1/1‖ = q.
        let one = PolyZ::constant(1).expect("in range");
        let zero = PolyZ::constant(0).expect("in range");
        let norm = gram_schmidt_norm(&one, &zero).expect("finite");
        assert!((norm - f64::from(Q)).abs() < 1e-3);
        assert!(gram_schmidt_norm(&zero, &zero).is_err());
    }
}
