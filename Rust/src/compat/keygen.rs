//! Ablauf des Keygen wie `falcon_generate_ntru_keys` in `C/src/ntrugen.c`
//! (und `generate_ntru_keys` in Python): f, g als Summe von SamplerZ,
//! Prüfung „invertierbar mod q“ und γ ≤ 1,17·√q, dann NTRUSolve von C.
//! Höchstens 5000 Versuche wie in C.

use zeroize::Zeroizing;

use super::ntrusolve::{ct_solve_ntru, KEYGEN_NORM_BOUND};
use crate::ct::{declassify, mask64_from_bit};
use crate::fft::fft;
use crate::fpr::Fpr;
use crate::modq;
use crate::params::{Params, Q};
use crate::prng::RandomSource;
use crate::sampler::sampler_z;

/// Versuche wie `MAX_ATTEMPTS` in C.
const MAX_ATTEMPTS: usize = 5000;

fn fpr(x: f64) -> Fpr {
    Fpr::from_bits(x.to_bits())
}

/// σ* = 1,17·√(q/8192), öffentliche Konstante, in `f64` wie in C.
fn sigma_star() -> Fpr {
    fpr(1.17 * (Q as f64 / 8192.0).sqrt())
}

/// Je Koeffizient die Summe von 4096/n Ziehungen SamplerZ(0, σ*).
pub(super) fn sample_short_poly(
    n: usize,
    params: &Params,
    rng: &mut impl RandomSource,
) -> Zeroizing<Vec<i32>> {
    let m = 4096 / n;
    let sigma = sigma_star();
    let mut a = Zeroizing::new(vec![0i32; n]);
    for c in a.iter_mut() {
        let mut s = 0i64;
        for _ in 0..m {
            s += sampler_z(Fpr::ZERO, sigma, params, rng);
        }
        *c = s as i32;
    }
    a
}

/// Maske: f ist modulo q invertierbar (alle NTT-Werte ≠ 0).
fn invertible_mask(f: &[i32]) -> u64 {
    let mut t: Zeroizing<Vec<u32>> = Zeroizing::new(f.iter().map(|&x| modq::from_i32(x)).collect());
    modq::ntt(&mut t);
    mask64_from_bit(1 - (modq::any_zero_mask(&t) & 1) as u64)
}

/// γ wie `falcon_gram_schmidt_norm` in C: max(√(‖f‖² + ‖g‖²),
/// √(Σ q²/(|f̂ₖ|² + |ĝₖ|²) / n)). Dazu eine Maske „ein Nenner ist 0“
/// (dann ist γ in C unendlich).
pub(super) fn gram_schmidt_norm(f: &[i32], g: &[i32]) -> (Fpr, u64) {
    let n = f.len();
    let nsq: i64 = f.iter().chain(g.iter()).map(|&x| x as i64 * x as i64).sum();
    // Umwandlung über i64 (in C über uint64_t; gleicher Wert, aber ohne
    // die Verzweigung, die ctgrind in C gefunden hat).
    let first = Fpr::of_i64(nsq).sqrt();
    let q2 = Fpr::of_i64(Q as i64 * Q as i64);
    let fv: Zeroizing<Vec<Fpr>> =
        Zeroizing::new(f.iter().map(|&x| Fpr::of_i64(x as i64)).collect());
    let gv: Zeroizing<Vec<Fpr>> =
        Zeroizing::new(g.iter().map(|&x| Fpr::of_i64(x as i64)).collect());
    let fh = fft(&fv);
    let gh = fft(&gv);
    let mut total = Fpr::ZERO;
    let mut zero = 0u64;
    for k in 0..n {
        let den = (fh[k].re * fh[k].re + fh[k].im * fh[k].im)
            + (gh[k].re * gh[k].re + gh[k].im * gh[k].im);
        let z = !Fpr::ZERO.lt_mask(den);
        let term = q2 / Fpr::select(z, den, Fpr::ONE);
        total = total + Fpr::select(z, term, Fpr::ZERO);
        zero |= z;
    }
    let second = (total / Fpr::of_i64(n as i64)).sqrt();
    let larger = Fpr::select(first.lt_mask(second), first, second);
    (larger, zero)
}

/// Ergebnis: f, g, F, G (geheim).
pub(crate) type Keys = (
    Zeroizing<Vec<i32>>,
    Zeroizing<Vec<i32>>,
    Zeroizing<Vec<i32>>,
    Zeroizing<Vec<i32>>,
);

/// Keygen für Grad n (n = params.n() im Betrieb; kleinere n nur in den
/// Tests, mit σmin/σmax von Falcon-512 wie in den C-Tests). `None` nach
/// 5000 Fehlversuchen.
pub(crate) fn generate(n: usize, params: &Params, rng: &mut impl RandomSource) -> Option<Keys> {
    let gs_bound = fpr(1.17 * (Q as f64).sqrt());
    for _ in 0..MAX_ATTEMPTS {
        let f = sample_short_poly(n, params, rng);
        let g = sample_short_poly(n, params, rng);
        // Jede Prüfung ergibt ein geheimes Bit; frei wird nur „verwerfen“.
        let (gamma, zero) = gram_schmidt_norm(&f, &g);
        let good = invertible_mask(&f) & !gs_bound.lt_mask(gamma) & !zero & 1;
        if declassify(good) == 0 {
            continue;
        }
        let (big_f, big_g, solved) = ct_solve_ntru(&f, &g, Q as i32, KEYGEN_NORM_BOUND);
        if declassify(solved) == 0 {
            continue;
        }
        return Some((f, g, big_f, big_g));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::super::stream::ShakeStream;
    use super::*;
    use crate::kat::vectors::load;
    use crate::params::{FALCON_1024, FALCON_512};

    fn params(n: usize) -> &'static Params {
        if n == 1024 {
            &FALCON_1024
        } else {
            &FALCON_512
        }
    }

    fn ints(v: &[i128]) -> Vec<i32> {
        v.iter().map(|&x| x as i32).collect()
    }

    #[test]
    fn sample_short_poly_vectors() {
        for c in load("ntrugen.sample_short_poly").iter().filter(|c| c.ok()) {
            let want = c.ints("out");
            let n = want.len();
            let bytes = c.bytes("random");
            let mut src = Bytes {
                data: bytes.clone(),
                pos: 0,
            };
            src.data.extend_from_slice(&[0; 8]);
            let got = sample_short_poly(n, params(c.ints("params")[0] as usize), &mut src);
            assert_eq!(&got[..], &ints(&want)[..], "Fall {}", c.index);
            assert_eq!(src.pos, bytes.len(), "Fall {}: Bytes", c.index);
        }
    }

    #[test]
    fn gram_schmidt_norm_vectors() {
        let mut checked = 0;
        for c in load("ntrugen.gram_schmidt_norm").iter().filter(|c| c.ok()) {
            let (f, g) = (ints(&c.ints("f")), ints(&c.ints("g")));
            let want = c.float("out");
            let (got, zero) = gram_schmidt_norm(&f, &g);
            if f64::from_bits(want).is_infinite() {
                assert_eq!(zero, u64::MAX, "Fall {}", c.index);
            } else {
                assert_eq!(zero, 0, "Fall {}", c.index);
                assert_eq!(got.to_bits(), want, "Fall {}", c.index);
            }
            checked += 1;
        }
        assert!(checked > 10);
    }

    /// Die 30 Keygen-Fälle aus Python (n = 2 … 1024): byte-genau dieselben
    /// f, g, F, G.
    #[test]
    fn flow_keygen_vectors() {
        let mut checked = 0;
        for c in load("flow.keygen") {
            let n = c.int("n") as usize;
            let mut rng = ShakeStream::new(&c.bytes("seed"));
            let (f, g, big_f, big_g) = generate(n, params(n), &mut rng).expect("Keygen");
            assert_eq!(
                &f[..],
                &ints(&c.ints("key0"))[..],
                "Fall {} (n = {n}): f",
                c.index
            );
            assert_eq!(
                &g[..],
                &ints(&c.ints("key1"))[..],
                "Fall {} (n = {n}): g",
                c.index
            );
            assert_eq!(
                &big_f[..],
                &ints(&c.ints("key2"))[..],
                "Fall {} (n = {n}): F",
                c.index
            );
            assert_eq!(
                &big_g[..],
                &ints(&c.ints("key3"))[..],
                "Fall {} (n = {n}): G",
                c.index
            );
            checked += 1;
        }
        assert_eq!(checked, 30);
    }

    /// Feste Bytes mit dem Verbrauch von `ShakeStream`.
    struct Bytes {
        data: Vec<u8>,
        pos: usize,
    }

    impl RandomSource for Bytes {
        fn fill(&mut self, out: &mut [u8]) {
            out.copy_from_slice(&self.data[self.pos..self.pos + out.len()]);
            self.pos += out.len();
        }
        fn ber_u64(&mut self, z: u64) -> u64 {
            let u = u64::from_be_bytes(self.data[self.pos..self.pos + 8].try_into().unwrap());
            self.pos += super::super::stream::ber_consumed(u, z) as usize;
            u
        }
    }
}
