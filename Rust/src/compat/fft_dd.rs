//! FFT in double-double für Reduce, wie `falcon_fft_dd` und
//! `falcon_ifft_dd` in `C/src/fft.c`: dieselbe Rekursion, dieselbe
//! Wurzeltabelle (`fft_dd_table.rs`), dieselbe Reihenfolge der Operationen.

use zeroize::Zeroize;

use super::dd::{Dd, DdCplx};
use super::fft_dd_table::ZETA_DD_BITS;
use crate::fpr::Fpr;

fn zeta(h: usize, k: usize) -> DdCplx {
    let (a, b, c, d) = ZETA_DD_BITS[h + k];
    DdCplx {
        re: Dd {
            hi: Fpr::from_bits(a),
            lo: Fpr::from_bits(b),
        },
        im: Dd {
            hi: Fpr::from_bits(c),
            lo: Fpr::from_bits(d),
        },
    }
}

/// out (n Werte) aus a (n Werte, Abstand `stride` in `a`).
fn fft_rec(out: &mut [DdCplx], a: &[Dd], stride: usize) {
    let n = out.len();
    if n == 1 {
        out[0] = DdCplx {
            re: a[0],
            im: Dd::from_fpr(Fpr::ZERO),
        };
        return;
    }
    let h = n / 2;
    {
        let (lo, hi) = out.split_at_mut(h);
        fft_rec(lo, a, 2 * stride);
        fft_rec(hi, &a[stride..], 2 * stride);
    }
    for k in 0..h {
        let v0 = out[k];
        let t = zeta(h, k).mul(out[k + h]);
        out[k] = v0.add(t);
        out[k + h] = v0.sub(t);
    }
}

pub(super) fn fft_dd(out: &mut [DdCplx], a: &[Dd]) {
    debug_assert!(out.len() == a.len() && a.len().is_power_of_two() && a.len() <= 1024);
    fft_rec(out, a, 1);
}

/// out[0], out[stride], … aus a (n Werte); tmp bietet Platz für 2n Werte.
fn ifft_rec(out: &mut [Dd], stride: usize, a: &[DdCplx], tmp: &mut [DdCplx]) {
    let n = a.len();
    if n == 1 {
        out[0] = a[0].re;
        return;
    }
    let h = n / 2;
    let (cur, rest) = tmp.split_at_mut(n);
    for k in 0..h {
        let x = a[k];
        let y = a[k + h];
        cur[k] = x.add(y).half();
        let z = zeta(h, k).adj();
        cur[k + h] = x.sub(y).mul(z).half();
    }
    let (t0, t1) = cur.split_at(h);
    ifft_rec(out, 2 * stride, t0, rest);
    ifft_rec(&mut out[stride..], 2 * stride, t1, rest);
}

pub(super) fn ifft_dd(out: &mut [Dd], a: &[DdCplx]) {
    let n = a.len();
    debug_assert!(out.len() == n && n.is_power_of_two() && n <= 1024);
    let mut tmp = vec![DdCplx::default(); 2 * n];
    ifft_rec(out, 1, a, &mut tmp);
    tmp.zeroize();
}

#[cfg(test)]
mod tests {
    use super::*;

    /// ifft(fft(a)) ≈ a (auf rund 100 Bit).
    #[test]
    fn roundtrip() {
        for n in [2usize, 4, 64, 1024] {
            let a: Vec<Dd> = (0..n)
                .map(|i| Dd::from_fpr(Fpr::of_i64((i as i64 * 7919) % 1000 - 500)))
                .collect();
            let mut f = vec![DdCplx::default(); n];
            fft_dd(&mut f, &a);
            let mut back = vec![Dd::default(); n];
            ifft_dd(&mut back, &f);
            for i in 0..n {
                let d = back[i].sub(a[i]);
                let err = f64::from_bits(d.hi.to_bits()).abs();
                assert!(err < 1e-25, "n = {n}, i = {i}: {err}");
            }
        }
    }
}
