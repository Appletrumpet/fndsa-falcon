//! Polynome in ℤ[x]/(xᵐ + 1) mit Koeffizienten fester Breite, wie
//! `C/src/fixpoly.c`. Ein Polynom sind m Koeffizienten zu je `len`
//! Wörtern, flach hintereinander. Breiten und m sind öffentlich.

use zeroize::Zeroize;

use super::fixint::{self as fi, MAX_LIMBS};

fn karatsuba_leaf(aw: usize, bw: usize) -> usize {
    let w = aw * bw;
    if w <= 12 {
        2
    } else if w <= 64 {
        8
    } else {
        16
    }
}

pub(super) fn from_ints(out: &mut [u32], len: usize, a: &[i32]) {
    for (i, &v) in a.iter().enumerate() {
        fi::from_i32(&mut out[i * len..(i + 1) * len], v);
    }
}

/// Jeden Koeffizienten auf olen Wörter bringen.
pub(super) fn resize(out: &mut [u32], olen: usize, a: &[u32], alen: usize, m: usize) {
    for i in 0..m {
        fi::resize(
            &mut out[i * olen..(i + 1) * olen],
            &a[i * alen..(i + 1) * alen],
        );
    }
}

/// out −= b (gleiche Breite).
pub(super) fn sub_assign(out: &mut [u32], b: &[u32], len: usize, m: usize) {
    for i in 0..m {
        fi::sub_assign(&mut out[i * len..(i + 1) * len], &b[i * len..(i + 1) * len]);
    }
}

/// Volles Produkt (2m − 1 Koeffizienten zu olen Wörtern) nach Karatsuba.
#[allow(clippy::too_many_arguments)]
fn karatsuba(
    out: &mut [u32],
    olen: usize,
    a: &[u32],
    aw: usize,
    b: &[u32],
    bw: usize,
    m: usize,
    scratch: &mut [u32],
) {
    if m <= karatsuba_leaf(aw, bw) {
        let mut p = [0u32; 2 * MAX_LIMBS];
        for w in out[..(2 * m - 1) * olen].iter_mut() {
            *w = 0;
        }
        for i in 0..m {
            for j in 0..m {
                let p = &mut p[..aw + bw];
                fi::mul_signed(p, &a[i * aw..(i + 1) * aw], &b[j * bw..(j + 1) * bw]);
                fi::acc(&mut out[(i + j) * olen..(i + j + 1) * olen], p, 0);
            }
        }
        p[..aw + bw].zeroize();
        return;
    }
    let h = m / 2;
    let (sa, rest) = scratch.split_at_mut(h * aw);
    let (sb, rest) = rest.split_at_mut(h * bw);
    let (mid, deeper) = rest.split_at_mut((2 * h - 1) * olen);

    // out[0 .. 2h−2] = a0·b0, out[2h−1] = 0, out[2h ..] = a1·b1
    karatsuba(out, olen, a, aw, b, bw, h, deeper);
    for w in out[(2 * h - 1) * olen..2 * h * olen].iter_mut() {
        *w = 0;
    }
    karatsuba(
        &mut out[2 * h * olen..],
        olen,
        &a[h * aw..],
        aw,
        &b[h * bw..],
        bw,
        h,
        deeper,
    );

    // mid = (a0 + a1)(b0 + b1) − a0·b0 − a1·b1, zu out ab Index h addiert
    for i in 0..h {
        fi::add(
            &mut sa[i * aw..(i + 1) * aw],
            &a[i * aw..(i + 1) * aw],
            &a[(h + i) * aw..(h + i + 1) * aw],
        );
        fi::add(
            &mut sb[i * bw..(i + 1) * bw],
            &b[i * bw..(i + 1) * bw],
            &b[(h + i) * bw..(h + i + 1) * bw],
        );
    }
    karatsuba(mid, olen, sa, aw, sb, bw, h, deeper);
    for i in 0..2 * h - 1 {
        let mi = &mut mid[i * olen..(i + 1) * olen];
        fi::sub_assign(mi, &out[i * olen..(i + 1) * olen]);
        fi::sub_assign(mi, &out[(2 * h + i) * olen..(2 * h + i + 1) * olen]);
    }
    for i in 0..2 * h - 1 {
        fi::add_assign(
            &mut out[(h + i) * olen..(h + i + 1) * olen],
            &mid[i * olen..(i + 1) * olen],
        );
    }
}

fn karatsuba_scratch(olen: usize, aw: usize, bw: usize, mut m: usize) -> usize {
    let mut total = 0;
    while m > karatsuba_leaf(aw, bw) {
        let h = m / 2;
        total += h * aw + h * bw + (2 * h - 1) * olen;
        m = h;
    }
    total
}

/// out = a · b mit xᵐ = −1, Koeffizienten modulo 2^(32·olen).
pub(super) fn mul(
    out: &mut [u32],
    olen: usize,
    a: &[u32],
    alen: usize,
    b: &[u32],
    blen: usize,
    m: usize,
) {
    // Operanden mit einem Wort Reserve für die Teilsummen.
    let (aw, bw) = (alen + 1, blen + 1);
    let words = m * aw + m * bw + (2 * m - 1) * olen + karatsuba_scratch(olen, aw, bw, m);
    let mut buf = vec![0u32; words];
    {
        let (wa, rest) = buf.split_at_mut(m * aw);
        let (wb, rest) = rest.split_at_mut(m * bw);
        let (full, scratch) = rest.split_at_mut((2 * m - 1) * olen);
        resize(wa, aw, a, alen, m);
        resize(wb, bw, b, blen, m);
        karatsuba(full, olen, wa, aw, wb, bw, m, scratch);
        // xᵐ = −1: out_k = full_k − full_(k+m)
        for k in 0..m {
            let o = &mut out[k * olen..(k + 1) * olen];
            if k + m < 2 * m - 1 {
                fi::sub(
                    o,
                    &full[k * olen..(k + 1) * olen],
                    &full[(k + m) * olen..(k + m + 1) * olen],
                );
            } else {
                o.copy_from_slice(&full[k * olen..(k + 1) * olen]);
            }
        }
    }
    buf.zeroize();
}

/// a0² − x·a1² (m Koeffizienten zu m/2), Gl. 3.25.
pub(super) fn field_norm(out: &mut [u32], olen: usize, a: &[u32], alen: usize, m: usize) {
    let h = m / 2;
    let mut buf = vec![0u32; 2 * h * alen + 2 * h * olen];
    {
        let (a0, rest) = buf.split_at_mut(h * alen);
        let (a1, rest) = rest.split_at_mut(h * alen);
        let (s0, s1) = rest.split_at_mut(h * olen);
        for i in 0..h {
            a0[i * alen..(i + 1) * alen].copy_from_slice(&a[2 * i * alen..(2 * i + 1) * alen]);
            a1[i * alen..(i + 1) * alen]
                .copy_from_slice(&a[(2 * i + 1) * alen..(2 * i + 2) * alen]);
        }
        mul(s0, olen, a0, alen, a0, alen, h);
        mul(s1, olen, a1, alen, a1, alen, h);
        fi::add(&mut out[..olen], &s0[..olen], &s1[(h - 1) * olen..h * olen]);
        for i in 1..h {
            fi::sub(
                &mut out[i * olen..(i + 1) * olen],
                &s0[i * olen..(i + 1) * olen],
                &s1[(i - 1) * olen..i * olen],
            );
        }
    }
    buf.zeroize();
}

/// a(x) → a(x²): h Koeffizienten zu 2h.
pub(super) fn lift(out: &mut [u32], olen: usize, a: &[u32], alen: usize, h: usize) {
    for i in 0..h {
        fi::resize(
            &mut out[2 * i * olen..(2 * i + 1) * olen],
            &a[i * alen..(i + 1) * alen],
        );
        for w in out[(2 * i + 1) * olen..(2 * i + 2) * olen].iter_mut() {
            *w = 0;
        }
    }
}

/// a(x) → a(−x).
pub(super) fn galois_conjugate(out: &mut [u32], olen: usize, a: &[u32], alen: usize, m: usize) {
    for i in 0..m {
        let o = &mut out[i * olen..(i + 1) * olen];
        fi::resize(o, &a[i * alen..(i + 1) * alen]);
        if i & 1 == 1 {
            fi::neg_assign(o);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::fixint::tests::{of_i128, to_i128};
    use super::*;

    /// Karatsuba gegen die Schulmethode in i128.
    #[test]
    fn mul_matches_schoolbook() {
        let mut x = 3u64;
        let mut rnd = |bits: u32| {
            x = x
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            ((x >> 1) as i64 >> (63 - bits)) as i128
        };
        for &m in &[1usize, 2, 4, 8, 16, 32, 64, 128] {
            for &(alen, blen) in &[(1usize, 1usize), (2, 1), (1, 2), (3, 3)] {
                let (ab, bb) = (24 * alen as u32, 24 * blen as u32);
                let av: Vec<i128> = (0..m).map(|_| rnd(ab)).collect();
                let bv: Vec<i128> = (0..m).map(|_| rnd(bb)).collect();
                let mut want = vec![0i128; m];
                for i in 0..m {
                    for j in 0..m {
                        let p = av[i] * bv[j];
                        if i + j < m {
                            want[i + j] += p;
                        } else {
                            want[i + j - m] -= p;
                        }
                    }
                }
                let a: Vec<u32> = av.iter().flat_map(|&v| of_i128(v, alen)).collect();
                let b: Vec<u32> = bv.iter().flat_map(|&v| of_i128(v, blen)).collect();
                let olen = 4;
                let mut out = vec![0u32; m * olen];
                mul(&mut out, olen, &a, alen, &b, blen, m);
                for k in 0..m {
                    assert_eq!(
                        to_i128(&out[k * olen..(k + 1) * olen]),
                        want[k],
                        "m = {m}, k = {k}"
                    );
                }
            }
        }
    }
}
