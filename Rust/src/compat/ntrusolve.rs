//! NTRUSolve mit konstanter Laufzeit, Schritt für Schritt wie
//! `C/src/ntrusolve.c` (gleiche Breiten, Rundenzahlen und Rechenwege),
//! damit dasselbe (F, G) herauskommt wie in C.
//!
//! Bausteine: binärer erweiterter ggT nach Pornin mit fester Blockzahl
//! (`ct_xgcd`), Reduce mit fester Rundenzahl in double-double
//! (`ct_reduce`), Feldnormen und Lift auf Zahlen fester Breite. Geheim sind
//! alle Werte; frei werden nur „Kandidat verworfen ja/nein“ nach dem ggT
//! und nach jeder Stufe (wie `FALCON_DECLASSIFY` in C).

use zeroize::{Zeroize, Zeroizing};

use super::dd::{Dd, DdCplx};
use super::fft_dd::{fft_dd, ifft_dd};
use super::fixint::{self as fi, MAX_LIMBS};
use super::fixpoly as fp;
use super::{is_neg64, mask32, mask64, nonzero32, nonzero64};
use crate::ct::declassify;
use crate::fpr::Fpr;

/// Schranke für ‖f‖² und ‖g‖²: ‖f‖² + ‖g‖² ≤ 1,17²·q < 16 823.
pub(super) const KEYGEN_NORM_BOUND: u64 = 16823;

// ---------------------------------------------------------------------------
// Hilfsfunktionen
// ---------------------------------------------------------------------------

/// r −= x & m
fn sub_masked(r: &mut [u32], x: &[u32], m: u32) {
    let mut borrow = 0u64;
    for i in 0..r.len() {
        let d = (r[i] as u64)
            .wrapping_sub((x[i] & m) as u64)
            .wrapping_sub(borrow);
        r[i] = d as u32;
        borrow = (d >> 32) & 1;
    }
}

/// r += x & m
fn add_masked(r: &mut [u32], x: &[u32], m: u32) {
    let mut carry = 0u64;
    for i in 0..r.len() {
        let s = r[i] as u64 + (x[i] & m) as u64 + carry;
        r[i] = s as u32;
        carry = s >> 32;
    }
}

/// 1, falls a < b (ohne Vorzeichen).
fn lt64(a: u64, b: u64) -> u64 {
    (a ^ ((a ^ b) | (a.wrapping_sub(b) ^ b))) >> 63
}

/// r = m ? a : b
fn select_masked(r: &mut [u32], a: &[u32], b: &[u32], m: u32) {
    for i in 0..r.len() {
        r[i] = b[i] ^ (m & (a[i] ^ b[i]));
    }
}

/// r = x·fx + y·fy mit Vorzeichen in len + 2 Wörtern; x, y ≥ 0 mit len
/// Wörtern, |fx|, |fy| ≤ 2³¹.
fn lincomb(r: &mut [u32], x: &[u32], fx: i64, y: &[u32], fy: i64) {
    let len = x.len();
    let mut carry: i128 = 0;
    for i in 0..len + 2 {
        let xw = if i < len { x[i] as i128 } else { 0 };
        let yw = if i < len { y[i] as i128 } else { 0 };
        let t = xw * fx as i128 + yw * fy as i128 + carry;
        r[i] = t as u32;
        carry = t >> 32;
    }
}

/// r >>= 31 (arithmetisch); der Wert ist durch 2³¹ teilbar.
fn shr31(r: &mut [u32]) {
    let len = r.len();
    let sign = mask32(r[len - 1] >> 31);
    for i in 0..len {
        let next = if i + 1 < len { r[i + 1] } else { sign };
        r[i] = (r[i] >> 31) | (next << 1);
    }
}

/// Näherung nach Pornin, Alg. 2, Z. 4: untere 31 und oberste 33 Bit
/// (unterhalb von Bit n).
fn approx(x: &[u32], n: u32) -> u64 {
    let high = fi::abs_bits64(x, n.wrapping_sub(33)) & ((1u64 << 33) - 1);
    (x[0] & 0x7FFF_FFFF) as u64 | (high << 31)
}

/// r = a·b mod 2^(32·len)
fn mul_low(r: &mut [u32], a: &[u32], b: &[u32]) {
    let len = r.len();
    for w in r.iter_mut() {
        *w = 0;
    }
    for i in 0..len {
        let mut carry = 0u64;
        for j in 0..len - i {
            let t = a[i] as u64 * b[j] as u64 + r[i + j] as u64 + carry;
            r[i + j] = t as u32;
            carry = t >> 32;
        }
    }
}

/// y⁻¹ mod 2^(32·len) für ungerades y (Newton).
fn inverse_2adic(x: &mut [u32], y: &[u32]) {
    let len = x.len();
    let mut e = [0u32; MAX_LIMBS];
    let mut t = [0u32; MAX_LIMBS];
    let mut x0 = y[0];
    for _ in 0..4 {
        x0 = x0.wrapping_mul(2u32.wrapping_sub(y[0].wrapping_mul(x0)));
    }
    fi::from_i32(x, 0);
    x[0] = x0;
    let mut bits = 32;
    while bits < 32 * len {
        mul_low(&mut t[..len], y, x);
        fi::from_i32(&mut e[..len], 2);
        fi::sub_assign(&mut e[..len], &t[..len]);
        mul_low(&mut t[..len], x, &e[..len]);
        x.copy_from_slice(&t[..len]);
        bits *= 2;
    }
    e.zeroize();
    t.zeroize();
}

/// out = (u·f0 + v·g0) / 2³¹ mod y; u, v in [0, y) (Montgomery,
/// yinv = −y⁻¹ mod 2³²).
#[allow(clippy::too_many_arguments)]
fn update_mod(out: &mut [u32], u: &[u32], f0: i64, v: &[u32], g0: i64, y: &[u32], yinv: u32) {
    let len = u.len();
    let mut r = [0u32; MAX_LIMBS + 2];
    let mut t = [0u32; MAX_LIMBS + 2];
    let mut d = [0u32; MAX_LIMBS + 2];
    let (r, t, d) = (&mut r[..len + 2], &mut t[..len + 2], &mut d[..len + 2]);
    lincomb(r, u, f0, v, g0);
    let q = r[0].wrapping_mul(yinv) & 0x7FFF_FFFF;
    lincomb(t, y, q as i64, y, 0);
    fi::add_assign(r, t);
    shr31(r);
    // |r| < 3y: in [0, y) bringen.
    fi::resize(t, y);
    for _ in 0..2 {
        let m = mask32(fi::is_neg(r));
        add_masked(r, t, m);
    }
    for _ in 0..2 {
        fi::sub(d, r, t);
        let m = mask32(1 - fi::is_neg(d));
        for i in 0..len + 2 {
            r[i] ^= m & (d[i] ^ r[i]);
        }
    }
    fi::resize(out, r);
    r.zeroize();
    t.zeroize();
    d.zeroize();
}

/// Für a, b > 0 mit höchstens `bits` Bit: 1, wenn ggT(a, b) = 1; dann
/// u·a − v·b = 1 mit |u| ≤ b/2, |v| ≤ a/2. Sonst 0. Binärer ggT mit fester
/// Blockzahl (Pornin, Alg. 2).
pub(super) fn ct_xgcd(u: &mut [u32], v: &mut [u32], a: &[u32], b: &[u32], bits: u32) -> u32 {
    let len = a.len();
    let mut buf = Zeroizing::new(vec![0u32; 6 * len + len + 2 + 2 * len]);
    let (xx, rest) = buf.split_at_mut(len);
    let (yy, rest) = rest.split_at_mut(len);
    let (aa, rest) = rest.split_at_mut(len);
    let (bb, rest) = rest.split_at_mut(len);
    let (uu, rest) = rest.split_at_mut(len);
    let (vv, rest) = rest.split_at_mut(len);
    let (r, rest) = rest.split_at_mut(len + 2);
    let (tmp, tmp2) = rest.split_at_mut(len);

    // Y = b, falls b ungerade, sonst Y = a (Rollen getauscht).
    let mut ok = (a[0] | b[0]) & 1;
    let swap = mask32(1 - (b[0] & 1));
    select_masked(xx, b, a, swap);
    select_masked(yy, a, b, swap);

    aa.copy_from_slice(xx);
    bb.copy_from_slice(yy);
    fi::from_i32(uu, 1);
    fi::from_i32(vv, 0);
    let y0 = yy[0];
    let mut yinv = y0;
    for _ in 0..4 {
        yinv = yinv.wrapping_mul(2u32.wrapping_sub(y0.wrapping_mul(yinv)));
    }
    let yinv = 0u32.wrapping_sub(yinv);

    let blocks = (2 * bits - 1).div_ceil(31);
    for _ in 0..blocks {
        // n = max(len aa, len bb, 64), über Masken
        let la = fi::bit_length(aa);
        let lb = fi::bit_length(bb);
        let mx = mask32(1 - is_neg64(la as i64 - lb as i64) as u32);
        let mut n = (la & mx) | (lb & !mx);
        let small = mask32(is_neg64(n as i64 - 64) as u32);
        n = (n & !small) | (64 & small);
        let mut xa = approx(aa, n);
        let mut xb = approx(bb, n);

        let (mut f0, mut g0, mut f1, mut g1) = (1i64, 0i64, 0i64, 1i64);
        for _ in 0..31 {
            let odd = mask64(xa & 1);
            let lt = mask64(lt64(xa, xb)) & odd;
            let t = (xa ^ xb) & lt;
            xa ^= t;
            xb ^= t;
            let tf = (f0 ^ f1) & lt as i64;
            let tg = (g0 ^ g1) & lt as i64;
            f0 ^= tf;
            f1 ^= tf;
            g0 ^= tg;
            g1 ^= tg;
            xa = xa.wrapping_sub(xb & odd);
            f0 = f0.wrapping_sub(f1 & odd as i64);
            g0 = g0.wrapping_sub(g1 & odd as i64);
            xa >>= 1;
            f1 = f1.wrapping_add(f1);
            g1 = g1.wrapping_add(g1);
        }

        // (aa, bb) = ((aa·f0 + bb·g0) / 2³¹, (aa·f1 + bb·g1) / 2³¹), negativ:
        // umkehren samt Faktoren.
        lincomb(r, aa, f0, bb, g0);
        shr31(r);
        let na = fi::is_neg(r);
        fi::cond_neg_assign(r, mask32(na));
        fi::resize(tmp, r);
        lincomb(r, aa, f1, bb, g1);
        shr31(r);
        let nb = fi::is_neg(r);
        fi::cond_neg_assign(r, mask32(nb));
        fi::resize(bb, r);
        aa.copy_from_slice(tmp);
        let sa = -(na as i64);
        let sb = -(nb as i64);
        f0 = (f0 ^ sa) - sa;
        g0 = (g0 ^ sa) - sa;
        f1 = (f1 ^ sb) - sb;
        g1 = (g1 ^ sb) - sb;

        update_mod(tmp, uu, f0, vv, g0, yy, yinv);
        update_mod(tmp2, uu, f1, vv, g1, yy, yinv);
        uu.copy_from_slice(tmp);
        vv.copy_from_slice(tmp2);
    }

    // bb = ggT(X, Y) = 1? Dann w = vv = X⁻¹ mod Y.
    fi::from_i32(&mut r[..len], 1);
    fi::sub_assign(bb, &r[..len]);
    ok &= fi::is_zero(bb);

    // Kleinstes Paar: |w| ≤ Y/2; z = (w·X − 1) / Y exakt über Y⁻¹.
    {
        let r = &mut r[..len];
        fi::add(r, vv, vv);
        sub_masked(r, yy, u32::MAX);
        let big = mask32((1 - fi::is_neg(r)) & (1 - fi::is_zero(r)));
        sub_masked(vv, yy, big);
        mul_low(r, vv, xx);
        fi::from_i32(uu, 1);
        fi::sub_assign(r, uu);
        inverse_2adic(uu, yy);
        mul_low(aa, r, uu); // aa = z
    }

    // Ohne Tausch: u = w, v = z. Mit Tausch (X = b): u = −z, v = −w.
    fi::neg(bb, aa);
    select_masked(u, bb, vv, swap);
    fi::neg(bb, vv);
    select_masked(v, bb, aa, swap);
    ok
}

// ---------------------------------------------------------------------------
// Zahlen fester Breite ↔ double-double
// ---------------------------------------------------------------------------

fn bit_length64(mut t: u64) -> u32 {
    let mut n = 0u32;
    let mut k = 32u32;
    while k > 0 {
        let m = mask64(nonzero64(t >> k));
        n += (k as u64 & m) as u32;
        t = (t & !m) | ((t >> k) & m);
        k >>= 1;
    }
    n + t as u32
}

fn shl64(mut t: u64, s: u32) -> u64 {
    for k in 0..6 {
        let m = mask64(((s >> k) & 1) as u64);
        t = (t & !m) | ((t << (1u32 << k)) & m);
    }
    t
}

fn shr64(mut t: u64, s: u32) -> u64 {
    for k in 0..6 {
        let m = mask64(((s >> k) & 1) as u64);
        t = (t & !m) | ((t >> (1u32 << k)) & m);
    }
    t
}

/// (−1)^neg · t · 2^e für t < 2⁵³, aus den Bits gebaut; 0, wenn t = 0 oder
/// der Wert unter 2⁻¹⁰²² läge.
fn make_double(t: u64, e: i64, neg: u64) -> Fpr {
    let bt = bit_length64(t);
    let big_e = e + bt as i64 - 1;
    let normal = nonzero64(t) & (1 - is_neg64(big_e + 1022));
    let mant = shl64(t, (53u32.wrapping_sub(bt)) & 63) & ((1u64 << 52) - 1);
    let b = (neg << 63) | (((big_e + 1023) as u64) << 52) | mant;
    Fpr::from_bits(b & mask64(normal))
}

/// c / 2^scale als double-double (bitgleich mit C); scale geheim.
pub(super) fn ct_scaled_dd(c: &[u32], scale: u32) -> Dd {
    let bl = fi::bit_length(c);
    let d = bl as i64 - 106;
    let sh = (d & !(mask64(is_neg64(d)) as i64)) as u32;
    let t_lo = fi::abs_bits64(c, sh) & ((1u64 << 53) - 1);
    let t_hi = fi::abs_bits64(c, sh + 53);
    let neg = fi::is_neg(c) as u64;
    let hi = make_double(t_hi, sh as i64 + 53 - scale as i64, neg);
    let lo = make_double(t_lo, sh as i64 - scale as i64, neg);
    Dd::quick_two_sum(hi, lo)
}

/// |d| = m · 2^e mit ganzzahligem m < 2⁵³; (m, e, Vorzeichen).
fn split_double(d: Fpr) -> (u64, i64, u64) {
    let b = d.to_bits();
    let big_e = (b >> 52) & 0x7FF;
    let normal = nonzero64(big_e);
    let e = big_e as i64 - 1075 + (1 - normal) as i64;
    ((b & ((1u64 << 52) - 1)) | (normal << 52), e, b >> 63)
}

/// k = round(x · 2^exp) (Hälften vom Nullpunkt weg) in k.len() Wörtern;
/// 1, wenn das sicher passt.
pub(super) fn ct_round_dd(k: &mut [u32], x: Dd, exp: i32) -> u32 {
    let klen = k.len();
    let alen = klen + 5;
    let mut acc_buf = [0u32; MAX_LIMBS];
    let mut part_buf = [0u32; MAX_LIMBS];
    let acc = &mut acc_buf[..alen];
    let part = &mut part_buf[..alen];
    let (mh, eh, nh) = split_double(x.hi);
    let (ml, el, nl) = split_double(x.lo);

    let sh = eh + exp as i64 + 128;
    let sh_neg = is_neg64(sh);
    let sh_u = (sh & !(mask64(sh_neg) as i64)) as u32;
    fi::set_shifted(acc, (mh & !mask64(sh_neg)) as i64, sh_u);
    let fits = (1 - is_neg64(32 * klen as i64 + 73 - sh)) as u32;

    let sl = el + exp as i64 + 128;
    let sl_neg = is_neg64(sl);
    let down = (sl.wrapping_neg() as u64) & mask64(sl_neg);
    let far = mask64(1 - is_neg64(down as i64 - 64));
    let fl = shr64(ml, (down & 63) as u32) & !far;
    let mut lost = ml ^ shl64(fl, (down & 63) as u32);
    lost = (lost & !far) | (ml & far);
    let same = mask64(1 - (nh ^ nl));
    let mut lval = (fl + (nonzero64(lost) & !same)) & mask64(sl_neg);
    lval |= ml & !mask64(sl_neg);
    let sl_u = (sl & !(mask64(sl_neg) as i64)) as u32;
    fi::set_shifted(part, lval as i64, sl_u);
    fi::acc(acc, part, !same as u32);

    // + 2¹²⁷, durch 2¹²⁸ teilen (4 Wörter), Vorzeichen von hi.
    fi::from_i32(part, 0);
    part[3] = 0x8000_0000;
    fi::add_assign(acc, part);
    fi::resize(k, &acc[4..]);
    let p = &mut part[..klen];
    fi::neg(p, k);
    let m = mask32(nh as u32);
    for i in 0..klen {
        k[i] ^= m & (k[i] ^ p[i]);
    }
    acc_buf.zeroize();
    part_buf.zeroize();
    fits
}

// ---------------------------------------------------------------------------
// Reduce
// ---------------------------------------------------------------------------

/// Grösste Bitlänge der Koeffizienten von a und b.
fn max_bits(a: &[u32], b: &[u32], len: usize, m: usize) -> u32 {
    let mut best = 0u32;
    for i in 0..m {
        let x = fi::bit_length(&a[i * len..(i + 1) * len]);
        let y = fi::bit_length(&b[i * len..(i + 1) * len]);
        let mx = mask32(1 - is_neg64(x as i64 - best as i64) as u32);
        best = (best & !mx) | (x & mx);
        let my = mask32(1 - is_neg64(y as i64 - best as i64) as u32);
        best = (best & !my) | (y & my);
    }
    best
}

/// max(bits − limit, 0)
fn scale_for(bits: u32, limit: u32) -> u32 {
    let d = bits as i64 - limit as i64;
    (d & !(mask64(is_neg64(d)) as i64)) as u32
}

fn fft_scaled(out: &mut [DdCplx], a: &[u32], len: usize, scale: u32, m: usize) {
    let mut values = Zeroizing::new(vec![Dd::default(); m]);
    for i in 0..m {
        values[i] = ct_scaled_dd(&a[i * len..(i + 1) * len], scale);
    }
    fft_dd(out, &values);
}

/// k = round((F·f* + G·g*) / (f·f* + g·g*)); 1, wenn jedes k in klen Wörter passt.
#[allow(clippy::too_many_arguments)]
fn compute_k(
    k: &mut [u32],
    klen: usize,
    f_hat: &[DdCplx],
    g_hat: &[DdCplx],
    denom: &[Dd],
    scale_f: u32,
    big_f: &[u32],
    big_g: &[u32],
    flen: usize,
    m: usize,
) -> u32 {
    let mut bf_hat = Zeroizing::new(vec![DdCplx::default(); m]);
    let mut bg_hat = Zeroizing::new(vec![DdCplx::default(); m]);
    let mut mu = Zeroizing::new(vec![Dd::default(); m]);

    let scale_big = scale_for(max_bits(big_f, big_g, flen, m), 500);
    fft_scaled(&mut bf_hat, big_f, flen, scale_big, m);
    fft_scaled(&mut bg_hat, big_g, flen, scale_big, m);
    for i in 0..m {
        let num = bf_hat[i]
            .mul(f_hat[i].adj())
            .add(bg_hat[i].mul(g_hat[i].adj()));
        bf_hat[i].re = num.re.div(denom[i]);
        bf_hat[i].im = num.im.div(denom[i]);
    }
    ifft_dd(&mut mu, &bf_hat);

    let exp = scale_big as i32 - scale_f as i32;
    let mut fits = 1u32;
    for i in 0..m {
        fits &= ct_round_dd(&mut k[i * klen..(i + 1) * klen], mu[i], exp);
    }
    fits
}

/// Wörter für k in Runde r: kbits − r·progress Bit (mindestens 31).
fn k_words(kbits: u32, progress: u32, r: u32) -> usize {
    let shrink = progress as u64 * r as u64;
    let bits = if shrink + 31 < kbits as u64 {
        kbits as u64 - shrink
    } else {
        31
    };
    (bits + 1).div_ceil(32) as usize
}

/// Reduce (Alg. 7) mit genau `rounds` Runden, wie `falcon_ct_reduce`.
#[allow(clippy::too_many_arguments)]
fn ct_reduce(
    f: &[u32],
    g: &[u32],
    flen: usize,
    big_f: &mut [u32],
    big_g: &mut [u32],
    big_len: usize,
    kbits: u32,
    progress: u32,
    m: usize,
    rounds: u32,
) -> u32 {
    let mut f_hat = Zeroizing::new(vec![DdCplx::default(); m]);
    let mut g_hat = Zeroizing::new(vec![DdCplx::default(); m]);
    let mut denom = Zeroizing::new(vec![Dd::default(); m]);
    let kmax = k_words(kbits, 0, 0);
    let mut k = Zeroizing::new(vec![0u32; m * kmax]);
    let mut product = Zeroizing::new(vec![0u32; m * big_len]);

    let scale_f = scale_for(max_bits(f, g, flen, m), 350);
    fft_scaled(&mut f_hat, f, flen, scale_f, m);
    fft_scaled(&mut g_hat, g, flen, scale_f, m);

    let mut ok = 1u32;
    for i in 0..m {
        denom[i] = f_hat[i]
            .mul(f_hat[i].adj())
            .re
            .add(g_hat[i].mul(g_hat[i].adj()).re);
        // 0 < hi < ∞ (Fpr kennt kein ∞; Exponent 0x7FF zählt als ungültig)
        let hi = denom[i].hi;
        let pos = (Fpr::ZERO.lt_mask(hi) & 1) as u32;
        let finite = nonzero32((((hi.to_bits() >> 52) & 0x7FF) ^ 0x7FF) as u32);
        ok &= pos & finite;
    }

    for r in 0..rounds {
        let klen = k_words(kbits, progress, r);
        ok &= compute_k(
            &mut k, klen, &f_hat, &g_hat, &denom, scale_f, big_f, big_g, big_len, m,
        );
        fp::mul(&mut product, big_len, &k, klen, f, flen, m);
        fp::sub_assign(big_f, &product, big_len, m);
        fp::mul(&mut product, big_len, &k, klen, g, flen, m);
        fp::sub_assign(big_g, &product, big_len, m);
    }
    // Konvergiert: ein weiteres k ist 0.
    let klen = k_words(kbits, progress, rounds);
    ok &= compute_k(
        &mut k, klen, &f_hat, &g_hat, &denom, scale_f, big_f, big_g, big_len, m,
    );
    let acc = k[..m * klen].iter().fold(0u32, |a, &w| a | w);
    ok & (1 - nonzero32(acc))
}

// ---------------------------------------------------------------------------
// NTRUSolve
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Default)]
struct Level {
    m: usize,
    fg_bits: u32,
    fglen: usize,
    rbits: u32,
    rlen: usize,
    wlen: usize,
    kbits: u32,
    progress: u32,
    klen: usize,
    rounds: u32,
}

const MAX_DEPTH: usize = 11;
const REDUCED_SLACK: u32 = 16;
const PROGRESS_M2: u32 = 90;
const PROGRESS: u32 = 50;
const K_SLACK: u32 = 32;

fn ceil_log2(m: usize) -> u32 {
    let mut b = 0;
    while (1usize << b) < m {
        b += 1;
    }
    b
}

fn words(bits: u32) -> usize {
    bits.div_ceil(32) as usize
}

/// Breiten und Rundenzahl je Tiefe; nur aus n und norm_bound (öffentlich,
/// daher `f64` der Hardware wie in C).
fn plan_levels(depth: usize, n: usize, norm_bound: u64) -> [Level; MAX_DEPTH] {
    let mut lv = [Level::default(); MAX_DEPTH];
    for (d, l) in lv.iter_mut().enumerate().take(depth + 1) {
        let m = n >> d;
        // |c| ≤ (m·N)^(2^(d−1)); +1 gegen Rundung
        let b = (m as f64 * norm_bound as f64).log2() * 2f64.powi(d as i32 - 1);
        l.m = m;
        l.fg_bits = b.ceil() as u32 + 1;
        l.fglen = words(l.fg_bits + 2);
        l.rbits = l.fg_bits + REDUCED_SLACK;
        l.rlen = words(l.rbits + 1);
    }
    for d in 0..depth {
        let big_b = lv[d].fg_bits;
        let lm = ceil_log2(lv[d].m);
        let low = lv[d + 1].rbits;
        let pre = low + big_b + lm + 1;
        let kbits = low + lm + K_SLACK;
        let work = if kbits + big_b + lm > pre {
            kbits + big_b + lm
        } else {
            pre
        };
        let progress = if lv[d].m == 2 { PROGRESS_M2 } else { PROGRESS };
        let l = &mut lv[d];
        l.wlen = words(work + 2);
        l.kbits = kbits;
        l.klen = words(kbits + 1);
        l.progress = progress;
        l.rounds = (low + lm).div_ceil(progress) + 1;
    }
    lv
}

/// 1, wenn x ≤ bound (beide < 2⁶³).
fn le_u64(x: u64, bound: u64) -> u32 {
    (1 - is_neg64(bound as i64 - x as i64)) as u32
}

fn norm_sq(a: &[i32]) -> u64 {
    a.iter().map(|&x| (x as i64 * x as i64) as u64).sum()
}

/// Oben: F, G in i32 und fG − gF = q.
#[allow(clippy::too_many_arguments)]
fn finish_top(
    big_f: &mut [i32],
    big_g: &mut [i32],
    fr: &[u32],
    gr: &[u32],
    f: &[u32],
    g: &[u32],
    rl: usize,
    fl: usize,
    n: usize,
    q: i32,
) -> u32 {
    let pl = rl + fl + 1;
    let mut fg = Zeroizing::new(vec![0u32; n * pl]);
    let mut gf = Zeroizing::new(vec![0u32; n * pl]);
    let mut ok = 1u32;
    for i in 0..n {
        let (a, oka) = fi::to_i32(&fr[i * rl..(i + 1) * rl]);
        let (b, okb) = fi::to_i32(&gr[i * rl..(i + 1) * rl]);
        big_f[i] = a;
        big_g[i] = b;
        ok &= oka & okb;
    }
    fp::mul(&mut fg, pl, f, fl, gr, rl, n);
    fp::mul(&mut gf, pl, g, fl, fr, rl, n);
    fp::sub_assign(&mut fg, &gf, pl, n);
    fi::from_i32(&mut gf[..pl], q);
    fi::sub_assign(&mut fg[..pl], &gf[..pl]);
    let acc = fg.iter().fold(0u32, |a, &w| a | w);
    ok & (1 - nonzero32(acc))
}

/// fG − gF = q lösen (Alg. 6) wie `falcon_ct_solve_ntru`. Liefert
/// (F, G, ok); ok = 1, wenn gelöst und F, G in i32 passen. ok ist geheim;
/// der Aufrufer gibt nur dieses Bit frei.
pub(super) fn ct_solve_ntru(
    f: &[i32],
    g: &[i32],
    q: i32,
    norm_bound: u64,
) -> (Zeroizing<Vec<i32>>, Zeroizing<Vec<i32>>, u32) {
    let n = f.len();
    let depth = ceil_log2(n) as usize;
    let lv = plan_levels(depth, n, norm_bound);
    let mut big_f = Zeroizing::new(vec![0i32; n]);
    let mut big_g = Zeroizing::new(vec![0i32; n]);

    let mut ok = le_u64(norm_sq(f), norm_bound) & le_u64(norm_sq(g), norm_bound);

    // Feldnormen aller Tiefen.
    let mut fs: Vec<Zeroizing<Vec<u32>>> = (0..=depth)
        .map(|d| Zeroizing::new(vec![0u32; lv[d].m * lv[d].fglen]))
        .collect();
    let mut gs: Vec<Zeroizing<Vec<u32>>> = (0..=depth)
        .map(|d| Zeroizing::new(vec![0u32; lv[d].m * lv[d].fglen]))
        .collect();
    fp::from_ints(&mut fs[0], lv[0].fglen, f);
    fp::from_ints(&mut gs[0], lv[0].fglen, g);
    for d in 0..depth {
        let (lo, hi) = fs.split_at_mut(d + 1);
        fp::field_norm(&mut hi[0], lv[d + 1].fglen, &lo[d], lv[d].fglen, lv[d].m);
        let (lo, hi) = gs.split_at_mut(d + 1);
        fp::field_norm(&mut hi[0], lv[d + 1].fglen, &lo[d], lv[d].fglen, lv[d].m);
    }

    let (mut max_r, mut max_w, mut max_conj) = (0, 0, 0);
    for d in 0..=depth {
        max_r = max_r.max(lv[d].m * lv[d].rlen);
        if d < depth {
            max_w = max_w.max(lv[d].m * lv[d].wlen);
            max_conj = max_conj.max(lv[d].m * lv[d].fglen.max(lv[d + 1].rlen));
        }
    }
    let mut fr = Zeroizing::new(vec![0u32; max_r]);
    let mut gr = Zeroizing::new(vec![0u32; max_r]);
    let mut fw = Zeroizing::new(vec![0u32; max_w]);
    let mut gw = Zeroizing::new(vec![0u32; max_w]);
    let mut lift = Zeroizing::new(vec![0u32; max_conj.max(lv[depth].fglen)]);
    let mut conj = Zeroizing::new(vec![0u32; max_conj.max(lv[depth].fglen)]);

    // Unten (m = 1): xgcd der Beträge, F = v·q, G = u·q.
    {
        let len = lv[depth].fglen;
        let mut u = Zeroizing::new(vec![0u32; len]);
        let mut v = Zeroizing::new(vec![0u32; len]);
        let mut prod = Zeroizing::new(vec![0u32; len + 1]);
        let sa = mask32(fi::is_neg(&fs[depth][..len]));
        let sb = mask32(fi::is_neg(&gs[depth][..len]));
        let (a, b) = (&mut lift[..len], &mut conj[..len]);
        fi::cond_neg(a, &fs[depth][..len], sa);
        fi::cond_neg(b, &gs[depth][..len], sb);
        ok &= ct_xgcd(&mut u, &mut v, a, b, lv[depth].fg_bits);
        fi::cond_neg_assign(&mut u, sa);
        fi::cond_neg_assign(&mut v, sb);
        let qq = [q as u32];
        fi::mul_signed(&mut prod, &v, &qq);
        fi::resize(&mut fr[..lv[depth].rlen], &prod);
        fi::mul_signed(&mut prod, &u, &qq);
        fi::resize(&mut gr[..lv[depth].rlen], &prod);
    }
    // Verworfen (ggT ≠ 1 oder Schranke verletzt): nicht weiterrechnen.
    if declassify(ok) == 0 {
        return (big_f, big_g, 0);
    }

    // Nach oben: F = lift(F')·conj(g), G = lift(G')·conj(f), dann Reduce.
    for d in (1..=depth).rev() {
        let up = lv[d - 1];
        let low = lv[d];
        let m = up.m;
        let (fwv, gwv) = (&mut fw[..m * up.wlen], &mut gw[..m * up.wlen]);
        fp::lift(&mut lift[..m * low.rlen], low.rlen, &fr, low.rlen, m / 2);
        fp::galois_conjugate(&mut conj[..m * up.fglen], up.fglen, &gs[d - 1], up.fglen, m);
        fp::mul(
            fwv,
            up.wlen,
            &lift[..m * low.rlen],
            low.rlen,
            &conj[..m * up.fglen],
            up.fglen,
            m,
        );
        fp::lift(&mut lift[..m * low.rlen], low.rlen, &gr, low.rlen, m / 2);
        fp::galois_conjugate(&mut conj[..m * up.fglen], up.fglen, &fs[d - 1], up.fglen, m);
        fp::mul(
            gwv,
            up.wlen,
            &lift[..m * low.rlen],
            low.rlen,
            &conj[..m * up.fglen],
            up.fglen,
            m,
        );

        ok &= ct_reduce(
            &fs[d - 1],
            &gs[d - 1],
            up.fglen,
            fwv,
            gwv,
            up.wlen,
            up.kbits,
            up.progress,
            m,
            up.rounds,
        );
        for i in 0..m {
            ok &= fi::fits(&fwv[i * up.wlen..(i + 1) * up.wlen], up.rlen);
            ok &= fi::fits(&gwv[i * up.wlen..(i + 1) * up.wlen], up.rlen);
        }
        fp::resize(&mut fr, up.rlen, fwv, up.wlen, m);
        fp::resize(&mut gr, up.rlen, gwv, up.wlen, m);
        if declassify(ok) == 0 {
            return (big_f, big_g, 0);
        }
    }

    ok &= finish_top(
        &mut big_f,
        &mut big_g,
        &fr,
        &gr,
        &fs[0],
        &gs[0],
        lv[0].rlen,
        lv[0].fglen,
        n,
        q,
    );
    (big_f, big_g, ok)
}
