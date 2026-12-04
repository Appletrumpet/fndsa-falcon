//! Ganze Zahlen fester Breite, wie `C/src/fixint.c`.
//!
//! Eine Zahl ist ein Feld aus 32-Bit-Wörtern, niederwertige zuerst, im
//! Zweierkomplement (oberstes Bit = Vorzeichen). Die Länge ist die Länge
//! des Slices; sie ist öffentlich und hängt nur von n und der Tiefe ab.
//! Keine Verzweigung und kein Speicherzugriff hängt von den Werten ab; auch
//! geheime Schiebeweiten laufen in festen Schritten. Was nicht in die
//! Breite passt, wird modulo 2^(32·len) abgeschnitten.
//!
//! Wo C Ergebnis und Operand gleichsetzt (`r = r + b`), gibt es hier eine
//! eigene Funktion `*_assign`.

use zeroize::Zeroize;

use crate::ct::{is_zero_mask, mask_from_msb};

use super::{mask32, mask64, nonzero32};

/// Grösste Länge, die keygen braucht (Falcon-1024), mit Reserve.
pub(super) const MAX_LIMBS: usize = 512;

#[inline(always)]
fn sign_mask(a: &[u32]) -> u32 {
    mask_from_msb(a[a.len() - 1])
}

#[inline(always)]
fn eq_mask(a: u32, b: u32) -> u32 {
    is_zero_mask(a ^ b)
}

/// r = m ? −a : a (m = 0 oder lauter Einsen).
pub(super) fn cond_neg(r: &mut [u32], a: &[u32], m: u32) {
    let mut carry = (m & 1) as u64;
    for (ri, &ai) in r.iter_mut().zip(a) {
        let s = (ai ^ m) as u64 + carry;
        *ri = s as u32;
        carry = s >> 32;
    }
}

/// r = m ? −r : r.
pub(super) fn cond_neg_assign(r: &mut [u32], m: u32) {
    let mut carry = (m & 1) as u64;
    for ri in r.iter_mut() {
        let s = (*ri ^ m) as u64 + carry;
        *ri = s as u32;
        carry = s >> 32;
    }
}

pub(super) fn from_i32(x: &mut [u32], v: i32) {
    let ext = mask_from_msb(v as u32);
    x[0] = v as u32;
    for w in x[1..].iter_mut() {
        *w = ext;
    }
}

pub(super) fn add(r: &mut [u32], a: &[u32], b: &[u32]) {
    let mut carry = 0u64;
    for i in 0..r.len() {
        let s = a[i] as u64 + b[i] as u64 + carry;
        r[i] = s as u32;
        carry = s >> 32;
    }
}

/// r += b
pub(super) fn add_assign(r: &mut [u32], b: &[u32]) {
    let mut carry = 0u64;
    for i in 0..r.len() {
        let s = r[i] as u64 + b[i] as u64 + carry;
        r[i] = s as u32;
        carry = s >> 32;
    }
}

pub(super) fn sub(r: &mut [u32], a: &[u32], b: &[u32]) {
    let mut borrow = 0u64;
    for i in 0..r.len() {
        let d = (a[i] as u64).wrapping_sub(b[i] as u64).wrapping_sub(borrow);
        r[i] = d as u32;
        borrow = (d >> 32) & 1;
    }
}

/// r -= b
pub(super) fn sub_assign(r: &mut [u32], b: &[u32]) {
    let mut borrow = 0u64;
    for i in 0..r.len() {
        let d = (r[i] as u64).wrapping_sub(b[i] as u64).wrapping_sub(borrow);
        r[i] = d as u32;
        borrow = (d >> 32) & 1;
    }
}

pub(super) fn neg(r: &mut [u32], a: &[u32]) {
    cond_neg(r, a, u32::MAX);
}

pub(super) fn neg_assign(r: &mut [u32]) {
    cond_neg_assign(r, u32::MAX);
}

/// p = a · b mit Vorzeichen, exakt in a.len() + b.len() Wörtern.
pub(super) fn mul_signed(p: &mut [u32], a: &[u32], b: &[u32]) {
    let (alen, blen) = (a.len(), b.len());
    debug_assert_eq!(p.len(), alen + blen);
    for w in p.iter_mut() {
        *w = 0;
    }
    for i in 0..alen {
        let mut carry = 0u64;
        for j in 0..blen {
            let t = a[i] as u64 * b[j] as u64 + p[i + j] as u64 + carry;
            p[i + j] = t as u32;
            carry = t >> 32;
        }
        p[i + blen] = carry as u32;
    }
    // a·b = A·B − 2^(32 alen)·B·[a<0] − 2^(32 blen)·A·[b<0]
    let (sa, sb) = (sign_mask(a), sign_mask(b));
    let mut borrow = 0u64;
    for j in 0..blen {
        let d = (p[alen + j] as u64)
            .wrapping_sub((b[j] & sa) as u64)
            .wrapping_sub(borrow);
        p[alen + j] = d as u32;
        borrow = (d >> 32) & 1;
    }
    borrow = 0;
    for i in 0..alen {
        let d = (p[blen + i] as u64)
            .wrapping_sub((a[i] & sb) as u64)
            .wrapping_sub(borrow);
        p[blen + i] = d as u32;
        borrow = (d >> 32) & 1;
    }
}

/// r += p (sub = 0) bzw. r −= p (sub = lauter Einsen), p auf r.len()
/// vorzeichenerweitert oder gekürzt.
pub(super) fn acc(r: &mut [u32], p: &[u32], sub: u32) {
    let ext = sign_mask(p);
    let mut carry = (sub & 1) as u64;
    for i in 0..r.len() {
        let w = (if i < p.len() { p[i] } else { ext }) ^ sub;
        let s = r[i] as u64 + w as u64 + carry;
        r[i] = s as u32;
        carry = s >> 32;
    }
}

/// r = a, auf r.len() vorzeichenerweitert oder gekürzt.
pub(super) fn resize(r: &mut [u32], a: &[u32]) {
    let ext = sign_mask(a);
    for (i, w) in r.iter_mut().enumerate() {
        *w = if i < a.len() { a[i] } else { ext };
    }
}

/// 1, wenn a < 0.
pub(super) fn is_neg(a: &[u32]) -> u32 {
    a[a.len() - 1] >> 31
}

/// 1, wenn a = 0.
pub(super) fn is_zero(a: &[u32]) -> u32 {
    let acc = a.iter().fold(0, |x, &w| x | w);
    1 - nonzero32(acc)
}

fn bit_length32(mut x: u32) -> u32 {
    let mut n = 0;
    let mut k = 16;
    while k > 0 {
        let m = mask32(nonzero32(x >> k));
        n += k & m;
        x = (x & !m) | ((x >> k) & m);
        k >>= 1;
    }
    n + x
}

/// Betrag in einen Puffer (für die Funktionen auf |a|).
fn abs_into(ua: &mut [u32; MAX_LIMBS], a: &[u32]) {
    cond_neg(&mut ua[..a.len()], a, sign_mask(a));
}

/// Anzahl Bits von |a|; 0 für a = 0.
pub(super) fn bit_length(a: &[u32]) -> u32 {
    let mut ua = [0u32; MAX_LIMBS];
    abs_into(&mut ua, a);
    let mut bits = 0;
    for (i, &w) in ua[..a.len()].iter().enumerate() {
        let m = mask32(nonzero32(w));
        bits = (bits & !m) | ((32 * i as u32 + bit_length32(w)) & m);
    }
    ua.zeroize();
    bits
}

fn shr128(mut x: u128, s: u32) -> u128 {
    for k in 0..5 {
        let m = mask64(((s >> k) & 1) as u64) as u128;
        let mm = (m << 64) | m;
        x = (x & !mm) | ((x >> (1u32 << k)) & mm);
    }
    x
}

fn shl128(mut x: u128, s: u32) -> u128 {
    for k in 0..5 {
        let m = mask64(((s >> k) & 1) as u64) as u128;
        let mm = (m << 64) | m;
        x = (x & !mm) | ((x << (1u32 << k)) & mm);
    }
    x
}

/// Bits pos bis pos + 63 von |a| (pos geheim).
pub(super) fn abs_bits64(a: &[u32], pos: u32) -> u64 {
    let mut ua = [0u32; MAX_LIMBS];
    abs_into(&mut ua, a);
    let w = pos >> 5;
    let (mut x0, mut x1, mut x2) = (0u32, 0u32, 0u32);
    for (i, &v) in ua[..a.len()].iter().enumerate() {
        let i = i as u32;
        x0 |= v & eq_mask(i, w);
        x1 |= v & eq_mask(i, w.wrapping_add(1));
        x2 |= v & eq_mask(i, w.wrapping_add(2));
    }
    ua.zeroize();
    let v = ((x2 as u128) << 64) | ((x1 as u128) << 32) | x0 as u128;
    shr128(v, pos & 31) as u64
}

/// 1, wenn a mit Vorzeichen in newlen ≤ len Wörter passt.
pub(super) fn fits(a: &[u32], newlen: usize) -> u32 {
    let s = sign_mask(a);
    let mut acc = (a[newlen - 1] >> 31) ^ (s & 1);
    for &w in &a[newlen..] {
        acc |= w ^ s;
    }
    1 - nonzero32(acc)
}

/// (unterstes Wort als i32, 1 wenn a in i32 passt).
pub(super) fn to_i32(a: &[u32]) -> (i32, u32) {
    let s = sign_mask(a);
    let mut acc = (a[0] >> 31) ^ (s & 1);
    for &w in &a[1..] {
        acc |= w ^ s;
    }
    (a[0] as i32, 1 - nonzero32(acc))
}

/// r = mant · 2^shift (shift geheim), |mant| < 2⁶³.
pub(super) fn set_shifted(r: &mut [u32], mant: i64, shift: u32) {
    let neg = mask64((mant as u64) >> 63);
    let m = ((mant as u64) ^ neg).wrapping_sub(neg);
    let c = shl128(m as u128, shift & 31);
    let w = shift >> 5;
    let (c0, c1, c2) = (c as u32, (c >> 32) as u32, (c >> 64) as u32);
    for (i, ri) in r.iter_mut().enumerate() {
        let i = i as u32;
        *ri = (c0 & eq_mask(i, w))
            | (c1 & eq_mask(i, w.wrapping_add(1)))
            | (c2 & eq_mask(i, w.wrapping_add(2)));
    }
    cond_neg_assign(r, neg as u32);
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;

    /// Zahl fester Breite → i128 (für Tests, len ≤ 4).
    pub fn to_i128(a: &[u32]) -> i128 {
        let mut v: i128 = 0;
        for (i, &w) in a.iter().enumerate() {
            v |= (w as i128) << (32 * i);
        }
        let bits = 32 * a.len();
        if bits < 128 {
            (v << (128 - bits)) >> (128 - bits)
        } else {
            v
        }
    }

    pub fn of_i128(v: i128, len: usize) -> Vec<u32> {
        (0..len)
            .map(|i| {
                if 32 * i < 128 {
                    (v >> (32 * i)) as u32
                } else {
                    (v >> 127) as u32
                }
            })
            .collect()
    }

    #[test]
    fn small_values() {
        let vals: [i128; 9] = [
            0,
            1,
            -1,
            5,
            -7,
            1 << 40,
            -(1 << 50) + 3,
            i64::MAX as i128,
            i64::MIN as i128 + 1,
        ];
        for &a in &vals {
            for &b in &vals {
                let (x, y) = (of_i128(a, 3), of_i128(b, 3));
                let mut r = vec![0u32; 3];
                add(&mut r, &x, &y);
                assert_eq!(to_i128(&r), a + b);
                sub(&mut r, &x, &y);
                assert_eq!(to_i128(&r), a - b);
                let mut p = vec![0u32; 6];
                mul_signed(&mut p, &x, &y);
                assert_eq!(to_i128(&p[..4]), a.wrapping_mul(b));
                assert_eq!(is_neg(&x), (a < 0) as u32);
                assert_eq!(is_zero(&x), (a == 0) as u32);
                assert_eq!(bit_length(&x), 128 - a.unsigned_abs().leading_zeros());
                assert_eq!(to_i32(&x).1, (a as i32 as i128 == a) as u32);
            }
        }
        let mut r = vec![0u32; 4];
        set_shifted(&mut r, -12345, 37);
        assert_eq!(to_i128(&r), -12345i128 << 37);
        let x = of_i128(0x1234_5678_9abc_def0_1122_3344, 4);
        assert_eq!(
            abs_bits64(&x, 4),
            0x0123_4567_89ab_cdef_0112_2334u128 as u64
        );
        assert_eq!(fits(&of_i128(1 << 31, 2), 1), 0);
        assert_eq!(fits(&of_i128(-(1 << 31), 2), 1), 1);
    }
}
