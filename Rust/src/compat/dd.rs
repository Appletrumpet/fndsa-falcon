//! double-double (hi + lo, rund 106 Bit) auf `Fpr`, wie `C/src/dd.h`.
//!
//! Jede Operation genau in der Reihenfolge von C. `Fpr` rundet korrekt und
//! C übersetzt ohne FMA (`-ffp-contract=off`), deshalb sind die Ergebnisse
//! bitgleich, solange kein Zwischenwert subnormal wird (dann wird `Fpr`
//! zu 0, C nicht; in Reduce kommt das nicht vor, siehe Tests).

use crate::fpr::Fpr;

#[derive(Clone, Copy, Default)]
pub(super) struct Dd {
    pub hi: Fpr,
    pub lo: Fpr,
}

impl zeroize::DefaultIsZeroes for Dd {}

/// 2²⁷ + 1 für den Split nach Dekker.
const SPLITTER: Fpr = Fpr::from_bits(0x41A0_0000_0200_0000);

impl Dd {
    pub fn from_fpr(x: Fpr) -> Dd {
        Dd {
            hi: x,
            lo: Fpr::ZERO,
        }
    }

    /// a + b exakt als hi + lo, für beliebige a, b (Knuth).
    pub fn two_sum(a: Fpr, b: Fpr) -> Dd {
        let s = a + b;
        let bb = s - a;
        let e = (a - (s - bb)) + (b - bb);
        Dd { hi: s, lo: e }
    }

    /// a + b exakt, falls |a| ≥ |b| oder a = 0 (Dekker).
    pub fn quick_two_sum(a: Fpr, b: Fpr) -> Dd {
        let s = a + b;
        let e = b - (s - a);
        Dd { hi: s, lo: e }
    }

    fn split(a: Fpr) -> (Fpr, Fpr) {
        let t = SPLITTER * a;
        let hi = t - (t - a);
        (hi, a - hi)
    }

    /// a · b exakt als hi + lo (Dekker, ohne FMA).
    pub fn two_prod(a: Fpr, b: Fpr) -> Dd {
        let p = a * b;
        let (ah, al) = Dd::split(a);
        let (bh, bl) = Dd::split(b);
        let e = ((ah * bh - p) + ah * bl + al * bh) + al * bl;
        Dd { hi: p, lo: e }
    }

    pub fn add(self, b: Dd) -> Dd {
        let mut s = Dd::two_sum(self.hi, b.hi);
        let t = Dd::two_sum(self.lo, b.lo);
        s.lo = s.lo + t.hi;
        s = Dd::quick_two_sum(s.hi, s.lo);
        s.lo = s.lo + t.lo;
        Dd::quick_two_sum(s.hi, s.lo)
    }

    pub fn neg(self) -> Dd {
        Dd {
            hi: -self.hi,
            lo: -self.lo,
        }
    }

    pub fn sub(self, b: Dd) -> Dd {
        self.add(b.neg())
    }

    pub fn mul(self, b: Dd) -> Dd {
        let mut p = Dd::two_prod(self.hi, b.hi);
        p.lo = p.lo + (self.hi * b.lo + self.lo * b.hi);
        Dd::quick_two_sum(p.hi, p.lo)
    }

    /// a / b mit drei Teilquotienten; b.hi ≠ 0.
    pub fn div(self, b: Dd) -> Dd {
        let q1 = self.hi / b.hi;
        let r = self.sub(Dd::from_fpr(q1).mul(b));
        let q2 = r.hi / b.hi;
        let r = r.sub(Dd::from_fpr(q2).mul(b));
        let q3 = r.hi / b.hi;
        let q = Dd::quick_two_sum(q1, q2);
        q.add(Dd::from_fpr(q3))
    }

    /// a / 2 (wie `x * 0.5` in C; ±0 bleibt ±0).
    pub fn half(self) -> Dd {
        Dd {
            hi: self.hi.half(),
            lo: self.lo.half(),
        }
    }
}

/// Komplexe Zahl aus zwei double-double.
#[derive(Clone, Copy, Default)]
pub(super) struct DdCplx {
    pub re: Dd,
    pub im: Dd,
}

impl zeroize::DefaultIsZeroes for DdCplx {}

impl DdCplx {
    pub fn add(self, b: DdCplx) -> DdCplx {
        DdCplx {
            re: self.re.add(b.re),
            im: self.im.add(b.im),
        }
    }

    pub fn sub(self, b: DdCplx) -> DdCplx {
        DdCplx {
            re: self.re.sub(b.re),
            im: self.im.sub(b.im),
        }
    }

    /// (ac − bd, ad + bc) wie `falcon_ddc_mul`.
    pub fn mul(self, b: DdCplx) -> DdCplx {
        DdCplx {
            re: self.re.mul(b.re).sub(self.im.mul(b.im)),
            im: self.re.mul(b.im).add(self.im.mul(b.re)),
        }
    }

    pub fn adj(self) -> DdCplx {
        DdCplx {
            re: self.re,
            im: self.im.neg(),
        }
    }

    pub fn half(self) -> DdCplx {
        DdCplx {
            re: self.re.half(),
            im: self.im.half(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn f(x: f64) -> Fpr {
        Fpr::from_bits(x.to_bits())
    }

    /// Dieselben Formeln mit Hardware-f64 (ohne FMA) als Vergleich.
    mod hw {
        pub fn two_sum(a: f64, b: f64) -> (f64, f64) {
            let s = a + b;
            let bb = s - a;
            (s, (a - (s - bb)) + (b - bb))
        }
        pub fn quick(a: f64, b: f64) -> (f64, f64) {
            let s = a + b;
            (s, b - (s - a))
        }
        fn split(a: f64) -> (f64, f64) {
            let t = 134217729.0 * a;
            let hi = t - (t - a);
            (hi, a - hi)
        }
        pub fn two_prod(a: f64, b: f64) -> (f64, f64) {
            let p = a * b;
            let (ah, al) = split(a);
            let (bh, bl) = split(b);
            (p, ((ah * bh - p) + ah * bl + al * bh) + al * bl)
        }
        pub fn add(a: (f64, f64), b: (f64, f64)) -> (f64, f64) {
            let mut s = two_sum(a.0, b.0);
            let t = two_sum(a.1, b.1);
            s.1 += t.0;
            s = quick(s.0, s.1);
            s.1 += t.1;
            quick(s.0, s.1)
        }
        pub fn mul(a: (f64, f64), b: (f64, f64)) -> (f64, f64) {
            let mut p = two_prod(a.0, b.0);
            p.1 += a.0 * b.1 + a.1 * b.0;
            quick(p.0, p.1)
        }
        pub fn div(a: (f64, f64), b: (f64, f64)) -> (f64, f64) {
            let neg = |x: (f64, f64)| (-x.0, -x.1);
            let q1 = a.0 / b.0;
            let r = add(a, neg(mul((q1, 0.0), b)));
            let q2 = r.0 / b.0;
            let r = add(r, neg(mul((q2, 0.0), b)));
            let q3 = r.0 / b.0;
            add(quick(q1, q2), (q3, 0.0))
        }
    }

    fn bits(d: Dd) -> (u64, u64) {
        (d.hi.to_bits(), d.lo.to_bits())
    }

    fn hbits(d: (f64, f64)) -> (u64, u64) {
        (d.0.to_bits(), d.1.to_bits())
    }

    #[test]
    fn splitter_constant() {
        assert_eq!(SPLITTER.to_bits(), 134217729f64.to_bits());
    }

    /// Bitgleich mit denselben Formeln auf Hardware-f64.
    #[test]
    fn matches_hardware() {
        let mut x = 7u64;
        let mut next = || {
            x = x
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            let m = (x >> 11) as f64 / (1u64 << 53) as f64 + 0.5;
            let e = ((x >> 3) % 600) as i32 - 300;
            let s = if x & 1 == 1 { -1.0 } else { 1.0 };
            s * m * 2f64.powi(e)
        };
        for _ in 0..20000 {
            let (a0, b0) = (next(), next());
            let a = (a0, a0 * 1e-17);
            let b = (b0, b0 * -3e-17);
            let a = hw::quick(a.0, a.1);
            let b = hw::quick(b.0, b.1);
            let (da, db) = (
                Dd {
                    hi: f(a.0),
                    lo: f(a.1),
                },
                Dd {
                    hi: f(b.0),
                    lo: f(b.1),
                },
            );
            assert_eq!(bits(da.add(db)), hbits(hw::add(a, b)));
            assert_eq!(bits(da.mul(db)), hbits(hw::mul(a, b)));
            assert_eq!(bits(da.div(db)), hbits(hw::div(a, b)));
        }
    }
}
