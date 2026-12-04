//! Zufall wie `ShakeRNG` in Python und `shake_rng` in C: SHAKE-256 über
//! dem Seed, fortlaufend ausgelesen.
//!
//! BerExp (Alg. 14) verbraucht hier wie in C und Python nur die Bytes bis
//! zum ersten, das von z abweicht (1 bis 8). Die Zahl k wird ohne
//! Verzweigung über alle 8 Bytes bestimmt und dann freigegeben
//! (Entscheidung K1, COMPAT-PLAN.md Abschnitt 3); das Vergleichsergebnis
//! selbst bleibt geheim. Die Stelle im Strom hängt damit nur von
//! freigegebenen Werten ab, Puffer und Nachfüllen verzweigen nur darauf.

use sha3::digest::{ExtendableOutput, Update, XofReader};
use sha3::Shake256;
use zeroize::{Zeroize, Zeroizing};

use super::{mask64, nonzero64};
use crate::prng::RandomSource;

const BUF: usize = 1024;

pub(crate) struct ShakeStream {
    xof: <Shake256 as ExtendableOutput>::Reader,
    buf: Zeroizing<[u8; BUF]>,
    /// Nächstes ungelesenes Byte in `buf`; `BUF` heisst leer.
    pos: usize,
}

impl ShakeStream {
    pub(crate) fn new(seed: &[u8]) -> ShakeStream {
        let mut h = Shake256::default();
        h.update(seed);
        ShakeStream {
            xof: h.finalize_xof(),
            buf: Zeroizing::new([0u8; BUF]),
            pos: BUF,
        }
    }

    /// Sorgt dafür, dass mindestens `k` ≤ BUF ungelesene Bytes im Puffer
    /// liegen: Rest nach vorn schieben, dahinter nachfüllen.
    fn ensure(&mut self, k: usize) {
        let left = BUF - self.pos;
        if left < k {
            self.buf.copy_within(self.pos.., 0);
            self.xof.read(&mut self.buf[left..]);
            self.pos = 0;
        }
    }
}

impl RandomSource for ShakeStream {
    fn fill(&mut self, out: &mut [u8]) {
        for chunk in out.chunks_mut(BUF) {
            self.ensure(chunk.len());
            chunk.copy_from_slice(&self.buf[self.pos..self.pos + chunk.len()]);
            self.pos += chunk.len();
        }
    }

    /// 8 Bytes vorausschauen und als u (big-endian) liefern, aber nur k
    /// davon verbrauchen: k = Stelle des ersten Bytes, das vom
    /// entsprechenden Byte von z abweicht (8, wenn alle gleich sind). Das
    /// erste abweichende Byte entscheidet u < z, deshalb ist das Ergebnis
    /// dasselbe wie beim Byte-für-Byte-Vergleich von Alg. 14.
    fn ber_u64(&mut self, z: u64) -> u64 {
        self.ensure(8);
        let mut b = [0u8; 8];
        b.copy_from_slice(&self.buf[self.pos..self.pos + 8]);
        let u = u64::from_be_bytes(b);
        b.zeroize();
        // Freigabe nach K1: nur die Zahl der verbrauchten Bytes.
        self.pos += crate::ct::declassify(ber_consumed(u, z)) as usize;
        u
    }
}

/// Zahl der Bytes, die Alg. 14 für u und z liest: Stelle des ersten Bytes
/// (von oben), in dem sich u und z unterscheiden, oder 8. Ohne Verzweigung;
/// das Ergebnis ist geheim, bis der Aufrufer es freigibt.
pub(crate) fn ber_consumed(u: u64, z: u64) -> u64 {
    let mut found = 0u64;
    let mut k = 0u64;
    for i in 0..8 {
        let d = mask64(nonzero64(((u ^ z) >> (56 - 8 * i)) & 0xFF));
        k |= (i + 1) & d & !found;
        found |= d;
    }
    k | (8 & !found)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fpr::Fpr;
    use crate::kat::vectors::load;
    use crate::params::{Params, FALCON_1024, FALCON_512};
    use crate::prng::testing::Replay;
    use crate::sampler::sampler_z;

    fn params(n: i128) -> &'static Params {
        if n == 1024 {
            &FALCON_1024
        } else {
            &FALCON_512
        }
    }

    #[test]
    fn consumed_bytes() {
        let u = 0x0102_0304_0506_0708u64;
        assert_eq!(ber_consumed(u, u), 8);
        for j in 0..8 {
            assert_eq!(ber_consumed(u, u ^ (0x80u64 << (56 - 8 * j))), j + 1);
            assert_eq!(ber_consumed(u, u ^ (1u64 << (56 - 8 * j))), j + 1);
        }
    }

    /// Gleicher Strom wie `Replay::shake` (Python `ShakeRNG`), auch über
    /// Puffergrenzen und mit BerExp-Verbrauch nach Alg. 14 (z so gewählt,
    /// dass alle k von 1 bis 8 vorkommen).
    #[test]
    fn matches_replay() {
        let mut whole = vec![0u8; 1 << 20];
        Replay::shake(b"stream").fill(&mut whole);
        let mut a = ShakeStream::new(b"stream");
        let mut b = Replay::shake(b"stream");
        let (mut p, mut x) = (0usize, 1u64);
        let mut seen = [0u32; 9];
        while p + 400 < whole.len() {
            x = x
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            if x >> 63 == 0 {
                let len = (x >> 40) as usize % 300;
                let (mut s, mut t) = (vec![0u8; len], vec![0u8; len]);
                a.fill(&mut s);
                b.fill(&mut t);
                assert_eq!(s, t);
                assert_eq!(&s[..], &whole[p..p + len]);
                p += len;
            } else {
                let next = u64::from_be_bytes(whole[p..p + 8].try_into().unwrap());
                let j = (x >> 32) % 9; // 8: z = u
                let flip = if j == 8 {
                    0
                } else {
                    ((x >> 8) & 0xFF | 1) << (56 - 8 * j)
                };
                let z = next ^ flip;
                let (ua, ub) = (a.ber_u64(z), b.ber_u64(z));
                assert_eq!(ua < z, ub < z);
                let k = ber_consumed(next, z) as usize;
                assert_eq!(k, (j as usize + 1).min(8));
                seen[k] += 1;
                p += k;
            }
        }
        assert!(seen[1..].iter().all(|&c| c > 0), "{seen:?}");
    }

    /// SamplerZ mit den Bytes aus den Python-Vektoren, jetzt mit Pythons
    /// Byteverbrauch: Ergebnis gleich und alle Bytes genau aufgebraucht.
    #[test]
    fn sampler_z_consumes_like_python() {
        let mut multi = 0;
        for c in load("sampler.sample_integer_gaussian")
            .iter()
            .filter(|c| c.ok())
        {
            let bytes = c.bytes("random");
            let mut s = Fixed {
                data: bytes.clone(),
                pos: 0,
                multi: 0,
            };
            s.data.extend_from_slice(&[0; 8]);
            let got = sampler_z(
                Fpr::from_bits(c.float("mu")),
                Fpr::from_bits(c.float("sigma")),
                params(c.ints("params")[0]),
                &mut s,
            );
            assert_eq!(got as i128, c.int("out"), "Fall {}", c.index);
            assert_eq!(s.pos, bytes.len(), "Fall {}: Bytes", c.index);
            multi += s.multi;
        }
        assert!(multi > 0, "kein Fall mit k > 1");
    }

    /// Feste Bytes mit demselben Verbrauch wie `ShakeStream`.
    struct Fixed {
        data: Vec<u8>,
        pos: usize,
        multi: usize,
    }

    impl RandomSource for Fixed {
        fn fill(&mut self, out: &mut [u8]) {
            out.copy_from_slice(&self.data[self.pos..self.pos + out.len()]);
            self.pos += out.len();
        }
        fn ber_u64(&mut self, z: u64) -> u64 {
            let u = u64::from_be_bytes(self.data[self.pos..self.pos + 8].try_into().unwrap());
            let k = ber_consumed(u, z) as usize;
            self.multi += (k > 1) as usize;
            self.pos += k;
            u
        }
    }
}
