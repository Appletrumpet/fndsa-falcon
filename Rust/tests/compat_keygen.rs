//! C-kompatibler Keygen gegen Schlüssel aus der C-Implementierung
//! (`tests/data/compat_keygen.txt`, erzeugt mit
//! `scripts/gen_compat_vectors.sh`): gleicher Seed → byte-genau derselbe
//! Public Key und Secret Key. Nur mit `--features compat-keygen`.

use fndsa::{keygen_compat_from_seed, Error, LogN};

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

struct Case {
    seed: String,
    pk: Vec<u8>,
    sk: Option<Vec<u8>>,
    /// max |G| aus C
    gmax: i32,
}

fn load() -> Vec<Case> {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/compat_keygen.txt");
    let text = std::fs::read_to_string(path).unwrap();
    let mut out = Vec::new();
    let mut lines = text.lines().filter(|l| !l.starts_with('#'));
    while let Some(seed) = lines.next() {
        let seed = seed.strip_prefix("seed ").unwrap().to_string();
        let gmax = lines
            .next()
            .unwrap()
            .strip_prefix("gmax ")
            .unwrap()
            .parse()
            .unwrap();
        let pk = hex(lines.next().unwrap().strip_prefix("pk ").unwrap());
        let sk = lines.next().unwrap().strip_prefix("sk ").unwrap();
        let sk = (sk != "-").then(|| hex(sk));
        out.push(Case { seed, pk, sk, gmax });
    }
    out
}

#[test]
fn same_keys_as_c() {
    let cases = load();
    assert_eq!(cases.len(), 80);
    let mut rejected = 0;
    for c in &cases {
        let logn = if c.seed.starts_with("compat-512-") {
            LogN::FALCON_512
        } else {
            LogN::FALCON_1024
        };
        match keygen_compat_from_seed(logn, c.seed.as_bytes()) {
            Ok((sk, vk)) => {
                assert_eq!(vk.to_bytes(), c.pk, "{}: Public Key", c.seed);
                let want =
                    c.sk.as_ref()
                        .unwrap_or_else(|| panic!("{}: C kann sk nicht speichern", c.seed));
                assert_eq!(&sk.to_bytes()[..], &want[..], "{}: Secret Key", c.seed);
            }
            // C behält den Schlüssel, Rust kann ihn nicht halten (K2)
            Err(Error::KeyOutOfRange) => {
                assert!(c.sk.is_none() || c.gmax > 127, "{}", c.seed);
                rejected += 1;
            }
            Err(e) => panic!("{}: {e}", c.seed),
        }
    }
    let expected = cases
        .iter()
        .filter(|c| c.sk.is_none() || c.gmax > 127)
        .count();
    assert_eq!(rejected, expected);
}

/// Die Schlüssel signieren und prüfen wie alle anderen.
#[test]
fn keys_sign_and_verify() {
    struct Counter(u64);
    impl rand_core::RngCore for Counter {
        fn next_u32(&mut self) -> u32 {
            self.next_u64() as u32
        }
        fn next_u64(&mut self) -> u64 {
            self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1);
            self.0
        }
        fn fill_bytes(&mut self, out: &mut [u8]) {
            for b in out {
                *b = (self.next_u64() >> 56) as u8;
            }
        }
        fn try_fill_bytes(&mut self, out: &mut [u8]) -> Result<(), rand_core::Error> {
            self.fill_bytes(out);
            Ok(())
        }
    }
    impl rand_core::CryptoRng for Counter {}

    for logn in [LogN::FALCON_512, LogN::FALCON_1024] {
        let (sk, vk) = keygen_compat_from_seed(logn, b"sign").unwrap();
        let sig = sk.sign(b"Nachricht", &mut Counter(1));
        assert!(vk.verify(b"Nachricht", &sig));
        assert!(!vk.verify(b"andere", &sig));
    }
}
