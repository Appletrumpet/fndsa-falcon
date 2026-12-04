//! Keygen mit denselben Schlüsseln wie C und Python (COMPAT-PLAN.md).
//!
//! **Getrennt vom Standard-Keygen** (`ntrugen.rs`, `zint.rs`, wie die
//! Referenz und die NIST-KAT): Dieses Modul wird nur mit dem Feature
//! `compat-keygen` übersetzt und benutzt keinen Code des Standard-Keygen.
//! Gemeinsam sind nur SamplerZ, FFT, NTT, `Fpr` und `SigningKey`.
//!
//! Gleicher Seed → byte-genau dieselben f, g, F, G und h wie
//! `falcon_keygen` in `C/` und `falcon.keygen` in `Python/`. Dafür bildet
//! dieser Weg jeden Schritt von C nach: SHAKE-256 über dem Seed als
//! fortlaufender Bytestrom, f und g als Summe von SamplerZ, die Prüfungen
//! von `C/src/ntrugen.c` und NTRUSolve aus `C/src/ntrusolve.c` (feste
//! Wortbreiten, Reduce in double-double). Gleitkomma läuft über `Fpr`
//! (korrekt gerundet, also bitgleich mit `double` in C, das ohne FMA
//! übersetzt wird).
//!
//! Konstante Laufzeit wie im übrigen Crate, mit einer Ausnahme
//! (Entscheidung K1): BerExp verbraucht wie Alg. 14 nur die Bytes bis zum
//! ersten Unterschied; diese Zahl k wird freigegeben. Sign und der
//! Referenz-Keygen bleiben streng konstant (PLAN.md L7).

mod dd;
mod fft_dd;
mod fft_dd_table;
mod fixint;
mod fixpoly;
pub(crate) mod keygen;
mod ntrusolve;
pub(crate) mod stream;

use crate::ct::{barrier, barrier64};

/// Alle Bits gesetzt, wenn das unterste Bit von `b` gesetzt ist.
#[inline(always)]
fn mask32(b: u32) -> u32 {
    barrier(0u32.wrapping_sub(b & 1))
}

/// Alle Bits gesetzt, wenn das unterste Bit von `b` gesetzt ist.
#[inline(always)]
fn mask64(b: u64) -> u64 {
    barrier64(0u64.wrapping_sub(b & 1))
}

/// 1, wenn x ≠ 0.
#[inline(always)]
fn nonzero32(x: u32) -> u32 {
    (x | x.wrapping_neg()) >> 31
}

/// 1, wenn x ≠ 0.
#[inline(always)]
fn nonzero64(x: u64) -> u64 {
    (x | x.wrapping_neg()) >> 63
}

/// 1, wenn x < 0.
#[inline(always)]
fn is_neg64(x: i64) -> u64 {
    (x as u64) >> 63
}
