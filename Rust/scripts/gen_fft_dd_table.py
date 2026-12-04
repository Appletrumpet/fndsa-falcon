#!/usr/bin/env python3
"""Erzeugt Rust/src/compat/fft_dd_table.rs aus C/src/fft_dd_table.h.

Die Wurzeln ζ in double-double (hi + lo) für die FFT in Reduce, die der
C-kompatible Keygen nachbildet (COMPAT-PLAN.md, Abschnitt 5). Rust übernimmt
dieselben Bits wie C; Rust kennt keine hexadezimalen Gleitkomma-Literale,
deshalb stehen die Werte als u64-Bits da.

Aufruf aus Rust/:  python scripts/gen_fft_dd_table.py
"""

import re
import struct
from pathlib import Path

RUST = Path(__file__).resolve().parent.parent
SRC = RUST.parent / "C" / "src" / "fft_dd_table.h"
OUT = RUST / "src" / "compat" / "fft_dd_table.rs"

FLOAT = r"(-?0x[0-9a-f.]+p[+-]?\d+|-?0\.0)"
DD = r"\{\s*" + FLOAT + r",\s*" + FLOAT + r"\s*\}"


def bits(text: str) -> int:
    value = float.fromhex(text) if "x" in text else float(text)
    return struct.unpack("<Q", struct.pack("<d", value))[0]


def main() -> None:
    entries = re.findall(r"\{\s*" + DD + r",\s*" + DD + r"\s*\}", SRC.read_text())
    assert len(entries) == 1024, len(entries)
    lines = [
        "// Erzeugt von Rust/scripts/gen_fft_dd_table.py aus C/src/fft_dd_table.h,",
        "// nicht von Hand ändern.",
        "//",
        "// ζ(n, k) für n = 2h und k < h steht an Index h + k als",
        "// (Re.hi, Re.lo, Im.hi, Im.lo) in IEEE-754-Bits. Index 0 bleibt frei.",
        "",
        "// Vier Werte je Zeile sind breiter als rustfmt erlaubt; ohne skip",
        "// stünde jeder Eintrag auf sieben Zeilen.",
        "#[rustfmt::skip]",
        "pub(super) static ZETA_DD_BITS: [(u64, u64, u64, u64); 1024] = [",
    ]
    for e in entries:
        a, b, c, d = (bits(x) for x in e)
        lines.append(f"    (0x{a:016x}, 0x{b:016x}, 0x{c:016x}, 0x{d:016x}),")
    lines += ["];", ""]
    OUT.parent.mkdir(exist_ok=True)
    OUT.write_text("\n".join(lines), encoding="utf-8")
    print(OUT)


if __name__ == "__main__":
    main()
