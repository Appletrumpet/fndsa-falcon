#!/usr/bin/env python3
"""Erzeugt src/fft_dd_table.h: die Wurzeln der FFT als double-double.

zeta(n, k) = exp(i(2k+1)π/n) für n = 2h und k < h, Index h + k (wie FALCON_ZETAS). Gerechnet mit
decimal auf 80 Stellen (π nach Machin, cos und sin als Taylorreihe), auf 70 Nachkommastellen
gerundet, dann hi = Rundung auf double, lo = Rundung des Rests. Nur Standardbibliothek,
unabhängig von der Python-Implementierung.

Aufruf aus C/:  python3 scripts/gen_fft_dd_table.py
"""

from decimal import Decimal, getcontext
from pathlib import Path

MAX_N = 1024
OUT = Path(__file__).resolve().parent.parent / "src" / "fft_dd_table.h"

getcontext().prec = 80
EPS = Decimal(10) ** -78


def arctan_inv(x: int) -> Decimal:
    """arctan(1/x) als Reihe."""
    x2 = Decimal(x) * x
    term = 1 / Decimal(x)
    total = Decimal(0)
    k = 1
    sign = 1
    while term / k > EPS:
        total += sign * term / k
        term /= x2
        k += 2
        sign = -sign
    return total


PI = 16 * arctan_inv(5) - 4 * arctan_inv(239)


def cos_sin(a: Decimal):
    """cos(a), sin(a) als Taylorreihe; |a| < π."""
    c = Decimal(0)
    s = Decimal(0)
    term = Decimal(1)
    k = 0
    while k < 8 or abs(term) > EPS:
        if k % 4 == 0:
            c += term
        elif k % 4 == 1:
            s += term
        elif k % 4 == 2:
            c -= term
        else:
            s -= term
        k += 1
        term = term * a / k
    return c, s


def dd_literal(x: Decimal) -> str:
    # Auf 70 Stellen runden: Reste der Rechnung (um 10^-78) verschwinden, exakte Werte wie
    # cos(π/2) = 0 bleiben exakt. 10^-70 liegt weit unter der Genauigkeit von double-double.
    x = x.quantize(Decimal(10) ** -70)
    hi = float(x)
    lo = float(x - Decimal(hi))
    return "{%s, %s}" % (hi.hex(), lo.hex())


def main() -> None:
    lines = [
        "/* Erzeugt von C/scripts/gen_fft_dd_table.py, nicht von Hand ändern. */",
        "#ifndef FALCON_FFT_DD_TABLE_H",
        "#define FALCON_FFT_DD_TABLE_H",
        "",
        '#include "dd.h"',
        "",
        "/* zeta(n, k) für n = 2h, k < h steht an Index h + k; Index 0 bleibt frei. */",
        f"static const falcon_dd_cplx FALCON_ZETAS_DD[{MAX_N}] = {{",
        "    {{0.0, 0.0}, {0.0, 0.0}},",
    ]
    h = 1
    while h < MAX_N:
        for k in range(h):
            c, s = cos_sin(PI * (2 * k + 1) / (2 * h))
            lines.append(f"    {{{dd_literal(c)}, {dd_literal(s)}}},")
        h *= 2
    lines += ["};", "", "#endif", ""]
    OUT.write_text("\n".join(lines))


if __name__ == "__main__":
    main()
