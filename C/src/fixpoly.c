#include "fixpoly.h"

#include <stdlib.h>

#include "ct.h"

/* Unterhalb dieser Grösse ist die Schulmethode schneller als eine weitere Stufe Karatsuba. Bei kleinen
 * Breiten kostet ein Koeffizientenprodukt vor allem den Aufruf, eine weitere Stufe nur wenige
 * Additionen; dort lohnt es sich, tiefer zu teilen. */
static size_t karatsuba_leaf(size_t aw, size_t bw)
{
    size_t w = aw * bw;
    return w <= 12 ? 2 : w <= 64 ? 8 : 16;
}

void falcon_fp_from_ints(uint32_t *out, size_t len, const int32_t *a, size_t m)
{
    for (size_t i = 0; i < m; i++) {
        falcon_fi_from_i32(out + i * len, len, a[i]);
    }
}

void falcon_fp_resize(uint32_t *out, size_t olen, const uint32_t *a, size_t alen, size_t m)
{
    /* Bei olen <= alen und out = a vorwärts, sonst rückwärts, damit nichts überschrieben wird. */
    if (olen <= alen) {
        for (size_t i = 0; i < m; i++) {
            falcon_fi_resize(out + i * olen, olen, a + i * alen, alen);
        }
    } else {
        for (size_t i = m; i > 0; i--) {
            falcon_fi_resize(out + (i - 1) * olen, olen, a + (i - 1) * alen, alen);
        }
    }
}

void falcon_fp_sub(uint32_t *out, const uint32_t *a, const uint32_t *b, size_t len, size_t m)
{
    for (size_t i = 0; i < m; i++) {
        falcon_fi_sub(out + i * len, a + i * len, b + i * len, len);
    }
}

void falcon_fp_mul_school(uint32_t *out, size_t olen, const uint32_t *a, size_t alen, const uint32_t *b,
                          size_t blen, size_t m)
{
    uint32_t p[2 * FALCON_FI_MAX_LIMBS];

    for (size_t i = 0; i < m * olen; i++) {
        out[i] = 0;
    }
    /* Schulmethode; ob addiert oder (über x^m = -1) abgezogen wird, hängt nur von i + j ab. */
    for (size_t i = 0; i < m; i++) {
        for (size_t j = 0; j < m; j++) {
            falcon_fi_mul_signed(p, a + i * alen, alen, b + j * blen, blen);
            size_t k = i + j;
            if (k < m) {
                falcon_fi_acc(out + k * olen, olen, p, alen + blen, 0);
            } else {
                falcon_fi_acc(out + (k - m) * olen, olen, p, alen + blen, 0xFFFFFFFFu);
            }
        }
    }
    falcon_secure_zero(p, (alen + blen) * sizeof *p); /* Z5 */
}

/* Volles Produkt (2m - 1 Koeffizienten zu olen Wörtern, modulo 2^(32 olen)) von a, b mit m Koeffizienten
 * zu aw bzw. bw Wörtern, nach Karatsuba. Die Teilsummen a0 + a1 müssen exakt in aw bzw. bw passen (der
 * Aufrufer gibt ein Wort Reserve). Alle anderen Zwischenwerte modulo 2^(32 olen): Karatsuba gilt in jedem
 * Ring, daher stimmt das Ergebnis, auch wenn Zwischenwerte überlaufen. scratch: siehe karatsuba_scratch. */
static void karatsuba(uint32_t *out, size_t olen, const uint32_t *a, size_t aw, const uint32_t *b, size_t bw, size_t m,
                      uint32_t *scratch)
{
    if (m <= karatsuba_leaf(aw, bw)) {
        uint32_t p[2 * FALCON_FI_MAX_LIMBS];
        for (size_t i = 0; i < (2 * m - 1) * olen; i++) {
            out[i] = 0;
        }
        for (size_t i = 0; i < m; i++) {
            for (size_t j = 0; j < m; j++) {
                falcon_fi_mul_signed(p, a + i * aw, aw, b + j * bw, bw);
                falcon_fi_acc(out + (i + j) * olen, olen, p, aw + bw, 0);
            }
        }
        falcon_secure_zero(p, (aw + bw) * sizeof *p); /* Z5 */
        return;
    }
    size_t h = m / 2;
    uint32_t *sa = scratch, *sb = sa + h * aw, *mid = sb + h * bw, *deeper = mid + (2 * h - 1) * olen;

    /* out[0 .. 2h - 2] = a0 b0, out[2h - 1] = 0, out[2h ..] = a1 b1 */
    karatsuba(out, olen, a, aw, b, bw, h, deeper);
    for (size_t k = 0; k < olen; k++) {
        out[(2 * h - 1) * olen + k] = 0;
    }
    karatsuba(out + 2 * h * olen, olen, a + h * aw, aw, b + h * bw, bw, h, deeper);

    /* mid = (a0 + a1)(b0 + b1) - a0 b0 - a1 b1, zu out ab Index h addiert */
    for (size_t i = 0; i < h; i++) {
        falcon_fi_add(sa + i * aw, a + i * aw, a + (h + i) * aw, aw);
        falcon_fi_add(sb + i * bw, b + i * bw, b + (h + i) * bw, bw);
    }
    karatsuba(mid, olen, sa, aw, sb, bw, h, deeper);
    /* Erst mid fertig rechnen, dann addieren: out ab h überlappt die Teile a0 b0 und a1 b1. */
    for (size_t i = 0; i < 2 * h - 1; i++) {
        falcon_fi_sub(mid + i * olen, mid + i * olen, out + i * olen, olen);
        falcon_fi_sub(mid + i * olen, mid + i * olen, out + (2 * h + i) * olen, olen);
    }
    for (size_t i = 0; i < 2 * h - 1; i++) {
        falcon_fi_add(out + (h + i) * olen, out + (h + i) * olen, mid + i * olen, olen);
    }
}

/* Platzbedarf von karatsuba für m Koeffizienten. */
static size_t karatsuba_scratch(size_t olen, size_t aw, size_t bw, size_t m)
{
    size_t total = 0;
    while (m > karatsuba_leaf(aw, bw)) {
        size_t h = m / 2;
        total += h * aw + h * bw + (2 * h - 1) * olen;
        m = h;
    }
    return total;
}

void falcon_fp_mul(uint32_t *out, size_t olen, const uint32_t *a, size_t alen, const uint32_t *b, size_t blen,
                   size_t m)
{
    /* Operanden mit einem Wort Reserve für die Teilsummen (bis 2^31 Summanden, also m < 2^31). */
    size_t aw = alen + 1, bw = blen + 1;
    size_t words = m * aw + m * bw + (2 * m - 1) * olen + karatsuba_scratch(olen, aw, bw, m);
    uint32_t *buf = calloc(words, sizeof *buf);
    if (buf == NULL) {
        abort(); /* wie die übrige Speicherverwaltung in keygen */
    }
    uint32_t *wa = buf, *wb = wa + m * aw, *full = wb + m * bw, *scratch = full + (2 * m - 1) * olen;
    falcon_fp_resize(wa, aw, a, alen, m);
    falcon_fp_resize(wb, bw, b, blen, m);
    karatsuba(full, olen, wa, aw, wb, bw, m, scratch);

    /* x^m = -1: out_k = full_k - full_(k+m) */
    for (size_t k = 0; k < m; k++) {
        if (k + m < 2 * m - 1) {
            falcon_fi_sub(out + k * olen, full + k * olen, full + (k + m) * olen, olen);
        } else {
            falcon_fi_resize(out + k * olen, olen, full + k * olen, olen);
        }
    }
    falcon_secure_zero(buf, words * sizeof *buf); /* Z5 */
    free(buf);
}

void falcon_fp_field_norm(uint32_t *out, size_t olen, const uint32_t *a, size_t alen, size_t m)
{
    /* a0 = gerade, a1 = ungerade Koeffizienten; a0² und a1² in Z[x]/(x^h + 1) über falcon_fp_mul, dann
     * a0² - x a1²: x a1² = (-s1[h-1], s1[0], ..., s1[h-2]). */
    size_t h = m / 2;
    size_t words = 2 * h * alen + 2 * h * olen;
    uint32_t *buf = calloc(words, sizeof *buf);
    if (buf == NULL) {
        abort();
    }
    uint32_t *a0 = buf, *a1 = a0 + h * alen, *s0 = a1 + h * alen, *s1 = s0 + h * olen;
    for (size_t i = 0; i < h; i++) {
        falcon_fi_resize(a0 + i * alen, alen, a + 2 * i * alen, alen);
        falcon_fi_resize(a1 + i * alen, alen, a + (2 * i + 1) * alen, alen);
    }
    falcon_fp_mul(s0, olen, a0, alen, a0, alen, h);
    falcon_fp_mul(s1, olen, a1, alen, a1, alen, h);
    falcon_fi_add(out, s0, s1 + (h - 1) * olen, olen);
    for (size_t i = 1; i < h; i++) {
        falcon_fi_sub(out + i * olen, s0 + i * olen, s1 + (i - 1) * olen, olen);
    }
    falcon_secure_zero(buf, words * sizeof *buf); /* Z5 */
    free(buf);
}

void falcon_fp_lift(uint32_t *out, size_t olen, const uint32_t *a, size_t alen, size_t h)
{
    for (size_t i = 0; i < h; i++) {
        falcon_fi_resize(out + 2 * i * olen, olen, a + i * alen, alen);
        for (size_t k = 0; k < olen; k++) {
            out[(2 * i + 1) * olen + k] = 0;
        }
    }
}

void falcon_fp_galois_conjugate(uint32_t *out, size_t olen, const uint32_t *a, size_t alen, size_t m)
{
    for (size_t i = 0; i < m; i++) {
        falcon_fi_resize(out + i * olen, olen, a + i * alen, alen);
        if (i & 1) {
            falcon_fi_neg(out + i * olen, out + i * olen, olen);
        }
    }
}
