#include "fixpoly.h"

#include "ct.h"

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

void falcon_fp_mul(uint32_t *out, size_t olen, const uint32_t *a, size_t alen, const uint32_t *b, size_t blen,
                   size_t m)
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
    falcon_secure_zero(p, sizeof p); /* Z5 */
}

void falcon_fp_field_norm(uint32_t *out, size_t olen, const uint32_t *a, size_t alen, size_t m)
{
    uint32_t p[2 * FALCON_FI_MAX_LIMBS];
    size_t h = m / 2;

    for (size_t i = 0; i < h * olen; i++) {
        out[i] = 0;
    }
    /* a0 = gerade, a1 = ungerade Koeffizienten; Ergebnis a0^2 - x a1^2 in Z[x]/(x^h + 1). */
    for (size_t i = 0; i < h; i++) {
        for (size_t j = 0; j < h; j++) {
            size_t k = i + j;
            falcon_fi_mul_signed(p, a + 2 * i * alen, alen, a + 2 * j * alen, alen);
            if (k < h) {
                falcon_fi_acc(out + k * olen, olen, p, 2 * alen, 0);
            } else {
                falcon_fi_acc(out + (k - h) * olen, olen, p, 2 * alen, 0xFFFFFFFFu);
            }
            /* -x a1_i a1_j: Index k + 1; über x^h = -1 wird aus dem Abziehen ein Addieren. */
            falcon_fi_mul_signed(p, a + (2 * i + 1) * alen, alen, a + (2 * j + 1) * alen, alen);
            if (k + 1 < h) {
                falcon_fi_acc(out + (k + 1) * olen, olen, p, 2 * alen, 0xFFFFFFFFu);
            } else {
                falcon_fi_acc(out + (k + 1 - h) * olen, olen, p, 2 * alen, 0);
            }
        }
    }
    falcon_secure_zero(p, sizeof p); /* Z5 */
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
