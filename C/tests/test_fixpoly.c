/* Tests für fixpoly.c: Polynome mit Koeffizienten fester Breite gegen poly.c und ntrugen.c
 * (falcon_big, variable Laufzeit). */
#include "fixpoly.h"
#include "ntrugen.h"
#include "poly.h"
#include "vectors.h"
#include "ref_poly.h"
#include "ref_ntrugen.h"

#define MAX_M 1024
#define MAX_LEN 8

static uint64_t rng_state = 0xA4093822299F31D0u;

static uint64_t next_u64(void)
{
    rng_state ^= rng_state >> 12;
    rng_state ^= rng_state << 25;
    rng_state ^= rng_state >> 27;
    return rng_state * 0x2545F4914F6CDD1Du;
}

/* m zufällige Koeffizienten mit höchstens `bits` Bit Betrag. */
static void random_poly(uint32_t *a, size_t len, size_t m, size_t bits)
{
    for (size_t i = 0; i < m; i++) {
        uint32_t *c = a + i * len;
        size_t b = (size_t)(next_u64() % (bits + 1));
        for (size_t k = 0; k < len; k++) {
            uint32_t w = (uint32_t)next_u64();
            if (32 * k >= b) {
                w = 0;
            } else if (32 * (k + 1) > b) {
                w &= (uint32_t)(((uint64_t)1 << (b - 32 * k)) - 1);
            }
            c[k] = w;
        }
        if (next_u64() & 1u) {
            falcon_fi_neg(c, c, len);
        }
    }
}

static void to_big_poly(falcon_big *out, const uint32_t *a, size_t len, size_t m)
{
    for (size_t i = 0; i < m; i++) {
        fi_to_big(&out[i], a + i * len, len);
    }
}

static int equal_poly(const uint32_t *a, size_t len, const falcon_big *want, size_t m)
{
    falcon_big got;
    falcon_big_init(&got);
    int ok = 1;
    for (size_t i = 0; i < m; i++) {
        fi_to_big(&got, a + i * len, len);
        ok &= falcon_big_cmp(&got, &want[i]) == 0;
    }
    falcon_big_free(&got);
    return ok;
}

static uint32_t a[MAX_M * MAX_LEN], b[MAX_M * MAX_LEN], r[MAX_M * 2 * MAX_LEN];

static void test_ops(void)
{
    falcon_big *ba = falcon_poly_new(MAX_M), *bb = falcon_poly_new(MAX_M), *want = falcon_poly_new(2 * MAX_M);

    for (int i = 0; i < 400; i++) {
        size_t m = (size_t)1 << (1 + next_u64() % (i < 390 ? 6 : 10)); /* 2 bis 64, selten bis 1024 */
        size_t alen = 1 + (size_t)(next_u64() % (MAX_LEN / 2)), blen = 1 + (size_t)(next_u64() % (MAX_LEN / 2));
        /* Grösse so, dass das Produkt in 2 * MAX_LEN Wörter passt: m * 2^(abits + bbits). */
        random_poly(a, alen, m, 32 * alen - 1);
        random_poly(b, blen, m, 32 * blen - 1);
        to_big_poly(ba, a, alen, m);
        to_big_poly(bb, b, blen, m);
        size_t olen = alen + blen + 1;

        falcon_fp_mul(r, olen, a, alen, b, blen, m);
        falcon_poly_mul(want, ba, bb, m);
        CHECK(equal_poly(r, olen, want, m), "mul Fall %d (m = %zu, %zu x %zu)", i, m, alen, blen);

        size_t nlen = 2 * alen + 1;
        falcon_fp_field_norm(r, nlen, a, alen, m);
        falcon_field_norm(want, ba, m);
        CHECK(equal_poly(r, nlen, want, m / 2), "field_norm Fall %d (m = %zu)", i, m);

        falcon_fp_lift(r, alen + 1, a, alen, m);
        falcon_poly_lift(want, ba, m);
        CHECK(equal_poly(r, alen + 1, want, 2 * m), "lift Fall %d", i);

        falcon_fp_galois_conjugate(r, alen, a, alen, m);
        falcon_poly_galois_conjugate(want, ba, m);
        CHECK(equal_poly(r, alen, want, m), "galois_conjugate Fall %d", i);

        falcon_fp_resize(r, blen + 2, b, blen, m);
        CHECK(equal_poly(r, blen + 2, bb, m), "resize Fall %d", i);
        /* An Ort und Stelle verlängern und wieder kürzen (Werte passen in blen Wörter). */
        memcpy(r, b, m * blen * sizeof *r);
        falcon_fp_resize(r, blen + 3, r, blen, m);
        CHECK(equal_poly(r, blen + 3, bb, m), "resize an Ort, länger, Fall %d", i);
        falcon_fp_resize(r, blen, r, blen + 3, m);
        CHECK(equal_poly(r, blen, bb, m), "resize an Ort, kürzer, Fall %d", i);

        /* sub mit gleicher Breite; b auf die Breite von a gebracht. */
        size_t w = alen > blen ? alen : blen;
        falcon_fp_resize(r, w + 1, a, alen, m);
        falcon_fp_resize(r + m * (w + 1), w + 1, b, blen, m);
        falcon_fp_sub(r, r, r + m * (w + 1), w + 1, m);
        falcon_poly_sub(want, ba, bb, m);
        CHECK(equal_poly(r, w + 1, want, m), "sub Fall %d", i);
    }

    int32_t small[MAX_M];
    for (size_t i = 0; i < MAX_M; i++) {
        small[i] = (int32_t)(next_u64() % 2001) - 1000;
    }
    falcon_fp_from_ints(r, 2, small, MAX_M);
    falcon_poly_from_ints(want, small, MAX_M);
    CHECK(equal_poly(r, 2, want, MAX_M), "from_ints");

    falcon_poly_free(ba, MAX_M);
    falcon_poly_free(bb, MAX_M);
    falcon_poly_free(want, 2 * MAX_M);
}

/* Karatsuba (falcon_fp_mul) gegen die Schulmethode: bitgleich modulo 2^(32 olen), auch wenn das Ergebnis
 * gerade noch passt und Zwischenwerte überlaufen. */
static void test_karatsuba(void)
{
    static uint32_t rs[MAX_M * 2 * MAX_LEN];
    for (int i = 0; i < 300; i++) {
        size_t m = (size_t)1 << (next_u64() % 11); /* 1 bis 1024 */
        size_t alen = 1 + (size_t)(next_u64() % 4), blen = 1 + (size_t)(next_u64() % 4);
        if (m >= 256) {
            alen = 1 + alen / 2;
            blen = 1 + blen / 3;
        }
        random_poly(a, alen, m, 32 * alen - 1);
        random_poly(b, blen, m, 32 * blen - 1);
        /* Ergebnisbreite: voll, knapp (ohne Reserve für log m) oder gekürzt. */
        size_t olen = alen + blen + 1;
        if (i % 3 == 1) {
            olen = alen + blen;
        } else if (i % 3 == 2) {
            olen = 1 + (size_t)(next_u64() % (alen + blen));
        }
        falcon_fp_mul(r, olen, a, alen, b, blen, m);
        falcon_fp_mul_school(rs, olen, a, alen, b, blen, m);
        CHECK(memcmp(r, rs, m * olen * sizeof *r) == 0,
              "Karatsuba wie Schulmethode, Fall %d (m = %zu, %zu x %zu -> %zu)", i, m, alen, blen, olen);
    }
}

int main(void)
{
    test_ops();
    test_karatsuba();
    return test_summary("fixpoly");
}
