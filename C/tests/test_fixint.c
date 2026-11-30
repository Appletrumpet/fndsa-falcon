/* Tests für fixint.c: ganze Zahlen fester Breite gegen falcon_big (bigint.c, variable Laufzeit). */
#include "fixint.h"
#include "vectors.h"

#define LEN 12 /* 384 Bit; Werte bis 380 Bit, damit Überträge über alle Wörter laufen */

static uint64_t rng_state = 0x13198A2E03707344u;

static uint64_t next_u64(void)
{
    rng_state ^= rng_state >> 12;
    rng_state ^= rng_state << 25;
    rng_state ^= rng_state >> 27;
    return rng_state * 0x2545F4914F6CDD1Du;
}

/* Zufällige Zahl mit höchstens `bits` Bit Betrag (gleichverteilte Länge), Vorzeichen zufällig. */
static void random_fi(uint32_t *x, size_t len, size_t bits)
{
    size_t b = (size_t)(next_u64() % (bits + 1));
    for (size_t i = 0; i < len; i++) {
        uint32_t w = (uint32_t)next_u64();
        if (32 * i >= b) {
            w = 0;
        } else if (32 * (i + 1) > b) {
            w &= (uint32_t)(((uint64_t)1 << (b - 32 * i)) - 1);
        }
        x[i] = w;
    }
    /* Sonderfälle: Zweierpotenzen und lauter Einsen (Grenzen von bit_length). */
    if (next_u64() % 8 == 0 && b > 0) {
        for (size_t i = 0; i < len; i++) {
            x[i] = 0;
        }
        x[(b - 1) / 32] = (uint32_t)1 << ((b - 1) % 32);
    }
    if (next_u64() & 1u) {
        falcon_fi_neg(x, x, len);
    }
}

static int fi_equal_big(const uint32_t *x, size_t len, const falcon_big *want)
{
    falcon_big got;
    falcon_big_init(&got);
    fi_to_big(&got, x, len);
    int ok = falcon_big_cmp(&got, want) == 0;
    falcon_big_free(&got);
    return ok;
}

static void test_arithmetic(void)
{
    uint32_t a[LEN], b[LEN], r[2 * LEN];
    falcon_big ba, bb, want;
    falcon_big_init(&ba);
    falcon_big_init(&bb);
    falcon_big_init(&want);

    for (int i = 0; i < 20000; i++) {
        random_fi(a, LEN, 32 * LEN - 4);
        random_fi(b, LEN, 32 * LEN - 4);
        fi_to_big(&ba, a, LEN);
        fi_to_big(&bb, b, LEN);

        falcon_fi_add(r, a, b, LEN);
        falcon_big_add(&want, &ba, &bb);
        CHECK(fi_equal_big(r, LEN, &want), "add Fall %d", i);
        falcon_fi_sub(r, a, b, LEN);
        falcon_big_sub(&want, &ba, &bb);
        CHECK(fi_equal_big(r, LEN, &want), "sub Fall %d", i);
        falcon_fi_neg(r, a, LEN);
        falcon_big_neg(&want, &ba);
        CHECK(fi_equal_big(r, LEN, &want), "neg Fall %d", i);

        /* Ergebnis darf mit einem Operanden übereinstimmen. */
        uint32_t c[LEN];
        memcpy(c, a, sizeof c);
        falcon_fi_add(c, c, b, LEN);
        falcon_big_add(&want, &ba, &bb);
        CHECK(fi_equal_big(c, LEN, &want), "add (r = a) Fall %d", i);
        memcpy(c, b, sizeof c);
        falcon_fi_sub(c, a, c, LEN);
        falcon_big_sub(&want, &ba, &bb);
        CHECK(fi_equal_big(c, LEN, &want), "sub (r = b) Fall %d", i);

    }

    falcon_big_free(&ba);
    falcon_big_free(&bb);
    falcon_big_free(&want);
}

static int cmp_abs(const falcon_big *a, const falcon_big *b)
{
    falcon_big x, y;
    falcon_big_init(&x);
    falcon_big_init(&y);
    falcon_big_copy(&x, a);
    falcon_big_copy(&y, b);
    x.neg = 0;
    y.neg = 0;
    int c = falcon_big_cmp(&x, &y);
    falcon_big_free(&x);
    falcon_big_free(&y);
    return c;
}

static void test_queries(void)
{
    uint32_t a[LEN], b[LEN];
    falcon_big ba, bb;
    falcon_big_init(&ba);
    falcon_big_init(&bb);

    for (int i = 0; i < 20000; i++) {
        random_fi(a, LEN, 32 * LEN - 1);
        fi_to_big(&ba, a, LEN);

        CHECK(falcon_fi_is_neg(a, LEN) == (uint32_t)ba.neg, "is_neg Fall %d", i);
        CHECK(falcon_fi_is_zero(a, LEN) == (uint32_t)falcon_big_is_zero(&ba), "is_zero Fall %d", i);
        CHECK(falcon_fi_bit_length(a, LEN) == falcon_big_bit_length(&ba), "bit_length Fall %d", i);

        uint32_t pos = (uint32_t)(next_u64() % (32 * LEN));
        uint64_t want = falcon_big_low64_shr(&ba, pos);
        CHECK(falcon_fi_abs_bits64(a, LEN, pos) == want, "abs_bits64 Fall %d (pos %u)", i, pos);

        int32_t v = 0, w = 0;
        int fits = falcon_big_to_i32(&ba, &w);
        CHECK(falcon_fi_to_i32(&v, a, LEN) == (uint32_t)fits && (!fits || v == w), "to_i32 Fall %d", i);

        random_fi(b, LEN, 32 * LEN - 1);
        fi_to_big(&bb, b, LEN);
        CHECK(falcon_fi_abs_lt(a, b, LEN) == (uint32_t)(cmp_abs(&ba, &bb) < 0), "abs_lt Fall %d", i);
    }

    /* Kleine Werte, Grenzen von int32_t, Null. */
    int32_t small[] = {0, 1, -1, 127, -128, 2147483647, -2147483647 - 1, 12289, -12289};
    for (size_t i = 0; i < sizeof small / sizeof small[0]; i++) {
        int32_t v;
        falcon_fi_from_i32(a, LEN, small[i]);
        falcon_big_set_i64(&ba, small[i]);
        CHECK(fi_equal_big(a, LEN, &ba), "from_i32 %d", small[i]);
        CHECK(falcon_fi_to_i32(&v, a, LEN) == 1 && v == small[i], "to_i32 %d", small[i]);
    }
    /* Knapp ausserhalb von int32_t. */
    falcon_fi_from_i32(a, LEN, 2147483647);
    falcon_fi_from_i32(b, LEN, 1);
    falcon_fi_add(a, a, b, LEN);
    int32_t v;
    CHECK(falcon_fi_to_i32(&v, a, LEN) == 0, "to_i32 2^31");
    falcon_fi_from_i32(a, LEN, -2147483647 - 1);
    falcon_fi_sub(a, a, b, LEN);
    CHECK(falcon_fi_to_i32(&v, a, LEN) == 0, "to_i32 -2^31 - 1");
    falcon_fi_from_i32(a, 1, -2147483647 - 1);
    CHECK(falcon_fi_bit_length(a, 1) == 32, "bit_length von -2^31 in einem Wort");

    falcon_big_free(&ba);
    falcon_big_free(&bb);
}

static void test_shifted(void)
{
    uint32_t r[LEN];
    falcon_big want, m;
    falcon_big_init(&want);
    falcon_big_init(&m);

    for (int i = 0; i < 20000; i++) {
        int64_t mant = (int64_t)(next_u64() >> 10) - ((int64_t)1 << 53);
        uint32_t shift = (uint32_t)(next_u64() % (32 * LEN - 56));
        falcon_fi_set_shifted(r, LEN, mant, shift);
        falcon_big_set_i64(&m, mant);
        falcon_big_shl(&want, &m, shift);
        CHECK(fi_equal_big(r, LEN, &want), "set_shifted Fall %d (shift %u)", i, shift);
    }
    falcon_fi_set_shifted(r, LEN, 0, 100);
    CHECK(falcon_fi_is_zero(r, LEN), "set_shifted 0");

    falcon_big_free(&want);
    falcon_big_free(&m);
}

/* mul_signed: exaktes Produkt in alen + blen Wörtern; acc: r += p bzw. r -= p, p vorzeichenerweitert. */
static void test_mul_signed_acc(void)
{
    uint32_t a[LEN], b[LEN], p[2 * LEN], r[2 * LEN];
    falcon_big ba, bb, bp, br, want;
    falcon_big *all[] = {&ba, &bb, &bp, &br, &want};
    for (size_t i = 0; i < sizeof all / sizeof all[0]; i++) {
        falcon_big_init(all[i]);
    }

    for (int i = 0; i < 20000; i++) {
        size_t alen = 1 + (size_t)(next_u64() % LEN), blen = 1 + (size_t)(next_u64() % LEN);
        random_fi(a, alen, 32 * alen - 1);
        random_fi(b, blen, 32 * blen - 1);
        fi_to_big(&ba, a, alen);
        fi_to_big(&bb, b, blen);
        falcon_fi_mul_signed(p, a, alen, b, blen);
        falcon_big_mul(&bp, &ba, &bb);
        CHECK(fi_equal_big(p, alen + blen, &bp), "mul_signed Fall %d (%zu x %zu)", i, alen, blen);

        /* In ein längeres und ein kürzeres Ziel summieren. */
        size_t rlen = 1 + (size_t)(next_u64() % (2 * LEN));
        random_fi(r, rlen, 32 * rlen - 2);
        fi_to_big(&br, r, rlen);
        int sub = (int)(next_u64() & 1u);
        falcon_fi_acc(r, rlen, p, alen + blen, sub ? 0xFFFFFFFFu : 0);
        if (sub) {
            falcon_big_sub(&want, &br, &bp);
        } else {
            falcon_big_add(&want, &br, &bp);
        }
        /* Vergleich modulo 2^(32 rlen): want in das Zweierkomplement mit rlen Wörtern bringen. */
        uint32_t w[2 * LEN];
        big_to_fi(w, rlen, &want);
        CHECK(memcmp(w, r, rlen * sizeof *r) == 0, "acc Fall %d (rlen %zu, sub %d)", i, rlen, sub);
    }

    for (size_t i = 0; i < sizeof all / sizeof all[0]; i++) {
        falcon_big_free(all[i]);
    }
}

static void test_fits(void)
{
    uint32_t a[LEN];
    falcon_big ba, lo, hi;
    falcon_big_init(&ba);
    falcon_big_init(&lo);
    falcon_big_init(&hi);
    for (int i = 0; i < 20000; i++) {
        random_fi(a, LEN, 32 * LEN - 1);
        fi_to_big(&ba, a, LEN);
        size_t newlen = 1 + (size_t)(next_u64() % LEN);
        /* passt mit Vorzeichen in newlen Wörter: -2^(32 newlen - 1) <= a < 2^(32 newlen - 1). */
        falcon_big_set_i64(&hi, 1);
        falcon_big_shl(&hi, &hi, 32 * newlen - 1);
        falcon_big_neg(&lo, &hi);
        int want = falcon_big_cmp(&ba, &lo) >= 0 && falcon_big_cmp(&ba, &hi) < 0;
        CHECK(falcon_fi_fits(a, LEN, newlen) == (uint32_t)want, "fits Fall %d (newlen %zu)", i, newlen);
    }
    falcon_big_free(&ba);
    falcon_big_free(&lo);
    falcon_big_free(&hi);
}

static void test_resize(void)
{
    uint32_t a[LEN], r[2 * LEN];
    falcon_big ba;
    falcon_big_init(&ba);
    for (int i = 0; i < 5000; i++) {
        size_t alen = 1 + (size_t)(next_u64() % LEN);
        random_fi(a, alen, 32 * alen - 1);
        fi_to_big(&ba, a, alen);
        size_t rlen = 1 + (size_t)(next_u64() % (2 * LEN));
        falcon_fi_resize(r, rlen, a, alen);
        uint32_t w[2 * LEN];
        big_to_fi(w, rlen, &ba);
        CHECK(memcmp(w, r, rlen * sizeof *r) == 0, "resize Fall %d (%zu -> %zu)", i, alen, rlen);
    }
    falcon_big_free(&ba);
}

int main(void)
{
    test_arithmetic();
    test_mul_signed_acc();
    test_resize();
    test_fits();
    test_queries();
    test_shifted();
    return test_summary("fixint");
}
