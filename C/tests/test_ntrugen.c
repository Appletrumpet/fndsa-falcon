/* Tests für ntrugen.c gegen die Python-Vektoren, bitgenau. Die double-double-Teile von Reduce
 * (scaled_dd, round_dd) haben kein Gegenstück in Python und werden exakt nachgerechnet. */
#include <math.h>

#include "ntrugen.h"
#include "params.h"
#include "poly.h"
#include "vectors.h"
#include "ref_poly.h"
#include "ref_ntrugen.h"

#define CAP FALCON_MAX_N

static int32_t f[VEC_MAX_LIST], g[VEC_MAX_LIST], F[VEC_MAX_LIST], G[VEC_MAX_LIST], expected[VEC_MAX_LIST];
static uint8_t random_bytes[1 << 20];
static falcon_big *bf, *bg, *bF, *bG, *eF, *eG;

static void test_recompute_g(void)
{
    vec_file v;
    vec_open(&v, "ntrugen.recompute_G");
    while (vec_next(&v)) {
        size_t n = vec_ints(&v, "f", f, VEC_MAX_LIST);
        vec_ints(&v, "g", g, VEC_MAX_LIST);
        vec_ints(&v, "F", F, VEC_MAX_LIST);
        vec_ints(&v, "out", expected, VEC_MAX_LIST);
        CHECK(falcon_recompute_G(G, f, g, F, n) == FALCON_OK, "recompute_G Fall %zu", v.index);
        CHECK(SAME_BITS(G, expected, n), "recompute_G Fall %zu", v.index);
    }
    vec_close(&v);
}

static void test_small(void)
{
    vec_file v;

    vec_open(&v, "ntrugen.sample_short_poly");
    while (vec_next(&v)) {
        falcon_params p = vec_params(&v);
        size_t len = vec_bytes(&v, "random", random_bytes, sizeof random_bytes);
        size_t n = vec_ints(&v, "out", expected, VEC_MAX_LIST);
        fixed_rng_state st;
        falcon_rng rng = fixed_rng(&st, random_bytes, len);
        CHECK(falcon_sample_short_poly(f, &p, &rng) == FALCON_OK, "sample_short_poly Fall %zu", v.index);
        CHECK(SAME_BITS(f, expected, n), "sample_short_poly Fall %zu", v.index);
        CHECK(st.pos == st.len, "sample_short_poly Fall %zu: Verbrauch", v.index);
    }
    vec_close(&v);

    vec_open(&v, "ntrugen.gram_schmidt_norm");
    while (vec_next(&v)) {
        size_t n = vec_ints(&v, "f", f, VEC_MAX_LIST);
        vec_ints(&v, "g", g, VEC_MAX_LIST);
        falcon_params p = vec_params(&v);
        double x = falcon_gram_schmidt_norm(f, g, n, &p);
        double want = vec_double(&v, "out");
        CHECK(memcmp(&x, &want, sizeof x) == 0, "gram_schmidt_norm Fall %zu", v.index);
    }
    vec_close(&v);
}

static void test_big(void)
{
    falcon_big a, b, d, u, w, e0, e1, e2;
    falcon_big *all[] = {&a, &b, &d, &u, &w, &e0, &e1, &e2};
    vec_file v;

    for (size_t i = 0; i < sizeof all / sizeof all[0]; i++) {
        falcon_big_init(all[i]);
    }

    vec_open(&v, "ntrugen.xgcd");
    while (vec_next(&v)) {
        vec_big(&v, "a", &a);
        vec_big(&v, "b", &b);
        vec_big(&v, "out0", &e0);
        vec_big(&v, "out1", &e1);
        vec_big(&v, "out2", &e2);
        falcon_xgcd(&d, &u, &w, &a, &b);
        CHECK(falcon_big_cmp(&d, &e0) == 0 && falcon_big_cmp(&u, &e1) == 0 && falcon_big_cmp(&w, &e2) == 0,
              "xgcd Fall %zu", v.index);
    }
    vec_close(&v);

    vec_open(&v, "ntrugen.field_norm");
    while (vec_next(&v)) {
        size_t n = vec_big_list(&v, "a", bf, CAP);
        int rc = falcon_field_norm(bg, bf, n);
        if (vec_status(&v) == VEC_STATUS_OK) {
            size_t m = vec_big_list(&v, "out", eF, CAP);
            CHECK(rc == FALCON_OK && m == n / 2 && big_list_equal(bg, eF, m), "field_norm Fall %zu", v.index);
        } else {
            CHECK(rc == FALCON_ERR_VALUE, "field_norm Fall %zu", v.index);
        }
    }
    vec_close(&v);

    vec_open(&v, "ntrugen.reduce");
    while (vec_next(&v)) {
        size_t n = vec_big_list(&v, "f", bf, CAP);
        vec_big_list(&v, "g", bg, CAP);
        vec_big_list(&v, "F", bF, CAP);
        vec_big_list(&v, "G", bG, CAP);
        int rc = falcon_reduce(bf, bg, bF, bG, n);
        if (vec_status(&v) != VEC_STATUS_OK) {
            CHECK(rc == FALCON_ERR_VALUE, "reduce Fall %zu: rc = %d", v.index, rc);
            continue;
        }
        vec_big_list(&v, "out0", eF, CAP);
        vec_big_list(&v, "out1", eG, CAP);
        CHECK(rc == FALCON_OK && big_list_equal(bF, eF, n) && big_list_equal(bG, eG, n),
              "reduce Fall %zu (n = %zu)", v.index, n);
    }
    vec_close(&v);

    vec_open(&v, "ntrugen.solve_ntru");
    while (vec_next(&v)) {
        size_t n = vec_big_list(&v, "f", bf, CAP);
        vec_big_list(&v, "g", bg, CAP);
        falcon_params p = vec_params(&v);
        int rc = falcon_solve_ntru(bF, bG, bf, bg, n, &p);
        if (vec_status(&v) == VEC_STATUS_OK) {
            vec_big_list(&v, "out0", eF, CAP);
            vec_big_list(&v, "out1", eG, CAP);
            CHECK(rc == FALCON_OK && big_list_equal(bF, eF, n) && big_list_equal(bG, eG, n),
                  "solve_ntru Fall %zu (n = %zu)", v.index, n);
        } else {
            CHECK(rc == FALCON_ERR_NONE, "solve_ntru Fall %zu: rc = %d", v.index, rc);
        }
    }
    vec_close(&v);

    for (size_t i = 0; i < sizeof all / sizeof all[0]; i++) {
        falcon_big_free(all[i]);
    }
}

/* xorshift64*, fester Startwert: die Tests sind wiederholbar. */
static uint64_t rng_state = 0x452821E638D01377u;

static uint64_t next_u64(void)
{
    rng_state ^= rng_state >> 12;
    rng_state ^= rng_state << 25;
    rng_state ^= rng_state >> 27;
    return rng_state * 0x2545F4914F6CDD1Du;
}

/* Zufällige Zahl mit genau `bits` Bit (oberstes Bit gesetzt) und zufälligem Vorzeichen. */
static void random_big(falcon_big *out, size_t bits)
{
    falcon_big part;
    falcon_big_init(&part);
    falcon_big_set_i64(out, 1);
    for (size_t done = 1; done < bits;) {
        size_t take = bits - done < 32 ? bits - done : 32;
        falcon_big_shl(out, out, take);
        falcon_big_set_i64(&part, (int64_t)(next_u64() >> (64 - take)));
        falcon_big_add(out, out, &part);
        done += take;
    }
    if (next_u64() & 1u) {
        falcon_big_neg(out, out);
    }
    falcon_big_free(&part);
}

/* scaled_dd: |c| auf die obersten 106 Bit abgeschnitten, exakt als double-double;
 * round_dd: x * 2^exp exakt gerundet, Hälften vom Nullpunkt weg. */
static void test_dd_helpers(void)
{
    falcon_big c, want, got, t;
    falcon_big *all[] = {&c, &want, &got, &t};
    for (size_t i = 0; i < sizeof all / sizeof all[0]; i++) {
        falcon_big_init(all[i]);
    }

    for (int i = 0; i < 3000; i++) {
        size_t bits = 1 + (size_t)(next_u64() % (i % 3 == 0 ? 140 : 3000));
        random_big(&c, bits);
        /* Wert c * 2^-scale um 2^e mit e < 900: im Double-Bereich, auch für sehr lange c. */
        size_t e = (size_t)(next_u64() % 900);
        size_t scale = bits > e ? bits - e : 0;
        falcon_dd x = falcon_scaled_dd(&c, scale);

        size_t sh = bits > 106 ? bits - 106 : 0;
        int neg = c.neg;
        falcon_big_shr_abs(&want, &c, sh);
        falcon_big_shl(&want, &want, sh + TEST_EXACT_SCALE - scale);
        if (neg) {
            falcon_big_neg(&want, &want);
        }
        dd_to_big(&got, x);
        CHECK(falcon_big_cmp(&got, &want) == 0, "scaled_dd Fall %d (%zu Bit, scale %zu)", i, bits, scale);
        CHECK(x.hi + x.lo == x.hi, "scaled_dd normalisiert, Fall %d", i);
    }
    falcon_big_set_i64(&c, 0);
    falcon_dd z = falcon_scaled_dd(&c, 7);
    CHECK(z.hi == 0.0 && z.lo == 0.0, "scaled_dd(0)");
    /* Unter 2^-1022 wird 0 gesetzt, 2^-1022 selbst bleibt. */
    falcon_big_set_i64(&c, -1);
    z = falcon_scaled_dd(&c, 1022);
    CHECK(z.hi == -0x1p-1022 && z.lo == 0.0, "scaled_dd(-1, 1022)");
    z = falcon_scaled_dd(&c, 1023);
    CHECK(z.hi == 0.0 && z.lo == 0.0, "scaled_dd(-1, 1023) = 0");
    /* 2^105 + 1 (106 Bit, nichts abgeschnitten): lo = 2^-scale bleibt bis 2^-1022. */
    falcon_big_set_i64(&c, 1);
    falcon_big_shl(&c, &c, 105);
    falcon_big_set_i64(&t, 1);
    falcon_big_add(&c, &c, &t);
    z = falcon_scaled_dd(&c, 1000);
    CHECK(z.hi == 0x1p-895 && z.lo == 0x1p-1000, "scaled_dd(2^105 + 1, 1000)");
    z = falcon_scaled_dd(&c, 1060);
    CHECK(z.hi == 0x1p-955 && z.lo == 0.0, "scaled_dd(2^105 + 1, 1060): lo unter 2^-1022");
    /* 2^106 + 1 (107 Bit): das unterste Bit wird abgeschnitten. */
    falcon_big_set_i64(&c, 1);
    falcon_big_shl(&c, &c, 106);
    falcon_big_add(&c, &c, &t);
    z = falcon_scaled_dd(&c, 1000);
    CHECK(z.hi == 0x1p-894 && z.lo == 0.0, "scaled_dd(2^106 + 1, 1000)");

    for (int i = 0; i < 3000; i++) {
        double hi = ldexp((double)(next_u64() >> 11), -(int)(next_u64() % 120));
        double lo = ldexp((double)(int64_t)(next_u64() >> 11) - 0x1p52, -(int)(next_u64() % 200) - 60);
        falcon_dd x = falcon_dd_two_sum((next_u64() & 1u) ? -hi : hi, lo);
        int exp = (int)(next_u64() % 400) - 200;
        falcon_round_dd(&got, x, exp);

        /* want = sign * floor((|x| * 2^exp + 1/2)), über x * 2^S exakt. */
        dd_to_big(&t, x);
        int neg = t.neg;
        t.neg = 0;
        size_t down = (size_t)(TEST_EXACT_SCALE - exp);
        falcon_big_set_i64(&want, 1);
        falcon_big_shl(&want, &want, down - 1);
        falcon_big_add(&t, &t, &want);
        falcon_big_shr_abs(&want, &t, down);
        if (neg) {
            falcon_big_neg(&want, &want);
        }
        CHECK(falcon_big_cmp(&got, &want) == 0, "round_dd Fall %d (exp %d)", i, exp);
    }

    /* Hälften und Fälle, in denen lo über die Rundung entscheidet. */
    struct {
        double hi, lo;
        int exp;
        int64_t want;
    } fixed[] = {
        {0.5, 0.0, 0, 1},     {-0.5, 0.0, 0, -1},       {2.5, 0.0, 0, 3},   {-2.5, 0.0, 0, -3},
        {1.0, 0x1p-60, -1, 1}, {1.0, -0x1p-60, -1, 0},  {-1.0, 0x1p-60, -1, 0}, {0.0, 0.0, 50, 0},
        {0x1p53, 1.0, 0, 9007199254740993}, {0x1p53, 0.5, 0, 9007199254740993}, {0x1p53, -0.5, 0, 9007199254740992},
        {1.5, 0.0, 10, 1536}, {0x1.8p-3, 0x1p-70, 2, 1},
    };
    for (size_t i = 0; i < sizeof fixed / sizeof fixed[0]; i++) {
        falcon_dd x = {fixed[i].hi, fixed[i].lo};
        falcon_round_dd(&got, x, fixed[i].exp);
        falcon_big_set_i64(&want, fixed[i].want);
        CHECK(falcon_big_cmp(&got, &want) == 0, "round_dd fester Fall %zu", i);
    }
    /* Grosser Exponent: 1.5 * 2^1000 = 3 * 2^999. */
    falcon_dd big = {1.5, 0.0};
    falcon_round_dd(&got, big, 1000);
    falcon_big_set_i64(&want, 3);
    falcon_big_shl(&want, &want, 999);
    CHECK(falcon_big_cmp(&got, &want) == 0, "round_dd 1.5 * 2^1000");

    for (size_t i = 0; i < sizeof all / sizeof all[0]; i++) {
        falcon_big_free(all[i]);
    }
}

/* Falcon-1024, Seed unten, zweiter Kandidat: Mit Reduce in double (53 Bit) stand die Reduktion auf
 * Tiefe 2 still (Kondition von (f, g) über 100 Bit) und solve_ntru scheiterte; mit double-double
 * gelingt sie (Dokumentation, Ebene 5). */
static void test_reduce_ill_conditioned(void)
{
    static const uint8_t seed[48] = {
        0x8e, 0x03, 0x00, 0x00, 0xc9, 0xd0, 0xd7, 0xde, 0xe5, 0xec, 0xf3, 0xfa, 0x01, 0x08, 0x0f, 0x16,
        0x1d, 0x24, 0x2b, 0x32, 0x39, 0x40, 0x47, 0x4e, 0x55, 0x5c, 0x63, 0x6a, 0x71, 0x78, 0x7f, 0x86,
        0x8d, 0x94, 0x9b, 0xa2, 0xa9, 0xb0, 0xb7, 0xbe, 0xc5, 0xcc, 0xd3, 0xda, 0xe1, 0xe8, 0xef, 0xf6,
    };
    const falcon_params *p = &FALCON_1024;
    size_t n = p->n;
    falcon_shake256_ctx ctx;
    falcon_rng rng = shake_rng(&ctx, seed, sizeof seed);

    for (int attempt = 0; attempt < 2; attempt++) {
        CHECK(falcon_sample_short_poly(f, p, &rng) == FALCON_OK, "sample f");
        CHECK(falcon_sample_short_poly(g, p, &rng) == FALCON_OK, "sample g");
    }
    CHECK(falcon_gram_schmidt_norm(f, g, n, p) <= 1.17 * sqrt((double)p->q), "Kandidat besteht gamma");
    falcon_poly_from_ints(bf, f, n);
    falcon_poly_from_ints(bg, g, n);
    CHECK(falcon_solve_ntru(bF, bG, bf, bg, n, p) == FALCON_OK, "solve_ntru bei schlechter Kondition");

    /* fG - gF = q, und F, G sind klein. */
    falcon_poly_mul(eF, bf, bG, n);
    falcon_poly_mul(eG, bg, bF, n);
    falcon_poly_sub(eF, eF, eG, n);
    falcon_big q;
    falcon_big_init(&q);
    falcon_big_set_i64(&q, p->q);
    int ok = falcon_big_cmp(&eF[0], &q) == 0;
    int32_t x;
    for (size_t i = 1; i < n; i++) {
        ok &= falcon_big_is_zero(&eF[i]);
    }
    for (size_t i = 0; i < n; i++) {
        ok &= falcon_big_to_i32(&bF[i], &x) & falcon_big_to_i32(&bG[i], &x);
    }
    CHECK(ok, "fG - gF = q, F und G klein");
    falcon_big_free(&q);
}

int main(void)
{
    bf = falcon_poly_new(CAP);
    bg = falcon_poly_new(CAP);
    bF = falcon_poly_new(CAP);
    bG = falcon_poly_new(CAP);
    eF = falcon_poly_new(CAP);
    eG = falcon_poly_new(CAP);

    test_recompute_g();
    test_small();
    test_big();
    test_dd_helpers();
    test_reduce_ill_conditioned();

    falcon_poly_free(bf, CAP);
    falcon_poly_free(bg, CAP);
    falcon_poly_free(bF, CAP);
    falcon_poly_free(bG, CAP);
    falcon_poly_free(eF, CAP);
    falcon_poly_free(eG, CAP);
    return test_summary("ntrugen");
}
