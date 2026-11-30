/* Tests für ntrusolve.c (NTRUSolve mit konstanter Laufzeit) gegen ntrugen.c (variable Laufzeit). */
#include <math.h>

#include "fixint.h"
#include "fixpoly.h"
#include "modq.h"
#include "ntrugen.h"
#include "params.h"
#include "poly.h"
#include "ntrusolve.h"
#include "vectors.h"
#include "ref_poly.h"
#include "ref_ntrugen.h"

static uint64_t rng_state = 0x082EFA98EC4E6C89u;

static uint64_t next_u64(void)
{
    rng_state ^= rng_state >> 12;
    rng_state ^= rng_state << 25;
    rng_state ^= rng_state >> 27;
    return rng_state * 0x2545F4914F6CDD1Du;
}

/* Positive Zahl mit genau `bits` Bit in len Wörtern. */
static void random_positive(uint32_t *x, size_t len, size_t bits)
{
    for (size_t i = 0; i < len; i++) {
        uint32_t w = (uint32_t)next_u64();
        if (32 * i >= bits) {
            w = 0;
        } else if (32 * (i + 1) > bits) {
            w &= (uint32_t)(((uint64_t)1 << (bits - 32 * i)) - 1);
        }
        x[i] = w;
    }
    if (bits > 0) {
        x[(bits - 1) / 32] |= (uint32_t)1 << ((bits - 1) % 32);
    }
}

#define MAXL 230

/* Ein Fall: Ergebnis gegen Euklid. bits = Schranke der Eingaben für die Iterationszahl. */
static void check_xgcd(const uint32_t *a, const uint32_t *b, size_t len, uint32_t bits, const char *what, int i)
{
    static uint32_t u[MAXL], v[MAXL];
    falcon_big ba, bb, d, eu, ev, gu, gv, one;
    falcon_big *all[] = {&ba, &bb, &d, &eu, &ev, &gu, &gv, &one};
    for (size_t k = 0; k < sizeof all / sizeof all[0]; k++) {
        falcon_big_init(all[k]);
    }
    fi_to_big(&ba, a, len);
    fi_to_big(&bb, b, len);
    falcon_xgcd(&d, &eu, &ev, &ba, &bb);
    falcon_big_set_i64(&one, 1);
    int coprime = falcon_big_cmp(&d, &one) == 0;

    uint32_t ok = falcon_ct_xgcd(u, v, a, b, len, bits);
    CHECK(ok == (uint32_t)coprime, "%s %d: ggT = 1? %u statt %d", what, i, ok, coprime);
    if (coprime) {
        fi_to_big(&gu, u, len);
        fi_to_big(&gv, v, len);
        CHECK(falcon_big_cmp(&gu, &eu) == 0 && falcon_big_cmp(&gv, &ev) == 0, "%s %d: (u, v) wie Euklid", what, i);
    }
    for (size_t k = 0; k < sizeof all / sizeof all[0]; k++) {
        falcon_big_free(all[k]);
    }
}

static void test_xgcd(void)
{
    static uint32_t a[MAXL], b[MAXL];

    /* Kleine Werte vollständig, darunter 1, 2, gleiche Werte und gemeinsame Teiler. */
    for (uint32_t x = 1; x <= 40; x++) {
        for (uint32_t y = 1; y <= 40; y++) {
            falcon_fi_from_i32(a, 2, (int32_t)x);
            falcon_fi_from_i32(b, 2, (int32_t)y);
            check_xgcd(a, b, 2, 8, "klein", (int)(x * 100 + y));
        }
    }

    /* Zufällige Längen; teils gerade, teils mit gemeinsamem Faktor 3. */
    for (int i = 0; i < 3000; i++) {
        size_t len = 1 + (size_t)(next_u64() % 8);
        size_t abits = 1 + (size_t)(next_u64() % (32 * len - 2));
        size_t bbits = 1 + (size_t)(next_u64() % (32 * len - 2));
        random_positive(a, len, abits);
        random_positive(b, len, bbits);
        if (i % 5 == 0) {
            a[0] &= ~1u; /* a gerade */
        }
        if (i % 11 == 0) {
            uint32_t three[8] = {3}, t[16];
            falcon_fi_resize(three, len, three, 1);
            random_positive(a, len, abits > 3 ? abits - 3 : 1);
            falcon_fi_mul_signed(t, a, len, three, len);
            falcon_fi_resize(a, len, t, 2 * len);
            random_positive(b, len, bbits > 3 ? bbits - 3 : 1);
            falcon_fi_mul_signed(t, b, len, three, len);
            falcon_fi_resize(b, len, t, 2 * len);
        }
        check_xgcd(a, b, len, (uint32_t)(32 * len - 2), "zufällig", i);
    }

    /* Mittlere Grössen; b gerade (dann muss a ungerade sein), a deutlich grösser oder kleiner als b. */
    for (int i = 0; i < 600; i++) {
        size_t len = 9 + (size_t)(next_u64() % 60);
        size_t abits = 1 + (size_t)(next_u64() % (32 * len - 2));
        size_t bbits = 1 + (size_t)(next_u64() % (32 * len - 2));
        if (i % 4 == 0) {
            bbits = abits / 3 + 1;
        }
        random_positive(a, len, abits);
        random_positive(b, len, bbits);
        if (i % 3 == 0) {
            b[0] &= ~1u;
            a[0] |= 1u;
        }
        check_xgcd(a, b, len, (uint32_t)(32 * len - 2), "mittel", i);
    }

    /* Grösse wie unten in NTRUSolve für Falcon-1024 (rund 6400 Bit, Breite für 7190 Bit). */
    for (int i = 0; i < 6; i++) {
        size_t len = 226;
        random_positive(a, len, 6300 + (size_t)(next_u64() % 100));
        random_positive(b, len, 6300 + (size_t)(next_u64() % 100));
        if (i % 2) {
            b[0] &= ~1u; /* b gerade */
            a[0] |= 1u;
        }
        check_xgcd(a, b, len, 7190, "gross", i);
    }
}

/* scaled_dd und round_dd: bitgleich mit den Fassungen in ntrugen.c (falcon_big). */
static void test_scaled_round(void)
{
    static uint32_t c[MAXL], k[MAXL];
    falcon_big bc, bk, want;
    falcon_big_init(&bc);
    falcon_big_init(&bk);
    falcon_big_init(&want);

    for (int i = 0; i < 20000; i++) {
        size_t len = 1 + (size_t)(next_u64() % 40);
        size_t bits = (size_t)(next_u64() % (32 * len - 1));
        random_positive(c, len, bits);
        if (next_u64() & 1u) {
            falcon_fi_neg(c, c, len);
        }
        fi_to_big(&bc, c, len);
        /* Skalierung so, dass der Wert um 2^e liegt, e von -1150 bis 900: auch der Bereich, in dem
         * hi oder lo zu 0 werden. */
        int e = (int)(next_u64() % 2050) - 1150;
        uint32_t scale = (uint32_t)((int)bits - e > 0 ? (int)bits - e : 0);
        falcon_dd want_x = falcon_scaled_dd(&bc, scale);
        falcon_dd got_x = falcon_ct_scaled_dd(c, len, scale);
        CHECK(memcmp(&got_x, &want_x, sizeof got_x) == 0, "ct_scaled_dd Fall %d (%zu Bit, scale %u)", i, bits, scale);
    }

    for (int i = 0; i < 20000; i++) {
        /* Zufälliges normalisiertes x, teils subnormal oder 0, teils mit lo nahe ulp(hi) / 2. */
        double hi = ldexp((double)(next_u64() >> 11), (int)(next_u64() % 400) - 260);
        if (i % 50 == 0) {
            hi = ldexp((double)(next_u64() >> 12), -1074); /* subnormal */
        }
        if (i % 97 == 0) {
            hi = 0.0;
        }
        double lo = ldexp((double)(int64_t)(next_u64() >> 11) - 0x1p52, -(int)(next_u64() % 150) - 54);
        falcon_dd x = falcon_dd_two_sum((next_u64() & 1u) ? -hi : hi, hi == 0.0 ? 0.0 : lo * fabs(hi));
        int32_t exp = (int32_t)(next_u64() % 700) - 350;
        size_t klen = 1 + (size_t)(next_u64() % 12);

        falcon_round_dd(&want, x, exp);
        uint32_t fits = falcon_ct_round_dd(k, klen, x, exp);
        /* Passt das Ergebnis mit Vorzeichen in klen Wörter, muss fits gelten; ist fits gesetzt, muss
         * das Ergebnis stimmen. Knapp an der Grenze darf fits fehlen (Schranke über den Exponenten). */
        size_t bl = falcon_big_bit_length(&want);
        if (bl + 2 <= 32 * klen) {
            CHECK(fits == 1, "ct_round_dd Fall %d: passt (%zu Bit in %zu Wörtern)", i, bl, klen);
        }
        if (bl > 32 * klen - 1) {
            CHECK(fits == 0, "ct_round_dd Fall %d: passt nicht (%zu Bit in %zu Wörtern)", i, bl, klen);
        }
        if (fits) {
            fi_to_big(&bk, k, klen);
            CHECK(falcon_big_cmp(&bk, &want) == 0, "ct_round_dd Fall %d (exp %d)", i, exp);
        }
    }

    /* Gezielt an den Grenzen der Rundung: hi 2^exp = n + 1/2 genau, das Vorzeichen eines kleinen lo
     * entscheidet (lo auch weit unter 2^-64 nach dem Komma); subnormale hi mit grossem exp. */
    for (int i = 0; i < 20000; i++) {
        int32_t exp = (int32_t)(next_u64() % 200) - 100;
        int64_t n = (int64_t)(next_u64() >> 14) - ((int64_t)1 << 49);
        double hi = ldexp((double)n + 0.5, -exp);
        double lo = ldexp(1.0, -(int)(next_u64() % 400) - 54) * fabs(hi);
        if (i % 3 == 0) {
            lo = 0.0;
        }
        if (next_u64() & 1u) {
            lo = -lo;
        }
        if (i % 7 == 0) {
            hi = ldexp((double)(next_u64() >> 12), -1074); /* subnormal, 2^exp hebt es über 1/2 */
            lo = 0.0;
            exp = 1074 - (int32_t)(next_u64() % 60);
        }
        falcon_dd x = falcon_dd_two_sum(hi, lo);
        size_t klen = 3;
        falcon_round_dd(&want, x, exp);
        uint32_t fits = falcon_ct_round_dd(k, klen, x, exp);
        fi_to_big(&bk, k, klen);
        CHECK(fits == 1 && falcon_big_cmp(&bk, &want) == 0, "ct_round_dd Grenze Fall %d (exp %d)", i, exp);
    }

    /* Feste Fälle wie in test_ntrugen: Hälften und Fälle, in denen lo entscheidet. */
    struct {
        double hi, lo;
        int32_t exp;
    } fixed[] = {
        {0.5, 0.0, 0},       {-0.5, 0.0, 0},        {2.5, 0.0, 0},   {-2.5, 0.0, 0},     {1.0, 0x1p-60, -1},
        {1.0, -0x1p-60, -1}, {-1.0, 0x1p-60, -1},   {0.0, 0.0, 50},  {0x1p53, 1.0, 0},   {0x1p53, 0.5, 0},
        {0x1p53, -0.5, 0},   {1.5, 0.0, 10},        {0x1.8p-3, 0x1p-70, 2}, {1.0, -0x1p-200, -1},
        {1.0, 0x1p-300, -1}, {0x1p-1074, 0.0, 1073}, {0x1p-1074, 0.0, 1074},
    };
    for (size_t i = 0; i < sizeof fixed / sizeof fixed[0]; i++) {
        falcon_dd x = {fixed[i].hi, fixed[i].lo};
        falcon_round_dd(&want, x, fixed[i].exp);
        uint32_t fits = falcon_ct_round_dd(k, 4, x, fixed[i].exp);
        fi_to_big(&bk, k, 4);
        CHECK(fits == 1 && falcon_big_cmp(&bk, &want) == 0, "ct_round_dd fester Fall %zu", i);
    }

    falcon_big_free(&bc);
    falcon_big_free(&bk);
    falcon_big_free(&want);
}

/* Reduce mit fester Rundenzahl gegen falcon_reduce: gleiche F, G, wenn falcon_reduce konvergiert und
 * die Runden reichen. */
static void test_reduce(void)
{
    enum { M = 64, FL = 17, WL = 42, KL = 22 };
    static uint32_t f[M * FL], g[M * FL], F[M * WL], G[M * WL], F0[M * WL], G0[M * WL], tmp[M * (WL + KL)];
    /* K hat KL Wörter je Koeffizient, R hat WL. */
    falcon_big *bf = falcon_poly_new(M), *bg = falcon_poly_new(M), *bF = falcon_poly_new(M), *bG = falcon_poly_new(M);
    falcon_big got;
    falcon_big_init(&got);

    int skipped = 0, fast_failed = 0;
    for (int i = 0; i < 60; i++) {
        size_t m = (size_t)1 << (1 + next_u64() % 6); /* 2 bis 64 */
        size_t fbits = 4 + (size_t)(next_u64() % 80), Fbits = fbits + 20 + (size_t)(next_u64() % 560);
        if (i % 3 == 0) {
            /* f, g über 350 Bit (Skalierung von f, g), dafür kleines m. */
            m = (size_t)1 << (1 + next_u64() % 3);
            fbits = 340 + (size_t)(next_u64() % 160);
            Fbits = fbits + 20 + (size_t)(next_u64() % 560);
        }
        size_t gbits = fbits - (size_t)(next_u64() % (fbits / 2)); /* g teils kürzer als f */
        /* Wie in NTRUSolve: (F, G) = K (f, g) + (R, S) mit grossem K und kleinem R, S, f, g; Koeffizienten
         * gleicher Länge mit zufälligem Vorzeichen. (Zufällige F, G ohne diese Beziehung lassen sich nicht
         * verkleinern: Dann ist mu fast 0, sein Rundungsfehler aber gross, und falcon_reduce steht still.) */
        static uint32_t K[M * WL], R[M * WL];
        for (size_t j = 0; j < m; j++) {
            uint32_t *small[] = {f + j * FL, g + j * FL};
            size_t small_bits[] = {fbits, gbits};
            if (i % 2) {
                small_bits[0] = gbits; /* abwechselnd f oder g kürzer */
                small_bits[1] = fbits;
            }
            for (size_t t = 0; t < 2; t++) {
                random_positive(small[t], FL, small_bits[t]);
                if (next_u64() & 1u) {
                    falcon_fi_neg(small[t], small[t], FL);
                }
            }
            random_positive(K + j * KL, KL, Fbits - fbits);
            if (next_u64() & 1u) {
                falcon_fi_neg(K + j * KL, K + j * KL, KL);
            }
        }
        uint32_t *targets[] = {F0, G0};
        const uint32_t *base[] = {f, g};
        for (size_t t = 0; t < 2; t++) {
            falcon_fp_mul(targets[t], WL, K, KL, base[t], FL, m);
            for (size_t j = 0; j < m; j++) {
                random_positive(R + j * WL, WL, fbits + 3);
                if (next_u64() & 1u) {
                    falcon_fi_neg(R + j * WL, R + j * WL, WL);
                }
            }
            falcon_fp_sub(targets[t], targets[t], R, WL, m);
        }
        for (size_t j = 0; j < m; j++) {
            fi_to_big(&bf[j], f + j * FL, FL);
            fi_to_big(&bg[j], g + j * FL, FL);
            fi_to_big(&bF[j], F0 + j * WL, WL);
            fi_to_big(&bG[j], G0 + j * WL, WL);
        }
        int rc = falcon_reduce(bf, bg, bF, bG, m);
        if (rc != FALCON_OK) {
            skipped++;
            continue; /* Referenz scheitert (Stillstand): kein Vergleich */
        }
        memcpy(F, F0, sizeof F);
        memcpy(G, G0, sizeof G);
        uint32_t ok = falcon_ct_reduce(f, g, FL, F, G, WL, 32 * KL - 1, 0, m, 40, tmp);
        CHECK(ok == 1, "ct_reduce Fall %d (m = %zu): konvergiert", i, m);
        int same = 1;
        for (size_t j = 0; j < m; j++) {
            fi_to_big(&got, F + j * WL, WL);
            same &= falcon_big_cmp(&got, &bF[j]) == 0;
            fi_to_big(&got, G + j * WL, WL);
            same &= falcon_big_cmp(&got, &bG[j]) == 0;
        }
        CHECK(same, "ct_reduce Fall %d (m = %zu): F, G wie falcon_reduce", i, m);

        /* k-Breite je Runde um 40 Bit kleiner (Fortschritt hier rund 100 Bit je Runde): gleiches Ergebnis.
         * Bei zu schnell sinkender Breite darf Reduce scheitern, aber nie mit ok = 1 ein falsches Ergebnis
         * liefern. */
        static uint32_t F2[M * WL], G2[M * WL];
        memcpy(F2, F0, sizeof F2);
        memcpy(G2, G0, sizeof G2);
        ok = falcon_ct_reduce(f, g, FL, F2, G2, WL, 32 * KL - 1, 40, m, 40, tmp);
        CHECK(ok == 1 && memcmp(F2, F, sizeof F2) == 0 && memcmp(G2, G, sizeof G2) == 0,
              "ct_reduce Fall %d: mit kleiner werdender k-Breite gleich", i);
        static const uint32_t too_fast[] = {300, 600, 2000};
        for (size_t t = 0; t < 3; t++) {
            memcpy(F2, F0, sizeof F2);
            memcpy(G2, G0, sizeof G2);
            ok = falcon_ct_reduce(f, g, FL, F2, G2, WL, 32 * KL - 1, too_fast[t], m, 40, tmp);
            CHECK(!ok || (memcmp(F2, F, sizeof F2) == 0 && memcmp(G2, G, sizeof G2) == 0),
                  "ct_reduce Fall %d: k-Breite um %u je Runde, ok, aber falsch", i, too_fast[t]);
            fast_failed += !ok;
        }

        /* Bereits reduziert: 0 Runden genügen; nicht reduziert: 0 Runden genügen nicht. */
        CHECK(falcon_ct_reduce(f, g, FL, F, G, WL, 32 * KL - 1, 0, m, 0, tmp) == 1, "ct_reduce Fall %d: reduziert", i);
        memcpy(F, F0, sizeof F);
        memcpy(G, G0, sizeof G);
        CHECK(falcon_ct_reduce(f, g, FL, F, G, WL, 32 * KL - 1, 0, m, 0, tmp) == 0, "ct_reduce Fall %d: 0 Runden", i);
    }

    CHECK(skipped <= 3, "ct_reduce: %d von 60 Fällen ohne Vergleich", skipped);
    CHECK(fast_failed > 0, "ct_reduce: zu schnell sinkende k-Breite fällt nie auf");

    /* k passt nicht in KL Wörter: Ergebnis 0. */
    for (size_t j = 0; j < 4; j++) {
        falcon_fi_from_i32(f + j * FL, FL, j == 0 ? 1 : 0);
        falcon_fi_from_i32(g + j * FL, FL, 0);
        random_positive(F + j * WL, WL, 32 * WL - 2);
        falcon_fi_from_i32(G + j * WL, WL, 0);
    }
    CHECK(falcon_ct_reduce(f, g, FL, F, G, WL, 63, 0, 4, 5, tmp) == 0, "ct_reduce: k zu gross");

    falcon_big_free(&got);
    falcon_poly_free(bf, M);
    falcon_poly_free(bg, M);
    falcon_poly_free(bF, M);
    falcon_poly_free(bG, M);
}

static int32_t f32[FALCON_MAX_N], g32[FALCON_MAX_N], F32[FALCON_MAX_N], G32[FALCON_MAX_N];

/* Schranke für ‖f‖², ‖g‖² (öffentlich in den Tests). */
static uint64_t norm_bound(const int32_t *f, const int32_t *g, size_t n)
{
    uint64_t a = falcon_norm_sq(f, n), b = falcon_norm_sq(g, n);
    uint64_t m = a > b ? a : b;
    return m > 0 ? m : 1;
}

/* CT-NTRUSolve gegen falcon_solve_ntru für ein (f, g). */
static void compare_solve(size_t n, int32_t q, uint64_t bound, const char *what, int i)
{
    falcon_big *bf = falcon_poly_new(n), *bg = falcon_poly_new(n), *bF = falcon_poly_new(n), *bG = falcon_poly_new(n);
    falcon_params p = FALCON_512;
    p.n = n;
    p.q = q;
    falcon_poly_from_ints(bf, f32, n);
    falcon_poly_from_ints(bg, g32, n);
    int rc = falcon_solve_ntru(bF, bG, bf, bg, n, &p);
    int32_t wF = 0, wG = 0;
    int fits = 1;
    for (size_t j = 0; j < n && rc == FALCON_OK; j++) {
        fits &= falcon_big_to_i32(&bF[j], &wF) & falcon_big_to_i32(&bG[j], &wG);
    }
    uint32_t ok = falcon_ct_solve_ntru(F32, G32, f32, g32, n, q, bound);
    CHECK(ok == (uint32_t)(rc == FALCON_OK && fits), "%s %d (n = %zu): gelöst? %u statt %d", what, i, n, ok,
          rc == FALCON_OK && fits);
    if (ok && rc == FALCON_OK) {
        int same = 1;
        for (size_t j = 0; j < n; j++) {
            (void)falcon_big_to_i32(&bF[j], &wF);
            (void)falcon_big_to_i32(&bG[j], &wG);
            same &= F32[j] == wF && G32[j] == wG;
        }
        CHECK(same, "%s %d (n = %zu): F, G wie falcon_solve_ntru", what, i, n);
    }
    falcon_poly_free(bf, n);
    falcon_poly_free(bg, n);
    falcon_poly_free(bF, n);
    falcon_poly_free(bG, n);
}

static void test_solve(void)
{
    /* Python-Vektoren (auch n = 1, ohne Lösung und mit grossen f, g). */
    /* Fälle mit Werten über int32_t (keygen erzeugt sie nie) werden übersprungen. */
    vec_file v;
    falcon_big *bf = falcon_poly_new(FALCON_MAX_N), *bg = falcon_poly_new(FALCON_MAX_N);
    int compared = 0;
    vec_open(&v, "ntrugen.solve_ntru");
    while (vec_next(&v)) {
        size_t n = vec_big_list(&v, "f", bf, FALCON_MAX_N);
        vec_big_list(&v, "g", bg, FALCON_MAX_N);
        int small = 1;
        for (size_t j = 0; j < n; j++) {
            small &= falcon_big_to_i32(&bf[j], &f32[j]) & falcon_big_to_i32(&bg[j], &g32[j]);
        }
        if (!small) {
            continue;
        }
        falcon_params p = vec_params(&v);
        compare_solve(n, p.q, norm_bound(f32, g32, n), "Vektor", (int)v.index);
        compared++;
    }
    vec_close(&v);
    falcon_poly_free(bf, FALCON_MAX_N);
    falcon_poly_free(bg, FALCON_MAX_N);
    CHECK(compared >= 40, "solve_ntru: nur %d Python-Vektoren verglichen", compared);

    /* Kandidaten wie in keygen (bestehen Invertierbarkeit und gamma), Schranke wie in keygen. */
    struct {
        size_t n;
        int count;
    } sizes[] = {{64, 4}, {256, 2}, {512, 2}, {1024, 1}};
    for (size_t s = 0; s < sizeof sizes / sizeof sizes[0]; s++) {
        falcon_params p = sizes[s].n == 1024 ? FALCON_1024 : FALCON_512;
        p.n = sizes[s].n;
        uint8_t seed[8] = {'c', 't', 's', 'o', 'l', 'v', 'e', (uint8_t)s};
        falcon_shake256_ctx ctx;
        falcon_rng rng = shake_rng(&ctx, seed, sizeof seed);
        for (int found = 0; found < sizes[s].count;) {
            CHECK(falcon_sample_short_poly(f32, &p, &rng) == FALCON_OK, "sample");
            CHECK(falcon_sample_short_poly(g32, &p, &rng) == FALCON_OK, "sample");
            if (falcon_is_invertible_mod_q(f32, p.n) != 1
                || !(falcon_gram_schmidt_norm(f32, g32, p.n, &p) <= 1.17 * sqrt((double)p.q))) {
                continue;
            }
            compare_solve(p.n, p.q, FALCON_KEYGEN_NORM_BOUND, "Kandidat", found);
            found++;
        }
    }

    /* Falcon-1024, schlecht konditioniert (Regressionstest in test_ntrugen): zweiter Kandidat. */
    static const uint8_t seed[48] = {
        0x8e, 0x03, 0x00, 0x00, 0xc9, 0xd0, 0xd7, 0xde, 0xe5, 0xec, 0xf3, 0xfa, 0x01, 0x08, 0x0f, 0x16,
        0x1d, 0x24, 0x2b, 0x32, 0x39, 0x40, 0x47, 0x4e, 0x55, 0x5c, 0x63, 0x6a, 0x71, 0x78, 0x7f, 0x86,
        0x8d, 0x94, 0x9b, 0xa2, 0xa9, 0xb0, 0xb7, 0xbe, 0xc5, 0xcc, 0xd3, 0xda, 0xe1, 0xe8, 0xef, 0xf6,
    };
    falcon_shake256_ctx ctx;
    falcon_rng rng = shake_rng(&ctx, seed, sizeof seed);
    for (int attempt = 0; attempt < 2; attempt++) {
        (void)falcon_sample_short_poly(f32, &FALCON_1024, &rng);
        (void)falcon_sample_short_poly(g32, &FALCON_1024, &rng);
    }
    compare_solve(1024, FALCON_1024.q, FALCON_KEYGEN_NORM_BOUND, "schlecht konditioniert", 0);
}

int main(void)
{
    test_xgcd();
    test_solve();
    test_reduce();
    test_scaled_round();
    return test_summary("ntrusolve");
}
