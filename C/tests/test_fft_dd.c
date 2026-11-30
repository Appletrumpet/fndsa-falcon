/* Tests für die FFT in double-double (fft.c, fft_dd_table.h), ohne Python-Vektoren.
 *
 * Tabelle: Beziehungen aus der Definition zeta(n, k) = exp(i(2k+1)π/n), nicht aus dem Skript.
 * FFT: gleiche Konvention wie falcon_fft; Produkte über die FFT exakt gegen Ganzzahlen. */
#include <math.h>

#include "dd.h"
#include "fft.h"
#include "fft_dd_table.h"
#include "fft_table.h"
#include "vectors.h"

static uint64_t rng_state = 0x243F6A8885A308D3u;

static uint64_t next_u64(void)
{
    rng_state ^= rng_state >> 12;
    rng_state ^= rng_state << 25;
    rng_state ^= rng_state >> 27;
    return rng_state * 0x2545F4914F6CDD1Du;
}

/* Gleichverteilt in (-2^bits, 2^bits). */
static int64_t random_int(unsigned bits)
{
    uint64_t r = next_u64();
    int64_t m = (int64_t)((r >> 1) & (((uint64_t)1 << bits) - 1));
    return (r & 1u) ? -m : m;
}

static falcon_dd_cplx zeta_dd(size_t h, size_t k)
{
    return FALCON_ZETAS_DD[h + k];
}

/* |a - b| <= 2^-bits in beiden Komponenten (Werte vom Betrag höchstens 1). */
static int close_abs(falcon_dd_cplx a, falcon_dd_cplx b, int bits)
{
    falcon_dd dr = falcon_dd_sub(a.re, b.re), di = falcon_dd_sub(a.im, b.im);
    double bound = ldexp(1.0, -bits);
    return fabs(dr.hi) <= bound && fabs(di.hi) <= bound;
}

static void test_table(void)
{
    falcon_dd_cplx i_unit = {{0.0, 0.0}, {1.0, 0.0}};
    CHECK(close_abs(zeta_dd(1, 0), i_unit, 105), "zeta(2, 0) = i");

    for (size_t h = 1; h < FALCON_MAX_N; h *= 2) {
        for (size_t k = 0; k < h; k++) {
            falcon_dd_cplx z = zeta_dd(h, k);
            /* |zeta|^2 = 1 */
            falcon_dd norm = falcon_ddc_mul(z, falcon_ddc_adj(z)).re;
            falcon_dd err = falcon_dd_sub(norm, falcon_dd_from_double(1.0));
            CHECK(fabs(err.hi) <= 0x1p-103, "|zeta(%zu, %zu)| = 1", 2 * h, k);
            CHECK(z.re.hi + z.re.lo == z.re.hi && z.im.hi + z.im.lo == z.im.hi,
                  "zeta(%zu, %zu) normalisiert", 2 * h, k);
            /* Gleiche Wurzel wie die double-Tabelle (Konvention). */
            falcon_cplx d = FALCON_ZETAS[h + k];
            CHECK(fabs(d.re - z.re.hi) <= 0x1p-44 && fabs(d.im - z.im.hi) <= 0x1p-44,
                  "zeta(%zu, %zu) wie FALCON_ZETAS", 2 * h, k);
            if (2 * h < FALCON_MAX_N) {
                /* zeta(4h, k)^2 = exp(i(2k+1)π/2h) = zeta(2h, k); für k + h: -zeta(2h, k). */
                falcon_dd_cplx a = zeta_dd(2 * h, k), b = zeta_dd(2 * h, k + h);
                falcon_dd_cplx minus = {falcon_dd_neg(z.re), falcon_dd_neg(z.im)};
                CHECK(close_abs(falcon_ddc_mul(a, a), z, 102), "zeta(%zu, %zu)^2", 4 * h, k);
                CHECK(close_abs(falcon_ddc_mul(b, b), minus, 102), "zeta(%zu, %zu)^2", 4 * h, k + h);
            }
        }
    }
}

/* Negazyklisches Produkt exakt; |a|, |b| < 2^40, n <= 1024: |c| < 2^90. */
static void exact_product(__int128 *c, const int64_t *a, const int64_t *b, size_t n)
{
    for (size_t k = 0; k < n; k++) {
        c[k] = 0;
    }
    for (size_t i = 0; i < n; i++) {
        for (size_t j = 0; j < n; j++) {
            __int128 p = (__int128)a[i] * b[j];
            if (i + j < n) {
                c[i + j] += p;
            } else {
                c[i + j - n] -= p;
            }
        }
    }
}

/* |got - want| < 1/4: Rundung auf die nächste ganze Zahl ergibt want. */
static int rounds_to(falcon_dd got, __int128 want)
{
    falcon_big g, w, quarter;
    int ok;

    falcon_big_init(&g);
    falcon_big_init(&w);
    falcon_big_init(&quarter);
    dd_to_big(&g, got);
    falcon_big_set_i128(&w, want);
    falcon_big_shl(&w, &w, TEST_EXACT_SCALE);
    falcon_big_sub(&g, &g, &w);
    g.neg = 0;
    falcon_big_set_i64(&quarter, 1);
    falcon_big_shl(&quarter, &quarter, TEST_EXACT_SCALE - 2);
    ok = falcon_big_cmp(&g, &quarter) < 0;
    falcon_big_free(&g);
    falcon_big_free(&w);
    falcon_big_free(&quarter);
    return ok;
}

static void test_fft(void)
{
    static int64_t a[FALCON_MAX_N], b[FALCON_MAX_N];
    static __int128 c[FALCON_MAX_N];
    static falcon_dd ad[FALCON_MAX_N], bd[FALCON_MAX_N], cd[FALCON_MAX_N];
    static falcon_dd_cplx ah[FALCON_MAX_N], bh[FALCON_MAX_N], ch[FALCON_MAX_N];
    static double small[FALCON_MAX_N];
    static falcon_cplx small_hat[FALCON_MAX_N];

    for (size_t n = 1; n <= FALCON_MAX_N; n *= 2) {
        /* Konvention: hi stimmt mit falcon_fft überein (kleine Werte, double genügt dort). */
        for (size_t i = 0; i < n; i++) {
            small[i] = (double)random_int(20);
            ad[i] = falcon_dd_from_double(small[i]);
        }
        CHECK(falcon_fft(small_hat, small, n) == FALCON_OK, "fft n = %zu", n);
        CHECK(falcon_fft_dd(ah, ad, n) == FALCON_OK, "fft_dd n = %zu", n);
        int same = 1;
        for (size_t i = 0; i < n; i++) {
            same &= fabs(ah[i].re.hi - small_hat[i].re) <= 0x1p-10;
            same &= fabs(ah[i].im.hi - small_hat[i].im) <= 0x1p-10;
        }
        CHECK(same, "fft_dd wie fft, n = %zu", n);

        /* Produkt über die FFT gleich dem exakten Produkt (bis 2^90, jenseits von double). */
        for (int rep = 0; rep < (n <= 64 ? 20 : 2); rep++) {
            for (size_t i = 0; i < n; i++) {
                a[i] = random_int(40);
                b[i] = random_int(40);
                ad[i] = falcon_dd_from_double((double)a[i]);
                bd[i] = falcon_dd_from_double((double)b[i]);
            }
            exact_product(c, a, b, n);
            (void)falcon_fft_dd(ah, ad, n);
            (void)falcon_fft_dd(bh, bd, n);
            for (size_t i = 0; i < n; i++) {
                ch[i] = falcon_ddc_mul(ah[i], bh[i]);
            }
            CHECK(falcon_ifft_dd(cd, ch, n) == FALCON_OK, "ifft_dd n = %zu", n);
            int exact = 1;
            for (size_t i = 0; i < n; i++) {
                exact &= rounds_to(cd[i], c[i]);
            }
            CHECK(exact, "Produkt über fft_dd exakt, n = %zu, Fall %d", n, rep);
        }

        /* Hin und zurück mit vollen double-double-Werten (|a| < 2^152): Fehler unter 2^(152 - 98). */
        for (size_t i = 0; i < n; i++) {
            double hi = (double)random_int(52) * 0x1p100;
            ad[i] = falcon_dd_two_sum(hi, (double)random_int(52) * 0x1p47);
        }
        (void)falcon_fft_dd(ah, ad, n);
        (void)falcon_ifft_dd(cd, ah, n);
        falcon_big got, want, bound;
        falcon_big_init(&got);
        falcon_big_init(&want);
        falcon_big_init(&bound);
        falcon_big_set_i64(&bound, 1);
        falcon_big_shl(&bound, &bound, TEST_EXACT_SCALE + 152 - 98);
        int back = 1;
        for (size_t i = 0; i < n; i++) {
            dd_to_big(&got, cd[i]);
            dd_to_big(&want, ad[i]);
            falcon_big_sub(&got, &got, &want);
            got.neg = 0;
            back &= falcon_big_cmp(&got, &bound) <= 0;
        }
        CHECK(back, "ifft_dd(fft_dd(a)) = a, n = %zu", n);
        falcon_big_free(&got);
        falcon_big_free(&want);
        falcon_big_free(&bound);
    }

    CHECK(falcon_fft_dd(ah, ad, 0) == FALCON_ERR_VALUE, "fft_dd n = 0");
    CHECK(falcon_fft_dd(ah, ad, 3) == FALCON_ERR_VALUE, "fft_dd n = 3");
    CHECK(falcon_fft_dd(ah, ad, 2048) == FALCON_ERR_VALUE, "fft_dd n = 2048");
    CHECK(falcon_ifft_dd(cd, ah, 6) == FALCON_ERR_VALUE, "ifft_dd n = 6");
}

int main(void)
{
    test_table();
    test_fft();
    return test_summary("fft_dd");
}
