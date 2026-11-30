#include "ntrugen.h"

#include <math.h>

#include "cplx.h"
#include "fft.h"
#include "modq.h"
#include "ntrusolve.h"
#include "poly.h" /* falcon_norm_sq */

#define MAX_ATTEMPTS 5000

int falcon_generate_ntru_keys(int32_t *f, int32_t *g, int32_t *F, int32_t *G, const falcon_params *p,
                              const falcon_rng *rng)
{
    double gs_bound = 1.17 * sqrt((double)p->q);
    size_t n = p->n;
    int result = FALCON_ERR_KEYGEN;

    /* Konstante Laufzeit (Z2): Jede Prüfung ergibt ein geheimes Bit; nur „Kandidat verwerfen ja/nein“
     * wird freigegeben, der verworfene Kandidat wird nie verwendet. NTRUSolve über ntrusolve.c. */
    for (int attempt = 0; attempt < MAX_ATTEMPTS; attempt++) {
        if (falcon_sample_short_poly(f, p, rng) != FALCON_OK
            || falcon_sample_short_poly(g, p, rng) != FALCON_OK) {
            result = FALCON_ERR_VALUE;
            break;
        }
        /* gamma <= Schranke sichert auch ‖f‖² + ‖g‖² <= 1,17² q, die Schranke von ntrusolve. */
        uint64_t good = (uint64_t)(falcon_is_invertible_mod_q(f, n) == 1);
        good &= falcon_ct_le_double(falcon_gram_schmidt_norm(f, g, n, p), gs_bound);
        FALCON_DECLASSIFY(&good, sizeof good);
        if (!good) {
            continue;
        }
        uint32_t solved = falcon_ct_solve_ntru(F, G, f, g, n, p->q, FALCON_KEYGEN_NORM_BOUND);
        FALCON_DECLASSIFY(&solved, sizeof solved);
        if (!solved) {
            continue; /* auch: F, G passen nicht in int32_t (in Python unbeschränkt) */
        }
        result = FALCON_OK;
        break;
    }
    return result;
}

int falcon_sample_short_poly(int32_t *a, const falcon_params *p, const falcon_rng *rng)
{
    size_t m = 4096 / p->n;
    double sigma_star = 1.17 * sqrt((double)p->q / 8192.0);

    for (size_t i = 0; i < p->n; i++) {
        int32_t s = 0;
        for (size_t j = 0; j < m; j++) {
            int32_t z;
            int rc = falcon_sample_integer_gaussian(&z, 0.0, sigma_star, p, rng);
            if (rc != FALCON_OK) {
                return rc;
            }
            s += z;
        }
        a[i] = s;
    }
    return FALCON_OK;
}

double falcon_gram_schmidt_norm(const int32_t *f, const int32_t *g, size_t n, const falcon_params *p)
{
    double values[FALCON_MAX_N];
    falcon_cplx fh[FALCON_MAX_N], gh[FALCON_MAX_N];
    /* __builtin_sqrt wie in tree.c: sonst ruft gcc mit -O0 die libm, die wegen errno auf dem Wert
     * verzweigt (Z2). Ergebnis gleich. */
    double first = __builtin_sqrt((double)(falcon_norm_sq(f, n) + falcon_norm_sq(g, n)));
    double q2 = (double)((int64_t)p->q * p->q);

    falcon_ints_to_doubles(values, f, n);
    (void)falcon_fft(fh, values, n);
    falcon_ints_to_doubles(values, g, n);
    (void)falcon_fft(gh, values, n);

    /* Ohne Verzweigung (Z2): alle Terme rechnen; ist ein Nenner 0, wird der Term 0 und das Ergebnis
     * unendlich. Ohne Nenner 0 dieselbe Summe in derselben Reihenfolge, also bitgleich. */
    double total = 0.0;
    uint64_t zero = 0;
    for (size_t k = 0; k < n; k++) {
        double den = (fh[k].re * fh[k].re + fh[k].im * fh[k].im)
                     + (gh[k].re * gh[k].re + gh[k].im * gh[k].im);
        uint64_t z = falcon_ct_mask(1 - falcon_ct_lt_double(0.0, den));
        double term = q2 / falcon_ct_select_double(z, 1.0, den);
        total += falcon_ct_select_double(z, 0.0, term);
        zero |= z;
    }
    falcon_secure_zero(values, sizeof values); /* Z5 */
    falcon_secure_zero(fh, sizeof fh);
    falcon_secure_zero(gh, sizeof gh);
    double second = __builtin_sqrt(total / (double)n);
    double larger = falcon_ct_select_double(falcon_ct_mask(falcon_ct_lt_double(first, second)), second, first);
    return falcon_ct_select_double(zero, HUGE_VAL, larger);
}

int falcon_recompute_G(int32_t *G, const int32_t *f, const int32_t *g, const int32_t *F, size_t n)
{
    int32_t gF[FALCON_MAX_N];
    int32_t G_mod[FALCON_MAX_N];

    int rc = FALCON_ERR_VALUE;
    if (falcon_mul_mod_q(gF, g, F, n) == FALCON_OK && falcon_div_mod_q(G_mod, gF, f, n) == FALCON_OK) {
        falcon_center_mod_q(G, G_mod, n);
        rc = FALCON_OK;
    }
    falcon_secure_zero(gF, sizeof gF); /* Z5 */
    falcon_secure_zero(G_mod, sizeof G_mod);
    return rc;
}
