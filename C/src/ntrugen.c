#include "ntrugen.h"

#include <math.h>

#include "cplx.h"
#include "fft.h"
#include "modq.h"
#include "ntrusolve.h"
#include "poly.h"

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

/* fG - gF == q? */
static int check_ntru(const falcon_big *f, const falcon_big *g, const falcon_big *F, const falcon_big *G,
                      size_t n, int32_t q)
{
    falcon_big *fG = falcon_poly_new(n), *gF = falcon_poly_new(n), *lhs = falcon_poly_new(n);
    falcon_big q_big;
    int ok = 1;

    falcon_big_init(&q_big);
    falcon_big_set_i64(&q_big, q);
    falcon_poly_mul(fG, f, G, n);
    falcon_poly_mul(gF, g, F, n);
    falcon_poly_sub(lhs, fG, gF, n);
    if (falcon_big_cmp(&lhs[0], &q_big) != 0) {
        ok = 0;
    }
    for (size_t i = 1; i < n; i++) {
        if (!falcon_big_is_zero(&lhs[i])) {
            ok = 0;
        }
    }
    falcon_big_free(&q_big);
    falcon_poly_free(fG, n);
    falcon_poly_free(gF, n);
    falcon_poly_free(lhs, n);
    return ok;
}

int falcon_solve_ntru(falcon_big *F, falcon_big *G, const falcon_big *f, const falcon_big *g,
                      size_t n, const falcon_params *p)
{
    if (n == 0 || (n & (n - 1)) != 0) {
        return FALCON_ERR_NONE;
    }

    if (n == 1) {
        falcon_big d, u, v, q, one;
        int rc = FALCON_OK;

        falcon_big_init(&d);
        falcon_big_init(&u);
        falcon_big_init(&v);
        falcon_big_init(&q);
        falcon_big_init(&one);
        falcon_big_set_i64(&one, 1);
        falcon_big_set_i64(&q, p->q);
        falcon_xgcd(&d, &u, &v, &f[0], &g[0]);
        if (falcon_big_cmp(&d, &one) != 0) {
            rc = FALCON_ERR_NONE;
        } else {
            falcon_big_mul(&F[0], &v, &q);
            falcon_big_mul(&G[0], &u, &q);
            if (!check_ntru(f, g, F, G, 1, p->q)) {
                rc = FALCON_ERR_NONE;
            }
        }
        falcon_big_free(&d);
        falcon_big_free(&u);
        falcon_big_free(&v);
        falcon_big_free(&q);
        falcon_big_free(&one);
        return rc;
    }

    size_t h = n / 2;
    falcon_big *fn = falcon_poly_new(h), *gn = falcon_poly_new(h);
    falcon_big *Fp = falcon_poly_new(h), *Gp = falcon_poly_new(h);
    falcon_big *lifted = falcon_poly_new(n), *conj = falcon_poly_new(n);
    int rc;

    (void)falcon_field_norm(fn, f, n);
    (void)falcon_field_norm(gn, g, n);
    rc = falcon_solve_ntru(Fp, Gp, fn, gn, h, p);
    if (rc == FALCON_OK) {
        falcon_poly_lift(lifted, Fp, h);
        falcon_poly_galois_conjugate(conj, g, n);
        falcon_poly_mul(F, lifted, conj, n);
        falcon_poly_lift(lifted, Gp, h);
        falcon_poly_galois_conjugate(conj, f, n);
        falcon_poly_mul(G, lifted, conj, n);
        if (falcon_reduce(f, g, F, G, n) != FALCON_OK || !check_ntru(f, g, F, G, n, p->q)) {
            rc = FALCON_ERR_NONE;
        }
    }
    falcon_poly_free(fn, h);
    falcon_poly_free(gn, h);
    falcon_poly_free(Fp, h);
    falcon_poly_free(Gp, h);
    falcon_poly_free(lifted, n);
    falcon_poly_free(conj, n);
    return rc;
}

int falcon_field_norm(falcon_big *out, const falcon_big *a, size_t n)
{
    if (n < 2 || (n & 1) != 0) {
        return FALCON_ERR_VALUE;
    }
    size_t m = n / 2;
    falcon_big *a0 = falcon_poly_new(m), *a1 = falcon_poly_new(m);
    falcon_big *s0 = falcon_poly_new(m), *s1 = falcon_poly_new(m);

    (void)falcon_poly_split(a0, a1, a, n);
    falcon_poly_mul(s0, a0, a0, m);
    falcon_poly_mul(s1, a1, a1, m);

    /* x * s1 in Z[x]/(x^m + 1): -s1[m-1] + s1[0] x + ... */
    falcon_big_add(&out[0], &s0[0], &s1[m - 1]);
    for (size_t i = 1; i < m; i++) {
        falcon_big_sub(&out[i], &s0[i], &s1[i - 1]);
    }
    falcon_poly_free(a0, m);
    falcon_poly_free(a1, m);
    falcon_poly_free(s0, m);
    falcon_poly_free(s1, m);
    return FALCON_OK;
}

void falcon_xgcd(falcon_big *d, falcon_big *u, falcon_big *v, const falcon_big *a, const falcon_big *b)
{
    falcon_big old_r, r, old_s, s, old_t, t, q, rem, product, tmp;
    falcon_big *all[] = {&old_r, &r, &old_s, &s, &old_t, &t, &q, &rem, &product, &tmp};

    for (size_t i = 0; i < sizeof all / sizeof all[0]; i++) {
        falcon_big_init(all[i]);
    }
    if (falcon_big_is_zero(a) && falcon_big_is_zero(b)) {
        falcon_big_set_i64(d, 0);
        falcon_big_set_i64(u, 0);
        falcon_big_set_i64(v, 0);
    } else {
        falcon_big_copy(&old_r, a);
        old_r.neg = 0;
        falcon_big_copy(&r, b);
        r.neg = 0;
        falcon_big_set_i64(&old_s, 1);
        falcon_big_set_i64(&s, 0);
        falcon_big_set_i64(&old_t, 0);
        falcon_big_set_i64(&t, 1);

        while (!falcon_big_is_zero(&r)) {
            falcon_big_divmod_abs(&q, &rem, &old_r, &r);

            falcon_big_copy(&old_r, &r);
            falcon_big_copy(&r, &rem);

            falcon_big_mul(&product, &q, &s);
            falcon_big_sub(&tmp, &old_s, &product);
            falcon_big_copy(&old_s, &s);
            falcon_big_copy(&s, &tmp);

            falcon_big_mul(&product, &q, &t);
            falcon_big_sub(&tmp, &old_t, &product);
            falcon_big_copy(&old_t, &t);
            falcon_big_copy(&t, &tmp);
        }

        falcon_big_copy(d, &old_r);
        /* u = x * sa, v = -y * sb */
        if (a->neg) {
            falcon_big_neg(u, &old_s);
        } else {
            falcon_big_copy(u, &old_s);
        }
        if (b->neg) {
            falcon_big_copy(v, &old_t);
        } else {
            falcon_big_neg(v, &old_t);
        }
    }
    for (size_t i = 0; i < sizeof all / sizeof all[0]; i++) {
        falcon_big_free(all[i]);
    }
}

falcon_dd falcon_scaled_dd(const falcon_big *c, size_t scale)
{
    size_t bl = falcon_big_bit_length(c);
    if (bl == 0) {
        return falcon_dd_from_double(0.0);
    }
    /* T = |c| >> sh < 2^106, als t_hi * 2^53 + t_lo; beide Teile sind als double exakt. */
    size_t sh = bl > 106 ? bl - 106 : 0;
    uint64_t t_lo = falcon_big_low64_shr(c, sh) & (((uint64_t)1 << 53) - 1);
    uint64_t t_hi = falcon_big_low64_shr(c, sh + 53);
    double sign = c->neg ? -1.0 : 1.0;
    double hi = ldexp(sign * (double)t_hi, (int)(sh + 53) - (int)scale);
    double lo = ldexp(sign * (double)t_lo, (int)sh - (int)scale);
    /* Unter 2^-1022 (subnormal) wird 0 gesetzt: so ist jeder Teil exakt (t_hi, t_lo haben höchstens
     * 53 Bit), und die Fassung mit konstanter Laufzeit braucht keine Rundung ins Subnormale. */
    hi = fabs(hi) < 0x1p-1022 ? 0.0 : hi;
    lo = fabs(lo) < 0x1p-1022 ? 0.0 : lo;
    return falcon_dd_quick_two_sum(hi, lo); /* |hi| >= |lo| oder hi = 0: exakt */
}

void falcon_round_dd(falcon_big *out, falcon_dd x, int exp)
{
    if (x.hi == 0.0) {
        falcon_big_set_i64(out, 0); /* normalisiert: dann auch lo = 0 */
        return;
    }
    /* x * 2^exp = (mh * 2^eh + ml * 2^el) * 2^exp mit ganzzahligen Mantissen von 53 Bit. */
    int eh, el = 0;
    int64_t mh = (int64_t)ldexp(frexp(x.hi, &eh), 53);
    int64_t ml = 0;
    if (x.lo != 0.0) {
        ml = (int64_t)ldexp(frexp(x.lo, &el), 53);
    }
    eh -= 53;
    el -= 53;
    int low = (ml != 0 && el < eh) ? el : eh;

    falcon_big v, t;
    falcon_big_init(&v);
    falcon_big_init(&t);
    falcon_big_set_i64(&v, mh);
    falcon_big_shl(&v, &v, (size_t)(eh - low));
    falcon_big_set_i64(&t, ml);
    falcon_big_shl(&t, &t, (size_t)(ml != 0 ? el - low : 0));
    falcon_big_add(&v, &v, &t);

    /* Wert = v * 2^shift; für shift < 0 Betrag runden: floor((|v| + 2^(-shift-1)) / 2^-shift). */
    int shift = low + exp;
    if (shift >= 0) {
        falcon_big_shl(out, &v, (size_t)shift);
    } else {
        int neg = v.neg;
        size_t down = (size_t)(-shift);
        falcon_big_set_i64(&t, 1);
        falcon_big_shl(&t, &t, down - 1);
        v.neg = 0;
        falcon_big_add(&v, &v, &t);
        falcon_big_shr_abs(out, &v, down);
        if (neg) {
            falcon_big_neg(out, out);
        }
    }
    falcon_big_free(&v);
    falcon_big_free(&t);
}

#define REDUCE_MAX_STALL 32

static size_t max_bit(const falcon_big *a, const falcon_big *b, size_t n)
{
    size_t m = 0;
    for (size_t i = 0; i < n; i++) {
        size_t la = falcon_big_bit_length(&a[i]);
        size_t lb = falcon_big_bit_length(&b[i]);
        if (la > m) {
            m = la;
        }
        if (lb > m) {
            m = lb;
        }
    }
    return m;
}

static void fft_scaled(falcon_dd_cplx *out, const falcon_big *a, size_t scale, size_t n)
{
    falcon_dd values[FALCON_MAX_N];
    for (size_t i = 0; i < n; i++) {
        values[i] = falcon_scaled_dd(&a[i], scale);
    }
    (void)falcon_fft_dd(out, values, n);
    falcon_secure_zero(values, sizeof values); /* Z5 */
}

int falcon_reduce(const falcon_big *f, const falcon_big *g, falcon_big *F, falcon_big *G, size_t n)
{
    falcon_dd_cplx f_hat[FALCON_MAX_N], g_hat[FALCON_MAX_N];
    falcon_dd_cplx F_hat[FALCON_MAX_N], G_hat[FALCON_MAX_N], mu_hat[FALCON_MAX_N];
    falcon_dd denom[FALCON_MAX_N], mu[FALCON_MAX_N];

    size_t bits_fg = max_bit(f, g, n);
    if (n == 0 || bits_fg == 0) {
        return FALCON_OK; /* f = g = 0: unverändert */
    }

    /* f und g so skalieren, dass ihre FFT-Werte sicher im Double-Bereich bleiben. */
    size_t scale_f = bits_fg > 350 ? bits_fg - 350 : 0;
    fft_scaled(f_hat, f, scale_f, n);
    fft_scaled(g_hat, g, scale_f, n);

    for (size_t i = 0; i < n; i++) {
        falcon_dd d = falcon_dd_add(falcon_ddc_mul(f_hat[i], falcon_ddc_adj(f_hat[i])).re,
                                    falcon_ddc_mul(g_hat[i], falcon_ddc_adj(g_hat[i])).re);
        if (!isfinite(d.hi) || d.hi <= 0.0) {
            falcon_secure_zero(f_hat, sizeof f_hat); /* Z5 */
            falcon_secure_zero(g_hat, sizeof g_hat);
            falcon_secure_zero(denom, sizeof denom);
            return FALCON_ERR_VALUE; /* wie Python: ArithmeticError */
        }
        denom[i] = d;
    }

    falcon_big *k = falcon_poly_new(n), *product = falcon_poly_new(n);
    int rc = FALCON_OK;
    size_t best_bits = SIZE_MAX;
    int stall = 0;

    for (;;) {
        size_t max_fg = max_bit(F, G, n);
        if (max_fg == 0) {
            break;
        }
        /* Schutz gegen Endlosschleifen wie in Python: Abbruch, wenn die Bitgrösse von (F, G)
         * über REDUCE_MAX_STALL Runden nicht kleiner wird. */
        if (max_fg < best_bits) {
            best_bits = max_fg;
            stall = 0;
        } else if (++stall > REDUCE_MAX_STALL) {
            rc = FALCON_ERR_VALUE;
            break;
        }
        size_t scale_F = max_fg > 500 ? max_fg - 500 : 0;
        fft_scaled(F_hat, F, scale_F, n);
        fft_scaled(G_hat, G, scale_F, n);

        for (size_t i = 0; i < n; i++) {
            falcon_dd_cplx num = falcon_ddc_add(falcon_ddc_mul(F_hat[i], falcon_ddc_adj(f_hat[i])),
                                                falcon_ddc_mul(G_hat[i], falcon_ddc_adj(g_hat[i])));
            mu_hat[i].re = falcon_dd_div(num.re, denom[i]);
            mu_hat[i].im = falcon_dd_div(num.im, denom[i]);
        }
        (void)falcon_ifft_dd(mu, mu_hat, n);

        int exp = (int)scale_F - (int)scale_f;
        int all_zero = 1;
        for (size_t i = 0; i < n; i++) {
            falcon_round_dd(&k[i], mu[i], exp);
            all_zero &= falcon_big_is_zero(&k[i]);
        }
        if (all_zero) {
            break;
        }

        falcon_poly_mul(product, k, f, n);
        falcon_poly_sub(F, F, product, n);
        falcon_poly_mul(product, k, g, n);
        falcon_poly_sub(G, G, product, n);
    }
    falcon_poly_free(k, n);
    falcon_poly_free(product, n);
    falcon_secure_zero(f_hat, sizeof f_hat); /* Z5 */
    falcon_secure_zero(g_hat, sizeof g_hat);
    falcon_secure_zero(F_hat, sizeof F_hat);
    falcon_secure_zero(G_hat, sizeof G_hat);
    falcon_secure_zero(mu_hat, sizeof mu_hat);
    falcon_secure_zero(denom, sizeof denom);
    falcon_secure_zero(mu, sizeof mu);
    return rc;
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
