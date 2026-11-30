#include "ntrusolve.h"

#include <math.h>
#include <stdlib.h>
#include <string.h>

#include "ct.h"
#include "fft.h"
#include "fixint.h"
#include "fixpoly.h"
#include "poly.h"

static uint32_t mask32(uint32_t bit)
{
    return (uint32_t)falcon_ct_mask(bit);
}

/* r -= x & m */
static void sub_masked(uint32_t *r, const uint32_t *x, uint32_t m, size_t len)
{
    uint64_t borrow = 0;
    for (size_t i = 0; i < len; i++) {
        uint64_t d = (uint64_t)r[i] - (x[i] & m) - borrow;
        r[i] = (uint32_t)d;
        borrow = (d >> 32) & 1u;
    }
}

/* r += x & m */
static void add_masked(uint32_t *r, const uint32_t *x, uint32_t m, size_t len)
{
    uint64_t carry = 0;
    for (size_t i = 0; i < len; i++) {
        uint64_t s = (uint64_t)r[i] + (x[i] & m) + carry;
        r[i] = (uint32_t)s;
        carry = s >> 32;
    }
}

/* 1, falls x < 0 (als Zahl mit Vorzeichen). */
static uint64_t is_neg64(int64_t x)
{
    return (uint64_t)x >> 63;
}

/* 1, falls a < b (ohne Vorzeichen), über das Borgen von a - b. */
static uint64_t lt64(uint64_t a, uint64_t b)
{
    return (a ^ ((a ^ b) | ((a - b) ^ b))) >> 63;
}

/* r = m ? -r : r */
static void cond_negate(uint32_t *r, uint32_t m, size_t len)
{
    uint64_t carry = m & 1u;
    for (size_t i = 0; i < len; i++) {
        uint64_t t = (uint64_t)(r[i] ^ m) + carry;
        r[i] = (uint32_t)t;
        carry = t >> 32;
    }
}

/* r = m ? a : b */
static void select_masked(uint32_t *r, const uint32_t *a, const uint32_t *b, uint32_t m, size_t len)
{
    for (size_t i = 0; i < len; i++) {
        r[i] = b[i] ^ (m & (a[i] ^ b[i]));
    }
}

/* r = x fx + y fy mit Vorzeichen in len + 2 Wörtern; x, y >= 0 mit len Wörtern, |fx|, |fy| <= 2^31. */
static void lincomb(uint32_t *r, const uint32_t *x, int64_t fx, const uint32_t *y, int64_t fy, size_t len)
{
    __int128 carry = 0;
    for (size_t i = 0; i < len + 2; i++) {
        __int128 xw = i < len ? x[i] : 0, yw = i < len ? y[i] : 0;
        __int128 t = xw * fx + yw * fy + carry;
        r[i] = (uint32_t)(uint64_t)t;
        carry = t >> 32; /* arithmetisch */
    }
}

/* r >>= 31 (arithmetisch, len Wörter); der Wert ist durch 2^31 teilbar. */
static void shr31(uint32_t *r, size_t len)
{
    uint32_t sign = (uint32_t)falcon_ct_mask(r[len - 1] >> 31);
    for (size_t i = 0; i < len; i++) {
        uint32_t next = i + 1 < len ? r[i + 1] : sign;
        r[i] = (r[i] >> 31) | (next << 1);
    }
}

/* Näherung nach Pornin, Alg. 2, Z. 4: untere 31 Bit und oberste 33 Bit (unterhalb von Bit n). */
static uint64_t approx(const uint32_t *x, size_t len, uint32_t n)
{
    uint64_t high = falcon_fi_abs_bits64(x, len, n - 33) & (((uint64_t)1 << 33) - 1);
    return (x[0] & 0x7FFFFFFFu) | (high << 31);
}

/* r = a b mod 2^(32 len) (nur die unteren Wörter). */
static void mul_low(uint32_t *r, const uint32_t *a, const uint32_t *b, size_t len)
{
    for (size_t i = 0; i < len; i++) {
        r[i] = 0;
    }
    for (size_t i = 0; i < len; i++) {
        uint64_t carry = 0;
        for (size_t j = 0; i + j < len; j++) {
            uint64_t t = (uint64_t)a[i] * b[j] + r[i + j] + carry;
            r[i + j] = (uint32_t)t;
            carry = t >> 32;
        }
    }
}

/* y^-1 mod 2^(32 len) für ungerades y (Newton: x <- x (2 - y x), Genauigkeit verdoppelt sich). */
static void inverse_2adic(uint32_t *x, const uint32_t *y, size_t len)
{
    uint32_t e[FALCON_FI_MAX_LIMBS], t[FALCON_FI_MAX_LIMBS];
    uint32_t x0 = y[0]; /* y y = 1 mod 8: 3 Bit genau */
    for (int i = 0; i < 4; i++) {
        x0 *= 2 - y[0] * x0;
    }
    falcon_fi_from_i32(x, len, 0);
    x[0] = x0;
    for (size_t bits = 32; bits < 32 * len; bits *= 2) {
        mul_low(t, y, x, len);
        falcon_fi_from_i32(e, len, 2);
        falcon_fi_sub(e, e, t, len); /* 2 - y x */
        mul_low(t, x, e, len);
        memcpy(x, t, len * sizeof *x);
    }
    falcon_secure_zero(e, len * sizeof *e);
    falcon_secure_zero(t, len * sizeof *t);
}

/* u = (u f0 + v g0) / 2^31 mod y, u, v in [0, y); Montgomery: Vielfaches von y addieren, damit die
 * Division aufgeht (yinv = -y^-1 mod 2^32). */
static void update_mod(uint32_t *out, const uint32_t *u, int64_t f0, const uint32_t *v, int64_t g0,
                       const uint32_t *y, uint32_t yinv, size_t len)
{
    uint32_t r[FALCON_FI_MAX_LIMBS + 2], t[FALCON_FI_MAX_LIMBS + 2];
    lincomb(r, u, f0, v, g0, len);
    uint32_t q = (r[0] * yinv) & 0x7FFFFFFFu;
    lincomb(t, y, q, y, 0, len);
    falcon_fi_add(r, r, t, len + 2);
    shr31(r, len + 2);
    /* |r| < 3 y: in [0, y) bringen. */
    falcon_fi_resize(t, len + 2, y, len);
    for (int k = 0; k < 2; k++) {
        add_masked(r, t, mask32(falcon_fi_is_neg(r, len + 2)), len + 2);
    }
    for (int k = 0; k < 2; k++) {
        uint32_t d[FALCON_FI_MAX_LIMBS + 2];
        falcon_fi_sub(d, r, t, len + 2);
        select_masked(r, d, r, mask32(1 - falcon_fi_is_neg(d, len + 2)), len + 2);
        falcon_secure_zero(d, (len + 2) * sizeof *d);
    }
    falcon_fi_resize(out, len, r, len + 2);
    falcon_secure_zero(r, (len + 2) * sizeof *r);
    falcon_secure_zero(t, (len + 2) * sizeof *t);
}

uint32_t falcon_ct_xgcd(uint32_t *u, uint32_t *v, const uint32_t *a, const uint32_t *b, size_t len, uint32_t bits)
{
    uint32_t X[FALCON_FI_MAX_LIMBS], Y[FALCON_FI_MAX_LIMBS], aa[FALCON_FI_MAX_LIMBS], bb[FALCON_FI_MAX_LIMBS];
    uint32_t uu[FALCON_FI_MAX_LIMBS], vv[FALCON_FI_MAX_LIMBS], r[FALCON_FI_MAX_LIMBS + 2];

    /* Y = b, falls b ungerade, sonst Y = a (Rollen getauscht); beide gerade: ggT >= 2. */
    uint32_t ok = (a[0] | b[0]) & 1u;
    uint32_t swap = mask32(1 - (b[0] & 1u));
    select_masked(X, b, a, swap, len);
    select_masked(Y, a, b, swap, len);

    /* Pornin, Alg. 2 mit k = 32: aa = X, bb = Y, uu = 1, vv = 0; aa = uu X, bb = vv X modulo Y. Je
     * Block 31 Schritte auf den Näherungen, dann die Faktoren auf alle anwenden. ⌈(2 bits - 1) / 31⌉
     * Blöcke genügen (dort Anhang A). u, v werden je Block durch 2^31 geteilt (Montgomery). */
    memcpy(aa, X, len * sizeof *aa);
    memcpy(bb, Y, len * sizeof *bb);
    falcon_fi_from_i32(uu, len, 1);
    falcon_fi_from_i32(vv, len, 0);
    uint32_t y0 = Y[0], yinv = y0;
    for (int i = 0; i < 4; i++) {
        yinv *= 2 - y0 * yinv;
    }
    yinv = (uint32_t)(0 - yinv);

    uint32_t blocks = (2 * bits - 1 + 30) / 31;
    for (uint32_t blk = 0; blk < blocks; blk++) {
        /* n = max(len aa, len bb, 64), über Masken */
        uint32_t la = falcon_fi_bit_length(aa, len), lb = falcon_fi_bit_length(bb, len);
        uint32_t mx = mask32(1 - (uint32_t)is_neg64((int64_t)la - (int64_t)lb));
        uint32_t n = (la & mx) | (lb & ~mx);
        uint32_t small = mask32((uint32_t)is_neg64((int64_t)n - 64));
        n = (n & ~small) | (64 & small);
        uint64_t xa = approx(aa, len, n), xb = approx(bb, len, n);

        int64_t f0 = 1, g0 = 0, f1 = 0, g1 = 1;
        for (int j = 0; j < 31; j++) {
            uint64_t odd = falcon_ct_mask(xa & 1u);
            uint64_t lt = falcon_ct_mask(lt64(xa, xb)) & odd;
            /* bei ungeradem xa und xa < xb tauschen */
            uint64_t t = (xa ^ xb) & lt;
            xa ^= t;
            xb ^= t;
            int64_t tf = (f0 ^ f1) & (int64_t)lt, tg = (g0 ^ g1) & (int64_t)lt;
            f0 ^= tf;
            f1 ^= tf;
            g0 ^= tg;
            g1 ^= tg;
            /* bei ungeradem xa abziehen */
            xa -= xb & odd;
            f0 -= f1 & (int64_t)odd;
            g0 -= g1 & (int64_t)odd;
            xa >>= 1;
            f1 += f1;
            g1 += g1;
        }

        /* (aa, bb) = ((aa f0 + bb g0) / 2^31, (aa f1 + bb g1) / 2^31), negativ: umkehren samt Faktoren. */
        uint32_t na, nb;
        lincomb(r, aa, f0, bb, g0, len);
        shr31(r, len + 2);
        na = falcon_fi_is_neg(r, len + 2);
        cond_negate(r, mask32(na), len + 2);
        uint32_t newa[FALCON_FI_MAX_LIMBS];
        falcon_fi_resize(newa, len, r, len + 2);
        lincomb(r, aa, f1, bb, g1, len);
        shr31(r, len + 2);
        nb = falcon_fi_is_neg(r, len + 2);
        cond_negate(r, mask32(nb), len + 2);
        falcon_fi_resize(bb, len, r, len + 2);
        memcpy(aa, newa, len * sizeof *aa);
        falcon_secure_zero(newa, len * sizeof *newa);
        int64_t sa = -(int64_t)na, sb = -(int64_t)nb; /* 0 oder -1 */
        f0 = (f0 ^ sa) - sa;
        g0 = (g0 ^ sa) - sa;
        f1 = (f1 ^ sb) - sb;
        g1 = (g1 ^ sb) - sb;

        uint32_t nu[FALCON_FI_MAX_LIMBS];
        update_mod(nu, uu, f0, vv, g0, Y, yinv, len);
        update_mod(vv, uu, f1, vv, g1, Y, yinv, len);
        memcpy(uu, nu, len * sizeof *uu);
        falcon_secure_zero(nu, len * sizeof *nu);
    }

    /* bb = ggT(X, Y) = 1? Dann w = vv = X^-1 mod Y. */
    falcon_fi_from_i32(r, len, 1);
    falcon_fi_sub(bb, bb, r, len);
    ok &= falcon_fi_is_zero(bb, len);

    /* Kleinstes Paar: |w| <= Y/2; z = (w X - 1) / Y exakt, über Y^-1 mod 2^(32 len). */
    falcon_fi_add(r, vv, vv, len);
    sub_masked(r, Y, 0xFFFFFFFFu, len);
    uint32_t big = mask32((1 - falcon_fi_is_neg(r, len)) & (1 - falcon_fi_is_zero(r, len)));
    sub_masked(vv, Y, big, len);
    mul_low(r, vv, X, len);
    falcon_fi_from_i32(uu, len, 1);
    falcon_fi_sub(r, r, uu, len);
    inverse_2adic(uu, Y, len);
    mul_low(aa, r, uu, len); /* aa = z */

    /* Ohne Tausch: u = w, v = z (w a - z b = 1). Mit Tausch (X = b): w b - z a = 1, also u = -z, v = -w. */
    falcon_fi_neg(bb, aa, len);
    select_masked(u, bb, vv, swap, len);
    falcon_fi_neg(bb, vv, len);
    select_masked(v, bb, aa, swap, len);

    falcon_secure_zero(X, len * sizeof *X); /* Z5 */
    falcon_secure_zero(Y, len * sizeof *Y);
    falcon_secure_zero(aa, len * sizeof *aa);
    falcon_secure_zero(bb, len * sizeof *bb);
    falcon_secure_zero(uu, len * sizeof *uu);
    falcon_secure_zero(vv, len * sizeof *vv);
    falcon_secure_zero(r, (len + 2) * sizeof *r);
    return ok;
}


/* Bitlänge von t in festen Schritten. */
static uint32_t bit_length64(uint64_t t)
{
    uint32_t n = 0;
    for (unsigned k = 32; k > 0; k >>= 1) {
        uint64_t m = falcon_ct_mask(falcon_ct_nonzero(t >> k));
        n += (uint32_t)(k & m);
        t = (t & ~m) | ((t >> k) & m);
    }
    return n + (uint32_t)t;
}

/* t << s für s < 64 in festen Schritten. */
static uint64_t shl64(uint64_t t, uint32_t s)
{
    for (unsigned k = 0; k < 6; k++) {
        uint64_t m = falcon_ct_mask((s >> k) & 1u);
        t = (t & ~m) | ((t << (1u << k)) & m);
    }
    return t;
}

static uint64_t shr64(uint64_t t, uint32_t s)
{
    for (unsigned k = 0; k < 6; k++) {
        uint64_t m = falcon_ct_mask((s >> k) & 1u);
        t = (t & ~m) | ((t >> (1u << k)) & m);
    }
    return t;
}

static double bits_to_double(uint64_t b)
{
    double d;
    memcpy(&d, &b, sizeof d);
    return d;
}

static uint64_t double_to_bits(double d)
{
    uint64_t b;
    memcpy(&b, &d, sizeof b);
    return b;
}

/* (-1)^neg * t * 2^e für t < 2^53, exakt aus den Bits gebaut; 0, wenn t = 0 oder der Wert unter 2^-1022
 * läge (wie in falcon_scaled_dd). Exponent über 1023 kommt in Reduce nicht vor. */
static double make_double(uint64_t t, int64_t e, uint64_t neg)
{
    uint32_t bt = bit_length64(t);
    int64_t E = e + (int64_t)bt - 1;
    uint64_t normal = falcon_ct_nonzero(t) & (1 - is_neg64(E + 1022));
    uint64_t mant = shl64(t, (53 - bt) & 63) & (((uint64_t)1 << 52) - 1);
    uint64_t b = (neg << 63) | ((uint64_t)(E + 1023) << 52) | mant;
    return bits_to_double(b & falcon_ct_mask(normal));
}

falcon_dd falcon_ct_scaled_dd(const uint32_t *c, size_t len, uint32_t scale)
{
    uint32_t bl = falcon_fi_bit_length(c, len);
    /* sh = max(bl - 106, 0); T = |c| >> sh = t_hi 2^53 + t_lo. */
    int64_t d = (int64_t)bl - 106;
    uint32_t sh = (uint32_t)(d & (int64_t)~falcon_ct_mask(is_neg64(d)));
    uint64_t t_lo = falcon_fi_abs_bits64(c, len, sh) & (((uint64_t)1 << 53) - 1);
    uint64_t t_hi = falcon_fi_abs_bits64(c, len, sh + 53);
    uint64_t neg = falcon_fi_is_neg(c, len);
    double hi = make_double(t_hi, (int64_t)sh + 53 - (int64_t)scale, neg);
    double lo = make_double(t_lo, (int64_t)sh - (int64_t)scale, neg);
    return falcon_dd_quick_two_sum(hi, lo);
}

/* |d| = m * 2^e mit ganzzahligem m < 2^53 (auch subnormal); Vorzeichen in *neg. */
static uint64_t split_double(double d, int64_t *e, uint64_t *neg)
{
    uint64_t b = double_to_bits(d);
    uint64_t E = (b >> 52) & 0x7FF;
    uint64_t normal = falcon_ct_nonzero(E);
    *neg = b >> 63;
    *e = (int64_t)E - 1075 + (int64_t)(1 - normal);
    return (b & (((uint64_t)1 << 52) - 1)) | (normal << 52);
}

uint32_t falcon_ct_round_dd(uint32_t *k, size_t klen, falcon_dd x, int32_t exp)
{
    /* Festkomma mit 128 Nachkommabits: A = floor(|x| 2^(exp + 128)), dann k = floor((A + 2^127) / 2^128)
     * = floor(|x| 2^exp + 1/2), exakt (floor(floor(y) / N) = floor(y / N)). */
    uint32_t acc[FALCON_FI_MAX_LIMBS], part[FALCON_FI_MAX_LIMBS];
    size_t alen = klen + 5;
    int64_t eh, el;
    uint64_t nh, nl;
    uint64_t mh = split_double(x.hi, &eh, &nh);
    uint64_t ml = split_double(x.lo, &el, &nl);

    /* |hi| 2^(exp + 128) = mh 2^sh. Ist sh < 0, ist |x| 2^exp < 2^-74 und k = 0: Beitrag 0. */
    int64_t sh = eh + exp + 128;
    uint64_t sh_neg = is_neg64(sh);
    uint32_t sh_u = (uint32_t)(sh & (int64_t)~falcon_ct_mask(sh_neg));
    falcon_fi_set_shifted(acc, alen, (int64_t)(mh & ~falcon_ct_mask(sh_neg)), sh_u);
    /* |x| 2^exp < 2^(sh - 75), also |k| <= 2^(sh - 75); das passt mit Vorzeichen in klen Wörter, wenn
     * sh - 75 <= 32 klen - 2. Dann ist auch A < 2^(32 klen + 127) und acc (klen + 5 Wörter) läuft nicht über. */
    uint32_t fits = (uint32_t)(1 - is_neg64((int64_t)(32 * klen) + 73 - sh));

    /* |lo| 2^(exp + 128) = ml 2^sl; bei sl < 0 abrunden bzw. aufrunden (Bits, die wegfallen). Gleiches
     * Vorzeichen wie hi: A = H + floor(L); sonst A = H - ceil(L) (|lo| <= ulp(hi) / 2, also A >= 0). */
    int64_t sl = el + exp + 128;
    uint64_t sl_neg = is_neg64(sl);
    uint64_t down = (uint64_t)(-sl) & falcon_ct_mask(sl_neg);
    uint64_t far = falcon_ct_mask(1 - is_neg64((int64_t)down - 64)); /* down >= 64 */
    uint64_t fl = shr64(ml, (uint32_t)(down & 63)) & ~far;
    uint64_t lost = ml ^ shl64(fl, (uint32_t)(down & 63));
    lost = (lost & ~far) | (ml & far);
    uint64_t same = falcon_ct_mask(1 - (nh ^ nl)); /* bei lo = 0 ohne Bedeutung */
    uint64_t lval = (fl + (falcon_ct_nonzero(lost) & ~same)) & falcon_ct_mask(sl_neg);
    lval |= ml & ~falcon_ct_mask(sl_neg);
    uint32_t sl_u = (uint32_t)(sl & (int64_t)~falcon_ct_mask(sl_neg));
    falcon_fi_set_shifted(part, alen, (int64_t)lval, sl_u);
    falcon_fi_acc(acc, alen, part, alen, (uint32_t)~same);

    /* + 2^127, durch 2^128 teilen (4 Wörter), Vorzeichen von hi. */
    falcon_fi_from_i32(part, alen, 0);
    part[3] = 0x80000000u;
    falcon_fi_add(acc, acc, part, alen);
    falcon_fi_resize(k, klen, acc + 4, alen - 4);
    falcon_fi_resize(part, klen, k, klen);
    falcon_fi_neg(part, part, klen);
    uint32_t m = (uint32_t)falcon_ct_mask(nh);
    for (size_t i = 0; i < klen; i++) {
        k[i] = k[i] ^ (m & (k[i] ^ part[i]));
    }
    falcon_secure_zero(acc, alen * sizeof *acc); /* Z5 */
    falcon_secure_zero(part, alen * sizeof *part);
    return fits;
}

/* Grösste Bitlänge der Koeffizienten von a und b (m zu len Wörtern). */
static uint32_t max_bits(const uint32_t *a, const uint32_t *b, size_t len, size_t m)
{
    uint32_t best = 0;
    for (size_t i = 0; i < m; i++) {
        uint32_t x = falcon_fi_bit_length(a + i * len, len), y = falcon_fi_bit_length(b + i * len, len);
        uint32_t mx = mask32(1 - (uint32_t)is_neg64((int64_t)x - (int64_t)best));
        best = (best & ~mx) | (x & mx);
        uint32_t my = mask32(1 - (uint32_t)is_neg64((int64_t)y - (int64_t)best));
        best = (best & ~my) | (y & my);
    }
    return best;
}

/* max(bits - limit, 0) */
static uint32_t scale_for(uint32_t bits, uint32_t limit)
{
    int64_t d = (int64_t)bits - (int64_t)limit;
    return (uint32_t)(d & (int64_t)~falcon_ct_mask(is_neg64(d)));
}

static void fft_scaled_ct(falcon_dd_cplx *out, const uint32_t *a, size_t len, uint32_t scale, size_t m)
{
    falcon_dd values[FALCON_MAX_N];
    for (size_t i = 0; i < m; i++) {
        values[i] = falcon_ct_scaled_dd(a + i * len, len, scale);
    }
    (void)falcon_fft_dd(out, values, m);
    falcon_secure_zero(values, m * sizeof *values); /* Z5 */
}

/* k = round((F f* + G g*) / (f f* + g g*)) wie in falcon_reduce; 1, wenn jedes k in klen Wörter passt. */
static uint32_t compute_k(uint32_t *k, size_t klen, const falcon_dd_cplx *f_hat, const falcon_dd_cplx *g_hat,
                          const falcon_dd *denom, uint32_t scale_f, const uint32_t *F, const uint32_t *G, size_t Flen,
                          size_t m)
{
    falcon_dd_cplx F_hat[FALCON_MAX_N], G_hat[FALCON_MAX_N];
    falcon_dd mu[FALCON_MAX_N];

    uint32_t scale_F = scale_for(max_bits(F, G, Flen, m), 500);
    fft_scaled_ct(F_hat, F, Flen, scale_F, m);
    fft_scaled_ct(G_hat, G, Flen, scale_F, m);
    for (size_t i = 0; i < m; i++) {
        falcon_dd_cplx num = falcon_ddc_add(falcon_ddc_mul(F_hat[i], falcon_ddc_adj(f_hat[i])),
                                            falcon_ddc_mul(G_hat[i], falcon_ddc_adj(g_hat[i])));
        F_hat[i].re = falcon_dd_div(num.re, denom[i]); /* F_hat wird zu mu_hat */
        F_hat[i].im = falcon_dd_div(num.im, denom[i]);
    }
    (void)falcon_ifft_dd(mu, F_hat, m);

    int32_t exp = (int32_t)scale_F - (int32_t)scale_f;
    uint32_t fits = 1;
    for (size_t i = 0; i < m; i++) {
        fits &= falcon_ct_round_dd(k + i * klen, klen, mu[i], exp);
    }
    falcon_secure_zero(F_hat, m * sizeof *F_hat); /* Z5 */
    falcon_secure_zero(G_hat, m * sizeof *G_hat);
    falcon_secure_zero(mu, m * sizeof *mu);
    return fits;
}

/* Wörter für k in Runde r: kbits - r progress Bit (mindestens 31) mit Vorzeichen. */
static size_t k_words(uint32_t kbits, uint32_t progress, unsigned r)
{
    uint64_t shrink = (uint64_t)progress * r;
    uint64_t bits = shrink + 31 < kbits ? kbits - shrink : 31;
    return (size_t)((bits + 1 + 31) / 32);
}

uint32_t falcon_ct_reduce(const uint32_t *f, const uint32_t *g, size_t flen, uint32_t *F, uint32_t *G, size_t Flen,
                          uint32_t kbits, uint32_t progress, size_t m, unsigned rounds, uint32_t *tmp)
{
    falcon_dd_cplx f_hat[FALCON_MAX_N], g_hat[FALCON_MAX_N];
    falcon_dd denom[FALCON_MAX_N];
    size_t kmax = k_words(kbits, 0, 0);
    uint32_t *k = tmp, *product = tmp + m * kmax;

    uint32_t scale_f = scale_for(max_bits(f, g, flen, m), 350);
    fft_scaled_ct(f_hat, f, flen, scale_f, m);
    fft_scaled_ct(g_hat, g, flen, scale_f, m);

    uint32_t ok = 1;
    for (size_t i = 0; i < m; i++) {
        denom[i] = falcon_dd_add(falcon_ddc_mul(f_hat[i], falcon_ddc_adj(f_hat[i])).re,
                                 falcon_ddc_mul(g_hat[i], falcon_ddc_adj(g_hat[i])).re);
        ok &= (uint32_t)(falcon_ct_lt_double(0.0, denom[i].hi) & falcon_ct_lt_double(denom[i].hi, INFINITY));
    }

    /* Feste Rundenzahl: F -= k f, G -= k g; nach k = 0 bleiben F, G unverändert. Die Breite von k (und
     * damit die Kosten von k f) sinkt von Runde zu Runde; passt k nicht, ist ok = 0. */
    for (unsigned r = 0; r < rounds; r++) {
        size_t klen = k_words(kbits, progress, r);
        ok &= compute_k(k, klen, f_hat, g_hat, denom, scale_f, F, G, Flen, m);
        falcon_fp_mul(product, Flen, k, klen, f, flen, m);
        falcon_fp_sub(F, F, product, Flen, m);
        falcon_fp_mul(product, Flen, k, klen, g, flen, m);
        falcon_fp_sub(G, G, product, Flen, m);
    }
    /* Konvergiert: ein weiteres k ist 0. */
    size_t klen = k_words(kbits, progress, rounds);
    ok &= compute_k(k, klen, f_hat, g_hat, denom, scale_f, F, G, Flen, m);
    uint32_t acc = 0;
    for (size_t i = 0; i < m * klen; i++) {
        acc |= k[i];
    }
    ok &= (uint32_t)(1 - falcon_ct_nonzero(acc));

    falcon_secure_zero(f_hat, m * sizeof *f_hat); /* Z5 */
    falcon_secure_zero(g_hat, m * sizeof *g_hat);
    falcon_secure_zero(denom, m * sizeof *denom);
    falcon_secure_zero(tmp, m * (kmax + Flen) * sizeof *tmp);
    return ok;
}

/* Breiten und Rundenzahl je Tiefe; alles öffentlich, nur aus n und norm_bound. */
typedef struct {
    size_t m;
    uint32_t fg_bits; /* Schranke für die Koeffizienten von f, g auf dieser Tiefe */
    size_t fglen;
    uint32_t rbits;  /* Schranke für reduziertes F, G */
    size_t rlen;
    size_t wlen;     /* F, G während Reduce */
    uint32_t kbits;  /* k in der ersten Runde von Reduce, danach je Runde um `progress` weniger */
    uint32_t progress;
    size_t klen;
    unsigned rounds;
} level;

#define MAX_DEPTH 11
/* Reserve für reduziertes F, G über der Schranke von f, g (gemessen: höchstens 4 Bit darüber). */
#define REDUCED_SLACK 16
/* Garantierter Fortschritt je Runde von Reduce: bei m = 2 ist die Kondition 0 (rund 103 Bit je Runde),
 * sonst rund 106 - c/2; beim schlechtesten gemessenen c (rund 110) noch 52 Bit (Dokumentation, Ebene 5). */
#define PROGRESS_M2 90
#define PROGRESS 50
/* Reserve für k über der Schranke von F' (gemessen: k bis 41 Bit über dem tatsächlichen F', durch die
 * Kondition; die Schranke von F' liegt selbst schon Hunderte Bit über dem tatsächlichen Wert). */
#define K_SLACK 32

static uint32_t ceil_log2(size_t m)
{
    uint32_t b = 0;
    while (((size_t)1 << b) < m) {
        b++;
    }
    return b;
}

static size_t words(uint32_t bits)
{
    return (bits + 31) / 32;
}

static void plan_levels(level *lv, size_t depth, size_t n, uint64_t norm_bound)
{
    for (size_t d = 0; d <= depth; d++) {
        size_t m = n >> d;
        /* |c| <= (m N)^(2^(d-1)); +1 gegen Rundung im double. */
        double b = ldexp(log2((double)m * (double)norm_bound), (int)d - 1);
        lv[d].m = m;
        lv[d].fg_bits = (uint32_t)ceil(b) + 1;
        lv[d].fglen = words(lv[d].fg_bits + 2); /* Vorzeichen, und xgcd braucht bits <= 32 len - 2 */
        lv[d].rbits = lv[d].fg_bits + REDUCED_SLACK;
        lv[d].rlen = words(lv[d].rbits + 1);
    }
    for (size_t d = 0; d < depth; d++) {
        uint32_t B = lv[d].fg_bits, lm = ceil_log2(lv[d].m), low = lv[d + 1].rbits;
        uint32_t pre = low + B + lm + 1;                              /* lift(F') conj(g) */
        uint32_t kbits = low + lm + K_SLACK;                          /* k ungefähr F / f, also wie F' */
        uint32_t work = kbits + B + lm > pre ? kbits + B + lm : pre;  /* k f passt */
        lv[d].wlen = words(work + 2);
        lv[d].kbits = kbits;
        lv[d].klen = words(kbits + 1);
        /* Zu entfernen ist ungefähr die Grösse von F' (vor Reduce F' g, danach etwa so gross wie f). */
        uint32_t progress = lv[d].m == 2 ? PROGRESS_M2 : PROGRESS;
        lv[d].progress = progress;
        lv[d].rounds = (low + lm + progress - 1) / progress + 1;
    }
}

static uint32_t *alloc_words(size_t count)
{
    uint32_t *p = calloc(count ? count : 1, sizeof *p);
    if (p == NULL) {
        abort(); /* Speicher fehlt: Programm abbrechen (wie bisher in keygen) */
    }
    return p;
}

static void free_words(uint32_t *p, size_t count)
{
    falcon_secure_zero(p, count * sizeof *p); /* Z5 */
    free(p);
}

/* 1, wenn x <= bound (beide < 2^63). */
static uint32_t le_u64(uint64_t x, uint64_t bound)
{
    return (uint32_t)(1 - is_neg64((int64_t)bound - (int64_t)x));
}

/* Oben: F, G in int32_t (je ein Bit „passt“) und Prüfung fG - gF = q, wie check_ntru in
 * tests/ref_ntrugen.c. Einmal oben genügt: Ein Fehler auf einer tieferen Stufe zeigt sich auch hier. */
static uint32_t finish_top(int32_t *F, int32_t *G, const uint32_t *Fr, const uint32_t *Gr, const uint32_t *f,
                           const uint32_t *g, size_t rl, size_t fl, size_t n, int32_t q)
{
    size_t pl = rl + fl + 1;
    uint32_t *fG = alloc_words(n * pl), *gF = alloc_words(n * pl);
    uint32_t ok = 1;
    for (size_t i = 0; i < n; i++) {
        ok &= falcon_fi_to_i32(&F[i], Fr + i * rl, rl) & falcon_fi_to_i32(&G[i], Gr + i * rl, rl);
    }
    falcon_fp_mul(fG, pl, f, fl, Gr, rl, n);
    falcon_fp_mul(gF, pl, g, fl, Fr, rl, n);
    falcon_fp_sub(fG, fG, gF, pl, n);
    falcon_fi_from_i32(gF, pl, q);
    falcon_fi_sub(fG, fG, gF, pl);
    uint32_t acc = 0;
    for (size_t i = 0; i < n * pl; i++) {
        acc |= fG[i];
    }
    ok &= (uint32_t)(1 - falcon_ct_nonzero(acc));
    free_words(fG, n * pl);
    free_words(gF, n * pl);
    return ok;
}

uint32_t falcon_ct_solve_ntru(int32_t *F, int32_t *G, const int32_t *f, const int32_t *g, size_t n, int32_t q,
                              uint64_t norm_bound)
{
    level lv[MAX_DEPTH];
    size_t depth = ceil_log2(n);
    plan_levels(lv, depth, n, norm_bound);

    uint32_t ok = le_u64(falcon_norm_sq(f, n), norm_bound) & le_u64(falcon_norm_sq(g, n), norm_bound);

    /* Feldnormen aller Tiefen. */
    uint32_t *fs[MAX_DEPTH], *gs[MAX_DEPTH];
    for (size_t d = 0; d <= depth; d++) {
        fs[d] = alloc_words(lv[d].m * lv[d].fglen);
        gs[d] = alloc_words(lv[d].m * lv[d].fglen);
    }
    falcon_fp_from_ints(fs[0], lv[0].fglen, f, n);
    falcon_fp_from_ints(gs[0], lv[0].fglen, g, n);
    for (size_t d = 0; d < depth; d++) {
        falcon_fp_field_norm(fs[d + 1], lv[d + 1].fglen, fs[d], lv[d].fglen, lv[d].m);
        falcon_fp_field_norm(gs[d + 1], lv[d + 1].fglen, gs[d], lv[d].fglen, lv[d].m);
    }

    /* Grösste Puffer über alle Tiefen. */
    size_t max_r = 0, max_w = 0, max_tmp = 0, max_conj = 0;
    for (size_t d = 0; d <= depth; d++) {
        size_t r = lv[d].m * lv[d].rlen;
        max_r = r > max_r ? r : max_r;
        if (d < depth) {
            size_t w = lv[d].m * lv[d].wlen, t = lv[d].m * (lv[d].wlen + lv[d].klen);
            size_t c = lv[d].m * (lv[d].fglen > lv[d + 1].rlen ? lv[d].fglen : lv[d + 1].rlen);
            max_w = w > max_w ? w : max_w;
            max_tmp = t > max_tmp ? t : max_tmp;
            max_conj = c > max_conj ? c : max_conj;
        }
    }
    uint32_t *Fr = alloc_words(max_r), *Gr = alloc_words(max_r);
    uint32_t *Fw = alloc_words(max_w), *Gw = alloc_words(max_w);
    uint32_t *lift = alloc_words(max_conj), *conj = alloc_words(max_conj), *tmp = alloc_words(max_tmp);

    /* Unten (m = 1): xgcd der Beträge, F = v q, G = u q. Vorzeichen wie falcon_xgcd: u a - v b = 1 mit
     * u = sign(a) u0, v = sign(b) v0, wenn u0 |a| - v0 |b| = 1. */
    {
        size_t len = lv[depth].fglen;
        uint32_t *a = lift, *b = conj, qq[1];
        uint32_t u[FALCON_FI_MAX_LIMBS], v[FALCON_FI_MAX_LIMBS], prod[FALCON_FI_MAX_LIMBS + 1];
        uint32_t sa = mask32(falcon_fi_is_neg(fs[depth], len)), sb = mask32(falcon_fi_is_neg(gs[depth], len));
        memcpy(a, fs[depth], len * sizeof *a);
        memcpy(b, gs[depth], len * sizeof *b);
        cond_negate(a, sa, len);
        cond_negate(b, sb, len);
        ok &= falcon_ct_xgcd(u, v, a, b, len, lv[depth].fg_bits);
        cond_negate(u, sa, len);
        cond_negate(v, sb, len);
        qq[0] = (uint32_t)q;
        falcon_fi_mul_signed(prod, v, len, qq, 1);
        falcon_fi_resize(Fr, lv[depth].rlen, prod, len + 1);
        falcon_fi_mul_signed(prod, u, len, qq, 1);
        falcon_fi_resize(Gr, lv[depth].rlen, prod, len + 1);
        falcon_secure_zero(u, len * sizeof *u);
        falcon_secure_zero(v, len * sizeof *v);
        falcon_secure_zero(prod, (len + 1) * sizeof *prod);
    }
    /* Ist der Kandidat schon verworfen (ggT ≠ 1 oder Schranke verletzt), wird nicht weitergerechnet: Das
     * zeigt nur, dass und auf welcher Stufe ein Kandidat verworfen wird, der nie verwendet wird (Z2).
     * Spart bei rund einem Viertel der Kandidaten fast die ganze Rechnung. */
    FALCON_DECLASSIFY(&ok, sizeof ok);
    if (!ok) {
        goto done;
    }

    /* Nach oben: F = lift(F') conj(g), G = lift(G') conj(f), dann Reduce. Alg. 6, Z. 8-14. */
    for (size_t d = depth; d > 0; d--) {
        const level *up = &lv[d - 1], *low = &lv[d];
        size_t m = up->m;
        falcon_fp_lift(lift, low->rlen, Fr, low->rlen, m / 2);
        falcon_fp_galois_conjugate(conj, up->fglen, gs[d - 1], up->fglen, m);
        falcon_fp_mul(Fw, up->wlen, lift, low->rlen, conj, up->fglen, m);
        falcon_fp_lift(lift, low->rlen, Gr, low->rlen, m / 2);
        falcon_fp_galois_conjugate(conj, up->fglen, fs[d - 1], up->fglen, m);
        falcon_fp_mul(Gw, up->wlen, lift, low->rlen, conj, up->fglen, m);

        ok &= falcon_ct_reduce(fs[d - 1], gs[d - 1], up->fglen, Fw, Gw, up->wlen, up->kbits, up->progress, m,
                               up->rounds, tmp);
        for (size_t i = 0; i < m; i++) {
            ok &= falcon_fi_fits(Fw + i * up->wlen, up->wlen, up->rlen);
            ok &= falcon_fi_fits(Gw + i * up->wlen, up->wlen, up->rlen);
        }
        falcon_fp_resize(Fr, up->rlen, Fw, up->wlen, m);
        falcon_fp_resize(Gr, up->rlen, Gw, up->wlen, m);
        FALCON_DECLASSIFY(&ok, sizeof ok); /* wie oben: nur „verworfen“ */
        if (!ok) {
            goto done;
        }
    }

    ok &= finish_top(F, G, Fr, Gr, fs[0], gs[0], lv[0].rlen, lv[0].fglen, n, q);

done:
    for (size_t d = 0; d <= depth; d++) {
        free_words(fs[d], lv[d].m * lv[d].fglen);
        free_words(gs[d], lv[d].m * lv[d].fglen);
    }
    free_words(Fr, max_r);
    free_words(Gr, max_r);
    free_words(Fw, max_w);
    free_words(Gw, max_w);
    free_words(lift, max_conj);
    free_words(conj, max_conj);
    free_words(tmp, max_tmp);
    return ok;
}
