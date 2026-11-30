#include "fixint.h"

#include "ct.h"

/* Maske aus lauter Einsen, falls a = b. */
static uint32_t eq_mask(uint32_t a, uint32_t b)
{
    return (uint32_t)falcon_ct_mask(1 - falcon_ct_nonzero(a ^ b));
}

/* Lauter Einsen, falls a negativ ist. */
static uint32_t sign_mask(const uint32_t *a, size_t len)
{
    return (uint32_t)falcon_ct_mask(a[len - 1] >> 31);
}

/* r = (a XOR m) + (m & 1): für m = 0 die Zahl selbst, für m = lauter Einsen -a. */
static void cond_neg(uint32_t *r, const uint32_t *a, size_t len, uint32_t m)
{
    uint64_t carry = m & 1u;
    for (size_t i = 0; i < len; i++) {
        uint64_t s = (uint64_t)(a[i] ^ m) + carry;
        r[i] = (uint32_t)s;
        carry = s >> 32;
    }
}

void falcon_fi_from_i32(uint32_t *x, size_t len, int32_t v)
{
    uint32_t ext = (uint32_t)falcon_ct_mask((uint32_t)v >> 31);
    x[0] = (uint32_t)v;
    for (size_t i = 1; i < len; i++) {
        x[i] = ext;
    }
}

void falcon_fi_add(uint32_t *r, const uint32_t *a, const uint32_t *b, size_t len)
{
    uint64_t carry = 0;
    for (size_t i = 0; i < len; i++) {
        uint64_t s = (uint64_t)a[i] + b[i] + carry;
        r[i] = (uint32_t)s;
        carry = s >> 32;
    }
}

void falcon_fi_sub(uint32_t *r, const uint32_t *a, const uint32_t *b, size_t len)
{
    uint64_t borrow = 0;
    for (size_t i = 0; i < len; i++) {
        uint64_t d = (uint64_t)a[i] - b[i] - borrow;
        r[i] = (uint32_t)d;
        borrow = (d >> 32) & 1u;
    }
}

void falcon_fi_neg(uint32_t *r, const uint32_t *a, size_t len)
{
    cond_neg(r, a, len, 0xFFFFFFFFu);
}

void falcon_fi_mul_signed(uint32_t *p, const uint32_t *a, size_t alen, const uint32_t *b, size_t blen)
{
    size_t plen = alen + blen;

    /* Produkt der Wörter ohne Vorzeichen: A * B. */
    for (size_t i = 0; i < plen; i++) {
        p[i] = 0;
    }
    for (size_t i = 0; i < alen; i++) {
        uint64_t carry = 0;
        for (size_t j = 0; j < blen; j++) {
            uint64_t t = (uint64_t)a[i] * b[j] + p[i + j] + carry;
            p[i + j] = (uint32_t)t;
            carry = t >> 32;
        }
        p[i + blen] = (uint32_t)carry;
    }

    /* a = A - 2^(32 alen) [a < 0], b ebenso: a * b = A B - 2^(32 alen) B [a < 0] - 2^(32 blen) A [b < 0]
     * modulo 2^(32 plen); das Produkt passt mit Vorzeichen in plen Wörter. */
    uint32_t sa = sign_mask(a, alen), sb = sign_mask(b, blen);
    uint64_t borrow = 0;
    for (size_t j = 0; j < blen; j++) {
        uint64_t d = (uint64_t)p[alen + j] - (b[j] & sa) - borrow;
        p[alen + j] = (uint32_t)d;
        borrow = (d >> 32) & 1u;
    }
    borrow = 0;
    for (size_t i = 0; i < alen; i++) {
        uint64_t d = (uint64_t)p[blen + i] - (a[i] & sb) - borrow;
        p[blen + i] = (uint32_t)d;
        borrow = (d >> 32) & 1u;
    }
}

void falcon_fi_acc(uint32_t *r, size_t rlen, const uint32_t *p, size_t plen, uint32_t sub)
{
    /* r - p = r + ~p + 1 */
    uint32_t ext = sign_mask(p, plen);
    uint64_t carry = sub & 1u;
    for (size_t i = 0; i < rlen; i++) {
        uint32_t w = (i < plen ? p[i] : ext) ^ sub;
        uint64_t s = (uint64_t)r[i] + w + carry;
        r[i] = (uint32_t)s;
        carry = s >> 32;
    }
}

void falcon_fi_resize(uint32_t *r, size_t rlen, const uint32_t *a, size_t alen)
{
    /* Beim Verlängern von oben nach unten, beim Kürzen von unten nach oben kopieren: So darf r
     * auch versetzt über a liegen (fixpoly: Polynom an Ort und Stelle umformen). */
    uint32_t ext = sign_mask(a, alen);
    if (rlen > alen) {
        for (size_t i = rlen; i > 0; i--) {
            r[i - 1] = i - 1 < alen ? a[i - 1] : ext;
        }
    } else {
        for (size_t i = 0; i < rlen; i++) {
            r[i] = a[i];
        }
    }
}

uint32_t falcon_fi_is_neg(const uint32_t *a, size_t len)
{
    return a[len - 1] >> 31;
}

uint32_t falcon_fi_is_zero(const uint32_t *a, size_t len)
{
    uint32_t acc = 0;
    for (size_t i = 0; i < len; i++) {
        acc |= a[i];
    }
    return (uint32_t)(1 - falcon_ct_nonzero(acc));
}

uint32_t falcon_fi_abs_lt(const uint32_t *a, const uint32_t *b, size_t len)
{
    uint32_t ua[FALCON_FI_MAX_LIMBS], ub[FALCON_FI_MAX_LIMBS];
    cond_neg(ua, a, len, sign_mask(a, len));
    cond_neg(ub, b, len, sign_mask(b, len));
    /* |a| - |b| als Zahl mit len + 1 Wörtern (die Beträge sind ohne Vorzeichen): Borgen = kleiner. */
    uint64_t borrow = 0;
    for (size_t i = 0; i < len; i++) {
        uint64_t d = (uint64_t)ua[i] - ub[i] - borrow;
        borrow = (d >> 32) & 1u;
    }
    falcon_secure_zero(ua, len * sizeof *ua);
    falcon_secure_zero(ub, len * sizeof *ub);
    return (uint32_t)borrow;
}

/* Bitlänge eines Worts in festen Schritten (ohne clz, das für 0 nicht definiert ist). */
static uint32_t bit_length32(uint32_t x)
{
    uint32_t n = 0;
    for (unsigned k = 16; k > 0; k >>= 1) {
        uint32_t m = (uint32_t)falcon_ct_mask(falcon_ct_nonzero(x >> k));
        n += k & m;
        x = (x & ~m) | ((x >> k) & m);
    }
    return n + x; /* x ist jetzt 0 oder 1 */
}

uint32_t falcon_fi_bit_length(const uint32_t *a, size_t len)
{
    uint32_t ua[FALCON_FI_MAX_LIMBS];
    uint32_t bits = 0;
    cond_neg(ua, a, len, sign_mask(a, len));
    for (size_t i = 0; i < len; i++) {
        uint32_t m = (uint32_t)falcon_ct_mask(falcon_ct_nonzero(ua[i]));
        bits = (bits & ~m) | ((32 * (uint32_t)i + bit_length32(ua[i])) & m);
    }
    falcon_secure_zero(ua, len * sizeof *ua);
    return bits;
}

/* x >> s für s < 32 in festen Schritten (Schiebeweite geheim). */
static unsigned __int128 shr128(unsigned __int128 x, uint32_t s)
{
    for (unsigned k = 0; k < 5; k++) {
        uint64_t m = falcon_ct_mask((s >> k) & 1u);
        unsigned __int128 mm = ((unsigned __int128)m << 64) | m;
        x = (x & ~mm) | ((x >> (1u << k)) & mm);
    }
    return x;
}

static unsigned __int128 shl128(unsigned __int128 x, uint32_t s)
{
    for (unsigned k = 0; k < 5; k++) {
        uint64_t m = falcon_ct_mask((s >> k) & 1u);
        unsigned __int128 mm = ((unsigned __int128)m << 64) | m;
        x = (x & ~mm) | ((x << (1u << k)) & mm);
    }
    return x;
}

uint64_t falcon_fi_abs_bits64(const uint32_t *a, size_t len, uint32_t pos)
{
    uint32_t ua[FALCON_FI_MAX_LIMBS];
    uint32_t w = pos >> 5, x0 = 0, x1 = 0, x2 = 0;
    cond_neg(ua, a, len, sign_mask(a, len));
    /* Die drei Wörter ab w über alle Wörter einsammeln: Zugriffe unabhängig von pos. */
    for (size_t i = 0; i < len; i++) {
        x0 |= ua[i] & eq_mask((uint32_t)i, w);
        x1 |= ua[i] & eq_mask((uint32_t)i, w + 1);
        x2 |= ua[i] & eq_mask((uint32_t)i, w + 2);
    }
    falcon_secure_zero(ua, len * sizeof *ua);
    unsigned __int128 v = ((unsigned __int128)x2 << 64) | ((uint64_t)x1 << 32) | x0;
    return (uint64_t)shr128(v, pos & 31);
}

uint32_t falcon_fi_fits(const uint32_t *a, size_t len, size_t newlen)
{
    /* Alle Wörter ab newlen und das oberste Bit von Wort newlen - 1 gleich dem Vorzeichen. */
    uint32_t s = sign_mask(a, len);
    uint32_t acc = (a[newlen - 1] >> 31) ^ (s & 1u);
    for (size_t i = newlen; i < len; i++) {
        acc |= a[i] ^ s;
    }
    return (uint32_t)(1 - falcon_ct_nonzero(acc));
}

uint32_t falcon_fi_to_i32(int32_t *out, const uint32_t *a, size_t len)
{
    uint32_t s = sign_mask(a, len);
    uint32_t acc = (a[0] >> 31) ^ (s & 1u);
    for (size_t i = 1; i < len; i++) {
        acc |= a[i] ^ s;
    }
    *out = (int32_t)a[0];
    return (uint32_t)(1 - falcon_ct_nonzero(acc));
}

void falcon_fi_set_shifted(uint32_t *r, size_t len, int64_t mant, uint32_t shift)
{
    uint64_t neg = falcon_ct_mask((uint64_t)mant >> 63);
    uint64_t m = ((uint64_t)mant ^ neg) - neg; /* |mant| < 2^63 */
    unsigned __int128 c = shl128(m, shift & 31); /* < 2^94: drei Wörter */
    uint32_t w = shift >> 5;
    uint32_t c0 = (uint32_t)c, c1 = (uint32_t)(c >> 32), c2 = (uint32_t)(c >> 64);
    for (size_t i = 0; i < len; i++) {
        r[i] = (c0 & eq_mask((uint32_t)i, w)) | (c1 & eq_mask((uint32_t)i, w + 1))
               | (c2 & eq_mask((uint32_t)i, w + 2));
    }
    cond_neg(r, r, len, (uint32_t)neg);
}
