/* Tests für dd.h: double-double gegen exakte Rechnung mit grossen Ganzzahlen (ohne Python-Vektoren).
 *
 * Ein double wird exakt als x * 2^TEST_EXACT_SCALE in einer grossen Zahl dargestellt (vectors.h);
 * Summen, Produkte und Quotienten werden damit exakt nachgerechnet und der Fehler gegen eine
 * Schranke geprüft. */
#include <math.h>

#include "dd.h"
#include "vectors.h"

/* Ergebnis normalisiert: hi ist hi + lo, auf double gerundet (|lo| <= ulp(hi) / 2). */
static int normalized(falcon_dd x)
{
    return x.hi + x.lo == x.hi;
}

/* xorshift64*, fester Startwert: die Tests sind wiederholbar. */
static uint64_t rng_state = 0x9E3779B97F4A7C15u;

static uint64_t next_u64(void)
{
    rng_state ^= rng_state >> 12;
    rng_state ^= rng_state << 25;
    rng_state ^= rng_state >> 27;
    return rng_state * 0x2545F4914F6CDD1Du;
}

/* Zufälliger double mit voller Mantisse, Vorzeichen und Exponent in [emin, emax]. */
static double random_double(int emin, int emax)
{
    uint64_t r = next_u64();
    double m = (double)((r >> 11) | ((uint64_t)1 << 52)) * 0x1p-53; /* [0.5, 1) */
    int e = emin + (int)(next_u64() % (uint64_t)(emax - emin + 1));
    double x = ldexp(m, e);
    return (r & 1u) ? -x : x;
}

/* Zufälliger normalisierter double-double um 2^e. */
static falcon_dd random_dd(int emin, int emax)
{
    double hi = random_double(emin, emax);
    int e;
    (void)frexp(hi, &e);
    double lo = random_double(e - 53 - 1, e - 53 - 1);
    return falcon_dd_quick_two_sum(hi, lo);
}

#define RUNS 20000

static void test_error_free(void)
{
    falcon_big x, y, want, got, t;
    falcon_big *all[] = {&x, &y, &want, &got, &t};
    for (size_t i = 0; i < sizeof all / sizeof all[0]; i++) {
        falcon_big_init(all[i]);
    }

    for (int i = 0; i < RUNS; i++) {
        /* Exponenten nahe beieinander (Auslöschung) und weit auseinander. */
        int spread = (i % 4 == 0) ? 120 : 8;
        double a = random_double(-300, 300);
        int ea;
        (void)frexp(a, &ea);
        double b = random_double(ea - spread, ea + (i % 2 ? spread : 0));
        if (i % 7 == 0) {
            b = -a * (1.0 + 0x1p-40);
        }

        falcon_dd s = falcon_dd_two_sum(a, b);
        double_to_big(&x, a);
        double_to_big(&y, b);
        falcon_big_add(&want, &x, &y);
        dd_to_big(&got, s);
        CHECK(s.hi == a + b, "two_sum: hi = fl(a + b), Fall %d", i);
        CHECK(falcon_big_cmp(&got, &want) == 0, "two_sum exakt, Fall %d", i);

        double big = fabs(a) >= fabs(b) ? a : b, small = fabs(a) >= fabs(b) ? b : a;
        falcon_dd q = falcon_dd_quick_two_sum(big, small);
        dd_to_big(&got, q);
        CHECK(falcon_big_cmp(&got, &want) == 0, "quick_two_sum exakt, Fall %d", i);

        double c = random_double(-400, 400), d = random_double(-400, 400);
        falcon_dd p = falcon_dd_two_prod(c, d);
        double_to_big(&x, c);
        double_to_big(&y, d);
        falcon_big_mul(&want, &x, &y);
        dd_to_big(&got, p);
        falcon_big_shl(&got, &got, TEST_EXACT_SCALE); /* gegen x * y mit doppelter Skalierung */
        CHECK(p.hi == c * d, "two_prod: hi = fl(c * d), Fall %d", i);
        CHECK(falcon_big_cmp(&got, &want) == 0, "two_prod exakt, Fall %d", i);
    }

    /* Rand des zugesicherten Bereichs: |a|, |b| < 2^995 (Dekker-Split ohne Überlauf). */
    double edge[] = {0x1.fffffffffffffp994, -0x1.0000000000001p994, 0x1.8p-400, 0x1.123456789abcdp900};
    double other[] = {0x1.fffffffffffffp-10, -0x1.0000000000001p-3, 0x1.8p+0, 0x1.123456789abcdp20};
    for (size_t i = 0; i < 4; i++) {
        for (size_t j = 0; j < 4; j++) {
            double c = edge[i], d = other[j];
            falcon_dd p = falcon_dd_two_prod(c, d);
            double_to_big(&x, c);
            double_to_big(&y, d);
            falcon_big_mul(&want, &x, &y);
            dd_to_big(&got, p);
            falcon_big_shl(&got, &got, TEST_EXACT_SCALE);
            CHECK(falcon_big_cmp(&got, &want) == 0, "two_prod am Rand, %zu %zu", i, j);
        }
    }

    for (size_t i = 0; i < sizeof all / sizeof all[0]; i++) {
        falcon_big_free(all[i]);
    }
}

static void test_arithmetic(void)
{
    falcon_big x, y, want, got, t;
    falcon_big *all[] = {&x, &y, &want, &got, &t};
    for (size_t i = 0; i < sizeof all / sizeof all[0]; i++) {
        falcon_big_init(all[i]);
    }

    for (int i = 0; i < RUNS; i++) {
        falcon_dd a = random_dd(-300, 300);
        int ea;
        (void)frexp(a.hi, &ea);
        int spread = (i % 4 == 0) ? 150 : 10;
        falcon_dd b = random_dd(ea - spread, ea + (i % 2 ? spread : 0));
        if (i % 5 == 0) {
            /* Starke Auslöschung: b = -a bis auf die unteren Bits. */
            b = falcon_dd_quick_two_sum(-a.hi, -a.lo * 0.75);
        }
        dd_to_big(&x, a);
        dd_to_big(&y, b);

        falcon_dd s = falcon_dd_add(a, b);
        falcon_big_add(&want, &x, &y);
        dd_to_big(&got, s);
        CHECK(rel_error_ok(&got, &want, 104), "add: Fehler > 2^-104, Fall %d", i);
        CHECK(normalized(s), "add normalisiert, Fall %d", i);

        falcon_dd d = falcon_dd_sub(a, b);
        falcon_big_sub(&want, &x, &y);
        dd_to_big(&got, d);
        CHECK(rel_error_ok(&got, &want, 104), "sub: Fehler > 2^-104, Fall %d", i);
        CHECK(normalized(d), "sub normalisiert, Fall %d", i);

        falcon_dd c = random_dd(-400, 400), e = random_dd(-400, 400);
        dd_to_big(&x, c);
        dd_to_big(&y, e);
        falcon_dd p = falcon_dd_mul(c, e);
        falcon_big_mul(&want, &x, &y);
        dd_to_big(&got, p);
        falcon_big_shl(&got, &got, TEST_EXACT_SCALE);
        CHECK(rel_error_ok(&got, &want, 103), "mul: Fehler > 2^-103, Fall %d", i);
        CHECK(normalized(p), "mul normalisiert, Fall %d", i);

        /* q = c / e: Rest q * e - c relativ zu c. */
        falcon_dd q = falcon_dd_div(c, e);
        dd_to_big(&t, q);
        falcon_big_mul(&got, &t, &y);
        falcon_big_shl(&want, &x, TEST_EXACT_SCALE);
        CHECK(rel_error_ok(&got, &want, 104), "div: Fehler > 2^-104, Fall %d", i);
        CHECK(normalized(q), "div normalisiert, Fall %d", i);

        falcon_dd h = falcon_dd_half(c);
        CHECK(h.hi == c.hi * 0.5 && h.lo == c.lo * 0.5, "half exakt, Fall %d", i);
        falcon_dd n = falcon_dd_neg(c);
        CHECK(n.hi == -c.hi && n.lo == -c.lo, "neg, Fall %d", i);
    }

    /* Feste Fälle. */
    falcon_dd one = falcon_dd_from_double(1.0), zero = falcon_dd_from_double(0.0);
    CHECK(one.hi == 1.0 && one.lo == 0.0, "from_double(1)");
    falcon_dd a = random_dd(-10, 10);
    falcon_dd r = falcon_dd_add(a, falcon_dd_neg(a));
    CHECK(r.hi == 0.0 && r.lo == 0.0, "a + (-a) = 0");
    r = falcon_dd_add(a, zero);
    CHECK(r.hi == a.hi && r.lo == a.lo, "a + 0 = a");
    r = falcon_dd_mul(a, one);
    CHECK(r.hi == a.hi && r.lo == a.lo, "a * 1 = a");
    r = falcon_dd_div(a, one);
    CHECK(r.hi == a.hi && r.lo == a.lo, "a / 1 = a");
    r = falcon_dd_div(falcon_dd_from_double(1.0), falcon_dd_from_double(3.0));
    CHECK(r.hi == 1.0 / 3.0 && fabs(r.lo - 0x1.5555555555555p-56) <= 0x1p-108, "1/3");

    for (size_t i = 0; i < sizeof all / sizeof all[0]; i++) {
        falcon_big_free(all[i]);
    }
}

int main(void)
{
    test_error_free();
    test_arithmetic();
    return test_summary("dd");
}
