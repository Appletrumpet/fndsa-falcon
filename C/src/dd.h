/*
 * Zahlen aus zwei double (double-double, rund 106 Bit Genauigkeit), für Reduce in NTRUSolve.
 *
 * Mit 53 Bit verkleinert eine Runde von Reduce (F, G) nur um rund 53 - c/2 Bit, c = log2 der
 * Spanne von |f̂|² + |ĝ|² über die FFT-Werte; mit double-double um rund 106 - c/2 Bit (Messung in
 * der Dokumentation, Ebene 5). Der Wert ist hi + lo mit |lo| <= ulp(hi) / 2.
 *
 * Nur Addition, Multiplikation und Division der Gleitkommaeinheit, ohne Verzweigung (wie sign für
 * Z2). Kein FMA: der Fehler des Produkts kommt aus dem Split nach Dekker, und jede Operation wird
 * einzeln gerundet (Übersetzung mit -ffp-contract=off), damit die Ergebnisse überall gleich sind.
 *
 * Zugesicherter Bereich: |hi| < 2^995 (sonst läuft der Split über), Ergebnisse ohne Unterlauf
 * in den subnormalen Bereich; sonst geht Genauigkeit verloren.
 */
#ifndef FALCON_DD_H
#define FALCON_DD_H

typedef struct {
    double hi;
    double lo;
} falcon_dd;

static inline falcon_dd falcon_dd_from_double(double x)
{
    falcon_dd r = {x, 0.0};
    return r;
}

/* a + b exakt als hi + lo, für beliebige a, b (Knuth). */
static inline falcon_dd falcon_dd_two_sum(double a, double b)
{
    double s = a + b;
    double bb = s - a;
    double e = (a - (s - bb)) + (b - bb);
    falcon_dd r = {s, e};
    return r;
}

/* a + b exakt als hi + lo, falls |a| >= |b| oder a = 0 (Dekker). */
static inline falcon_dd falcon_dd_quick_two_sum(double a, double b)
{
    double s = a + b;
    double e = b - (s - a);
    falcon_dd r = {s, e};
    return r;
}

/* a = hi + lo mit je höchstens 26 Bit Mantisse (Dekker, 2^27 + 1). */
static inline void falcon_dd_split(double a, double *hi, double *lo)
{
    double t = 134217729.0 * a;
    *hi = t - (t - a);
    *lo = a - *hi;
}

/* a * b exakt als hi + lo (Dekker, ohne FMA). */
static inline falcon_dd falcon_dd_two_prod(double a, double b)
{
    double p = a * b;
    double ah, al, bh, bl;
    falcon_dd_split(a, &ah, &al);
    falcon_dd_split(b, &bh, &bl);
    double e = ((ah * bh - p) + ah * bl + al * bh) + al * bl;
    falcon_dd r = {p, e};
    return r;
}

/* Relativer Fehler höchstens 3 * 2^-106, auch bei Auslöschung. */
static inline falcon_dd falcon_dd_add(falcon_dd a, falcon_dd b)
{
    falcon_dd s = falcon_dd_two_sum(a.hi, b.hi);
    falcon_dd t = falcon_dd_two_sum(a.lo, b.lo);
    s.lo += t.hi;
    s = falcon_dd_quick_two_sum(s.hi, s.lo);
    s.lo += t.lo;
    return falcon_dd_quick_two_sum(s.hi, s.lo);
}

static inline falcon_dd falcon_dd_neg(falcon_dd a)
{
    falcon_dd r = {-a.hi, -a.lo};
    return r;
}

static inline falcon_dd falcon_dd_sub(falcon_dd a, falcon_dd b)
{
    return falcon_dd_add(a, falcon_dd_neg(b));
}

/* a.lo * b.lo fällt weg (unter 2^-106 relativ); relativer Fehler unter 2^-103. */
static inline falcon_dd falcon_dd_mul(falcon_dd a, falcon_dd b)
{
    falcon_dd p = falcon_dd_two_prod(a.hi, b.hi);
    p.lo += a.hi * b.lo + a.lo * b.hi;
    return falcon_dd_quick_two_sum(p.hi, p.lo);
}

/* a / b: drei Teilquotienten aus hi, jeder Rest exakt nachgerechnet; relativer Fehler unter 2^-104
 * (ohne den dritten 2^-103); b.hi != 0. */
static inline falcon_dd falcon_dd_div(falcon_dd a, falcon_dd b)
{
    double q1 = a.hi / b.hi;
    falcon_dd r = falcon_dd_sub(a, falcon_dd_mul(falcon_dd_from_double(q1), b));
    double q2 = r.hi / b.hi;
    r = falcon_dd_sub(r, falcon_dd_mul(falcon_dd_from_double(q2), b));
    double q3 = r.hi / b.hi;
    falcon_dd q = falcon_dd_quick_two_sum(q1, q2);
    return falcon_dd_add(q, falcon_dd_from_double(q3));
}

/* a / 2, exakt (ohne Unterlauf). */
static inline falcon_dd falcon_dd_half(falcon_dd a)
{
    falcon_dd r = {a.hi * 0.5, a.lo * 0.5};
    return r;
}

/* Komplexe Zahl aus zwei double-double, für die FFT in Reduce. */
typedef struct {
    falcon_dd re;
    falcon_dd im;
} falcon_dd_cplx;

static inline falcon_dd_cplx falcon_ddc_add(falcon_dd_cplx a, falcon_dd_cplx b)
{
    falcon_dd_cplx r = {falcon_dd_add(a.re, b.re), falcon_dd_add(a.im, b.im)};
    return r;
}

static inline falcon_dd_cplx falcon_ddc_sub(falcon_dd_cplx a, falcon_dd_cplx b)
{
    falcon_dd_cplx r = {falcon_dd_sub(a.re, b.re), falcon_dd_sub(a.im, b.im)};
    return r;
}

/* (ac - bd, ad + bc) wie falcon_c_mul. */
static inline falcon_dd_cplx falcon_ddc_mul(falcon_dd_cplx a, falcon_dd_cplx b)
{
    falcon_dd_cplx r = {falcon_dd_sub(falcon_dd_mul(a.re, b.re), falcon_dd_mul(a.im, b.im)),
                        falcon_dd_add(falcon_dd_mul(a.re, b.im), falcon_dd_mul(a.im, b.re))};
    return r;
}

static inline falcon_dd_cplx falcon_ddc_adj(falcon_dd_cplx a)
{
    falcon_dd_cplx r = {a.re, falcon_dd_neg(a.im)};
    return r;
}

static inline falcon_dd_cplx falcon_ddc_half(falcon_dd_cplx a)
{
    falcon_dd_cplx r = {falcon_dd_half(a.re), falcon_dd_half(a.im)};
    return r;
}

#endif
