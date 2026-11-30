/*
 * Polynome in Z[x]/(x^m + 1) mit Koeffizienten fester Breite (fixint.h), für keygen mit konstanter
 * Laufzeit (Z2). Ein Polynom sind m Koeffizienten zu je len Wörtern; Koeffizient i beginnt bei
 * a + i * len. Breiten und m sind öffentlich; die Rechnung verzweigt nur auf ihnen.
 *
 * Gleiche Operationen wie poly.c und falcon_field_norm (Spec §3.1, Gl. 3.20, 3.25, Alg. 6 Z. 11-12).
 * Ausgabe und Eingaben dürfen sich nicht überlappen, ausser bei resize und sub.
 */
#ifndef FALCON_FIXPOLY_H
#define FALCON_FIXPOLY_H

#include <stddef.h>
#include <stdint.h>

#include "fixint.h"

void falcon_fp_from_ints(uint32_t *out, size_t len, const int32_t *a, size_t m);

/* Jeden Koeffizienten auf olen Wörter bringen (vorzeichenerweitert oder gekürzt); out darf a sein. */
void falcon_fp_resize(uint32_t *out, size_t olen, const uint32_t *a, size_t alen, size_t m);

/* out = a - b, gleiche Breite; out darf a oder b sein. */
void falcon_fp_sub(uint32_t *out, const uint32_t *a, const uint32_t *b, size_t len, size_t m);

/* out = a * b mit x^m = -1, Koeffizienten modulo 2^(32 olen); alen + blen + 2 <= 2 FALCON_FI_MAX_LIMBS,
 * m <= 2^31. Karatsuba bis zu Teilen von KARATSUBA_LEAF Koeffizienten, darunter die Schulmethode. */
void falcon_fp_mul(uint32_t *out, size_t olen, const uint32_t *a, size_t alen, const uint32_t *b, size_t blen,
                   size_t m);

/* Dasselbe nach der Schulmethode (m² Produkte); Referenz für die Tests. */
void falcon_fp_mul_school(uint32_t *out, size_t olen, const uint32_t *a, size_t alen, const uint32_t *b,
                          size_t blen, size_t m);

/* a0^2 - x a1^2 (m Koeffizienten zu m/2), m >= 2 gerade. Gl. 3.25. */
void falcon_fp_field_norm(uint32_t *out, size_t olen, const uint32_t *a, size_t alen, size_t m);

/* a(x) zu a(x^2): h Koeffizienten zu 2h. */
void falcon_fp_lift(uint32_t *out, size_t olen, const uint32_t *a, size_t alen, size_t h);

/* a(x) zu a(-x). */
void falcon_fp_galois_conjugate(uint32_t *out, size_t olen, const uint32_t *a, size_t alen, size_t m);

#endif
