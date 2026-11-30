/*
 * NTRUSolve mit konstanter Laufzeit (Z2): Bausteine auf Zahlen und Polynomen fester Breite
 * (fixint.h, fixpoly.h). Gleiche Ergebnisse wie die Referenzfassung mit variabler Laufzeit
 * (tests/ref_ntrugen.h: falcon_solve_ntru, falcon_reduce, ...), solange dort Reduce innerhalb der
 * festen Rundenzahl konvergiert. Alg. 6, 7, §4.4.3.
 */
#ifndef FALCON_NTRUSOLVE_H
#define FALCON_NTRUSOLVE_H

#include <stddef.h>
#include <stdint.h>

#include "dd.h"

/* Für a, b > 0 mit höchstens `bits` Bit (bits <= 32 len - 2, öffentlich): 1, wenn gcd(a, b) = 1;
 * dann u a - v b = 1 mit |u| <= b/2, |v| <= a/2, wie Euklid (falcon_xgcd). Sonst 0 und u, v ohne
 * Bedeutung. Binärer ggT mit genau 2 bits Iterationen; die Koeffizienten bleiben beschränkt
 * (0 <= A < b), daher genügt die Breite len. Alg. 6, Z. 2. */
uint32_t falcon_ct_xgcd(uint32_t *u, uint32_t *v, const uint32_t *a, const uint32_t *b, size_t len, uint32_t bits);

/* Wie falcon_scaled_dd für eine Zahl fester Breite, bitgleich; scale geheim. Für Reduce. */
falcon_dd falcon_ct_scaled_dd(const uint32_t *c, size_t len, uint32_t scale);

/* Wie falcon_round_dd (x * 2^exp exakt gerundet, Hälften vom Nullpunkt weg), Ergebnis in klen Wörtern;
 * x und exp geheim, x normalisiert und endlich. 1, wenn das Ergebnis sicher in klen Wörter passt
 * (Schranke über den Exponenten von x: höchstens ein Bit strenger als nötig); sonst 0 und k ohne
 * Bedeutung. klen <= FALCON_FI_MAX_LIMBS - 5. */
uint32_t falcon_ct_round_dd(uint32_t *k, size_t klen, falcon_dd x, int32_t exp);

/* Reduce (Alg. 7) mit genau `rounds` Runden, wie falcon_reduce: k in double-double, Skalierung 350 / 500
 * Bit. Nach k = 0 ändern weitere Runden nichts; daher dasselbe Ergebnis wie falcon_reduce, sobald dieses
 * innerhalb von `rounds` Runden konvergiert. f, g: m Koeffizienten zu flen Wörtern; F, G: zu Flen
 * Wörtern, werden ersetzt. k hat in Runde r höchstens kbits - r progress Bit (mindestens 31): Reduce
 * verkleinert F, G je Runde um mindestens progress Bit, also auch k; progress = 0 hält die Breite fest.
 * tmp: m (Flen + Wörter von kbits + 1) Wörter.
 * 1, wenn |f̂|² + |ĝ|² überall endlich positiv ist, jedes k in seine Breite passt und danach k = 0
 * gilt (konvergiert); sonst 0 (der Aufrufer verwirft dann den Kandidaten). Die Aufrufer wählen Flen
 * so, dass k f hineinpasst. */
uint32_t falcon_ct_reduce(const uint32_t *f, const uint32_t *g, size_t flen, uint32_t *F, uint32_t *G, size_t Flen,
                          uint32_t kbits, uint32_t progress, size_t m, unsigned rounds, uint32_t *tmp);

/* Schranke für ‖f‖² und ‖g‖² in keygen: ‖f‖² + ‖g‖² <= 1,17² q < 16 823 (erster Teil von gamma). */
#define FALCON_KEYGEN_NORM_BOUND 16823u

/* fG - gF = q lösen (Alg. 6) mit konstanter Laufzeit; n = 2^k <= 1024. Die Breiten je Tiefe folgen aus
 * ‖f‖², ‖g‖² <= norm_bound (öffentlich): Auf Tiefe d (m = n / 2^d) gilt für die Koeffizienten der
 * Feldnorm |c| <= (m norm_bound)^(2^(d-1)) (Dokumentation, Ebene 5). 1, wenn gelöst: dieselben F, G wie
 * falcon_solve_ntru, sofern dort Reduce innerhalb der festen Rundenzahl konvergiert und F, G in int32_t
 * passen. Sonst 0 (keine Lösung, Schranke verletzt, Reduce nicht konvergiert oder Werte zu gross); das
 * Ergebnis ist geheim, der Aufrufer gibt nur dieses Bit frei. */
uint32_t falcon_ct_solve_ntru(int32_t *F, int32_t *G, const int32_t *f, const int32_t *g, size_t n, int32_t q,
                              uint64_t norm_bound);

#endif
