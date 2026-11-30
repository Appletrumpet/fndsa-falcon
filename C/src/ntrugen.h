/*
 * Erzeugung der NTRU-Schlüsselkomponenten f, g, F, G.
 *
 * Spec-Referenz: §3.8.2, §4.4.3, Alg. 5-7, Gl. 3.25, 3.28, 3.29, 3.35.
 *
 * Polynome mit grossen Koeffizienten (solve_ntru, reduce, field_norm) sind Felder von falcon_big.
 */
#ifndef FALCON_NTRUGEN_H
#define FALCON_NTRUGEN_H

#include "bigint.h"
#include "datatypes.h"
#include "dd.h"
#include "sampler.h"

/* f, g, F, G ziehen, prüfen, lösen; bei Misserfolg Neustart. FALCON_ERR_KEYGEN nach 5000 Versuchen. Alg. 5.
 * Konstante Laufzeit (Z2): freigegeben wird nur, ob ein Kandidat verworfen wird. */
int falcon_generate_ntru_keys(int32_t *f, int32_t *g, int32_t *F, int32_t *G, const falcon_params *p,
                              const falcon_rng *rng);

/* Koeffizienten als Summe von 4096/n Ziehungen aus SamplerZ. Alg. 5, Z. 1-6; Gl. 3.29. */
int falcon_sample_short_poly(int32_t *a, const falcon_params *p, const falcon_rng *rng);

/* gamma nach Gl. 3.28 (nicht quadriert); unendlich, wenn der Nenner 0 ist. Ohne Verzweigung. */
double falcon_gram_schmidt_norm(const int32_t *f, const int32_t *g, size_t n, const falcon_params *p);

/* fG - gF = q rekursiv lösen. FALCON_ERR_NONE, wenn es keine Lösung gibt oder die Prüfung am Ende
 * fehlschlägt. Alg. 6, §4.4.3. Variable Laufzeit: keygen verwendet falcon_ct_solve_ntru (ntrusolve.h);
 * diese Fassung (mit reduce, xgcd und bigint.c) dient den Tests als Referenz. */
int falcon_solve_ntru(falcon_big *F, falcon_big *G, const falcon_big *f, const falcon_big *g,
                      size_t n, const falcon_params *p);

/* a0^2 - x*a1^2, n Koeffizienten zu n/2. FALCON_ERR_VALUE bei ungerader Länge oder n < 2. Gl. 3.25. */
int falcon_field_norm(falcon_big *out, const falcon_big *a, size_t n);

/* (d, u, v) mit u*a - v*b = d = gcd(a, b). Alg. 6, Z. 2. */
void falcon_xgcd(falcon_big *d, falcon_big *u, falcon_big *v, const falcon_big *a, const falcon_big *b);

/* c * 2^(-scale) als double-double: |c| auf die obersten 106 Bit abgeschnitten (exakt dargestellt),
 * mit dem Vorzeichen von c; hi und lo einzeln 0, wenn sie unter 2^-1022 lägen. Für Reduce. */
falcon_dd falcon_scaled_dd(const falcon_big *c, size_t scale);

/* x * 2^exp auf die nächste ganze Zahl gerundet, exakt, Hälften vom Nullpunkt weg; x normalisiert
 * und endlich. Für Reduce. */
void falcon_round_dd(falcon_big *out, falcon_dd x, int exp);

/* F, G direkt gegen f, g verkleinern (Babai-Reduktion). k wird in double-double (rund 106 Bit)
 * berechnet, nicht wie in Python in double: Je Runde wird (F, G) um rund 106 - c/2 statt 53 - c/2 Bit
 * kleiner (c: Kondition von (f, g), ENTSCHEIDUNGEN_C.md). FALCON_ERR_VALUE, wenn |f̂|² + |ĝ|² nicht
 * endlich positiv ist oder die Bitgrösse von (F, G) über 32 Runden nicht kleiner wird (z. B. ein
 * Koeffizient von mu genau 1/2); solve_ntru scheitert dann. Alg. 7, §4.4.3. */
int falcon_reduce(const falcon_big *f, const falcon_big *g, falcon_big *F, falcon_big *G, size_t n);

/* G aus der NTRU-Gleichung, zentriert. FALCON_ERR_VALUE, wenn f nicht invertierbar ist. Gl. 3.35. */
int falcon_recompute_G(int32_t *G, const int32_t *f, const int32_t *g, const int32_t *F, size_t n);

#endif
