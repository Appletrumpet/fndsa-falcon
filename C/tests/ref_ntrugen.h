/*
 * Referenzfassung von NTRUSolve mit variabler Laufzeit, nur für die Tests (Testorakel für ntrusolve.c).
 *
 * Spec-Referenz: §3.8.2, §4.4.3, Alg. 6-7, Gl. 3.25. Polynome mit grossen Koeffizienten sind Felder von
 * falcon_big (bigint.h).
 */
#ifndef FALCON_REF_NTRUGEN_H
#define FALCON_REF_NTRUGEN_H

#include "bigint.h"
#include "datatypes.h"
#include "dd.h"

/* fG - gF = q rekursiv lösen. FALCON_ERR_NONE, wenn es keine Lösung gibt oder die Prüfung am Ende
 * fehlschlägt. Alg. 6, §4.4.3. Variable Laufzeit. */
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
 * kleiner (c: Kondition von (f, g); Dokumentation, Ebene 5). FALCON_ERR_VALUE, wenn |f̂|² + |ĝ|² nicht
 * endlich positiv ist oder die Bitgrösse von (F, G) über 32 Runden nicht kleiner wird (z. B. ein
 * Koeffizient von mu genau 1/2); solve_ntru scheitert dann. Alg. 7, §4.4.3. */
int falcon_reduce(const falcon_big *f, const falcon_big *g, falcon_big *F, falcon_big *G, size_t n);

#endif
