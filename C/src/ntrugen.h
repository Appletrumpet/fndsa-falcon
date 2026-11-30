/*
 * Erzeugung der NTRU-Schlüsselkomponenten f, g, F, G.
 *
 * Spec-Referenz: §3.8.2, §4.4.3, Alg. 5-7, Gl. 3.25, 3.28, 3.29, 3.35.
 *
 * NTRUSolve mit konstanter Laufzeit steht in ntrusolve.h; die frühere Fassung mit grossen Ganzzahlen
 * (solve_ntru, reduce, field_norm, xgcd) dient nur noch den Tests als Referenz (tests/ref_ntrugen.h).
 */
#ifndef FALCON_NTRUGEN_H
#define FALCON_NTRUGEN_H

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

/* G aus der NTRU-Gleichung, zentriert. FALCON_ERR_VALUE, wenn f nicht invertierbar ist. Gl. 3.35. */
int falcon_recompute_G(int32_t *G, const int32_t *f, const int32_t *g, const int32_t *F, size_t n);

#endif
