/*
 * Ganze Zahlen fester Breite für keygen mit konstanter Laufzeit (Z2).
 *
 * Eine Zahl ist ein Feld von len Wörtern zu 32 Bit, niederwertige zuerst, im Zweierkomplement
 * (Wert modulo 2^(32 len), oberstes Bit = Vorzeichen). Die Länge ist öffentlich und hängt nur von n
 * und der Rekursionstiefe ab, nie von den Werten. Alle Funktionen laufen ohne Verzweigung und ohne
 * Speicherzugriff, der von den Werten abhängt; auch geheime Schiebeweiten werden in festen Schritten
 * verarbeitet. Ergebnisse, die nicht in die Breite passen, werden modulo 2^(32 len) abgeschnitten;
 * die Aufrufer wählen die Breiten so, dass das nicht vorkommt (oder prüfen es selbst).
 *
 * Wo nicht anders vermerkt, darf das Ergebnis mit einem Operanden übereinstimmen.
 */
#ifndef FALCON_FIXINT_H
#define FALCON_FIXINT_H

#include <stddef.h>
#include <stdint.h>

/* Grösste Länge, die keygen braucht (Falcon-1024), mit Reserve. */
#define FALCON_FI_MAX_LIMBS 512

void falcon_fi_from_i32(uint32_t *x, size_t len, int32_t v);

void falcon_fi_add(uint32_t *r, const uint32_t *a, const uint32_t *b, size_t len);
void falcon_fi_sub(uint32_t *r, const uint32_t *a, const uint32_t *b, size_t len);
void falcon_fi_neg(uint32_t *r, const uint32_t *a, size_t len);

/* p = a * b mit Vorzeichen, exakt in alen + blen Wörtern. p darf a und b nicht überlappen. */
void falcon_fi_mul_signed(uint32_t *p, const uint32_t *a, size_t alen, const uint32_t *b, size_t blen);

/* r += p (sub = 0) bzw. r -= p (sub = lauter Einsen), p auf rlen Wörter vorzeichenerweitert oder
 * gekürzt, modulo 2^(32 rlen). */
void falcon_fi_acc(uint32_t *r, size_t rlen, const uint32_t *p, size_t plen, uint32_t sub);

/* r = a, auf rlen Wörter vorzeichenerweitert oder gekürzt; r darf a sein, beim Verlängern auch
 * hinter a und beim Kürzen vor a beginnen (überlappend). */
void falcon_fi_resize(uint32_t *r, size_t rlen, const uint32_t *a, size_t alen);

/* Jeweils 1 oder 0. */
uint32_t falcon_fi_is_neg(const uint32_t *a, size_t len);
uint32_t falcon_fi_is_zero(const uint32_t *a, size_t len);
uint32_t falcon_fi_abs_lt(const uint32_t *a, const uint32_t *b, size_t len); /* |a| < |b| */

/* Anzahl Bits von |a|; 0 für a = 0. */
uint32_t falcon_fi_bit_length(const uint32_t *a, size_t len);

/* Bits pos bis pos + 63 von |a| (pos geheim; Bits über der Länge sind 0). */
uint64_t falcon_fi_abs_bits64(const uint32_t *a, size_t len, uint32_t pos);

/* 1, wenn a mit Vorzeichen in newlen <= len Wörter passt. */
uint32_t falcon_fi_fits(const uint32_t *a, size_t len, size_t newlen);

/* 1, wenn a in int32_t passt; *out erhält immer das unterste Wort. */
uint32_t falcon_fi_to_i32(int32_t *out, const uint32_t *a, size_t len);

/* r = mant * 2^shift (shift geheim), |mant| < 2^63; Bits über der Länge fallen weg. */
void falcon_fi_set_shifted(uint32_t *r, size_t len, int64_t mant, uint32_t shift);

#endif
