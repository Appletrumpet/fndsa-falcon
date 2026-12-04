/* Vergleichsvektoren für den C-kompatiblen Keygen in Rust (COMPAT-PLAN.md, Phase 4).
 *
 * Erzeugt mit der C-Implementierung aus C/ je Parametersatz COUNT Schlüssel aus den Seeds
 * "compat-<n>-<i>" (SHAKE-256-Strom wie ShakeRNG in Python) und schreibt Public Key und Secret
 * Key als Hex. Passt der Schlüssel nicht ins sk-Format, steht dort "-". Dazu max |G|: G steht nicht
 * im sk-Format, Rust verlangt aber wie die Referenz |G| <= 127 (PLAN.md L6).
 *
 * Bauen und starten (aus Rust/, im Docker-Image von C/ct/ctgrind.sh):
 *   sh scripts/gen_compat_vectors.sh
 */
#include <stdio.h>
#include <string.h>

#include "encoding.h"
#include "falcon.h"
#include "params.h"
#include "vectors.h"

#define COUNT 40

static falcon_secret_key sk;
static falcon_public_key pk;

static void hex(const char *key, const uint8_t *b, size_t len)
{
    printf("%s ", key);
    for (size_t i = 0; i < len; i++) {
        printf("%02x", b[i]);
    }
    printf("\n");
}

int main(void)
{
    static uint8_t pk_bytes[FALCON_MAX_PK_BYTES], sk_bytes[FALCON_MAX_SK_BYTES];
    const falcon_params *sets[2] = {&FALCON_512, &FALCON_1024};

    printf("# Erzeugt von Rust/scripts/compat_vectors.c mit der C-Implementierung\n");
    for (int s = 0; s < 2; s++) {
        const falcon_params *p = sets[s];
        for (int i = 0; i < COUNT; i++) {
            char seed[64];
            int len = snprintf(seed, sizeof seed, "compat-%zu-%d", p->n, i);
            falcon_shake256_ctx ctx;
            falcon_rng rng = shake_rng(&ctx, (const uint8_t *)seed, (size_t)len);
            if (falcon_keygen(&sk, &pk, p, &rng) != FALCON_OK) {
                fprintf(stderr, "keygen %s fehlgeschlagen\n", seed);
                return 1;
            }
            size_t pk_len = 0, sk_len = 0;
            if (falcon_encode_pk(pk_bytes, &pk_len, pk.h, p->n) != FALCON_OK) {
                return 1;
            }
            int32_t gmax = 0;
            for (size_t k = 0; k < p->n; k++) {
                int32_t a = sk.G[k] < 0 ? -sk.G[k] : sk.G[k];
                gmax = a > gmax ? a : gmax;
            }
            printf("seed %s\n", seed);
            printf("gmax %d\n", (int)gmax);
            hex("pk", pk_bytes, pk_len);
            if (falcon_encode_sk(sk_bytes, &sk_len, sk.f, sk.g, sk.F, p->n) == FALCON_OK) {
                hex("sk", sk_bytes, sk_len);
            } else {
                printf("sk -\n");
            }
        }
    }
    return 0;
}
