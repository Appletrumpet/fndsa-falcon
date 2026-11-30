# FN-DSA (Falcon) in C – Ebene 5 der Dokumentation

C11-Implementierung von Falcon-512 und Falcon-1024 nach Spec v1.2, ohne
Abhängigkeiten ausser der C-Standardbibliothek (SHAKE-256 nach FIPS 202 und
grosse Ganzzahlen sind eigene Module). Ausgangspunkt war die Python-Version
(`../Python`); C rechnet bitgleich mit ihr und erzeugt aus denselben
Zufallsbytes dieselben Signaturen und fast immer dieselben Schlüssel (Reduce
rechnet in C mit double-double statt double). Schlüsselerzeugung, Laden
des Secret Key und Signieren laufen mit konstanter Laufzeit auf geheimen
Daten. Entscheidungen, Befunde und Messungen stehen in der Dokumentation,
Kapitel „Ebene 5: Umsetzung in C“.

## Verwendung

```c
#include "encoding.h"
#include "falcon.h"

static falcon_secret_key sk; /* rund 300 KB (Baum), deshalb nicht auf dem Stack */

const falcon_params *p = &FALCON_512;       /* oder &FALCON_1024 */
falcon_public_key pk;
falcon_signature sig;

falcon_keygen_system(&sk, &pk, p);          /* Zufall aus /dev/urandom */
falcon_sign_system(&sig, &sk, msg, msg_len, p);
int ok = falcon_verify(&pk, msg, msg_len, &sig, p);   /* 1 = gültig */
falcon_secret_key_clear(&sk);
```

Mit `falcon_keygen` und `falcon_sign` kommt der Zufall aus einer eigenen
Quelle (`falcon_rng` in `sampler.h`). Byteformate nach §3.11 in
`encoding.h`: `falcon_encode_pk`/`decode_pk`, `encode_sk`/`decode_sk`,
`encode_sig`/`decode_sig`; `falcon_load_secret_key` lädt einen Secret Key
aus Bytes. Die Funktionen geben `FALCON_OK` oder einen negativen Fehlercode
zurück (`params.h`).

Zum Einbinden genügen `src/*.c` mit `-Isrc`. Die Option
`-ffp-contract=off` ist zwingend (jede Gleitkommaoperation einzeln gerundet),
`-ffast-math` verboten.

## Bauen und testen

```bash
cd C
make test           # alle Tests, -O0 mit AddressSanitizer und UBSan
make test-release   # alle Tests mit -O2
make bench          # Laufzeiten nach dem gemeinsamen Messprotokoll (Rust/PLAN.md 5.2)
make clean
```

Entwickelt und gemessen auf macOS (Apple M3, Apple clang); `ctgrind`
übersetzt mit gcc unter Linux. Die Tests lesen die
gemeinsamen Testdaten aus `../Python/data`: Vektoren aus der
Python-Version, die NIST-KAT-Dateien und die Sampler-Vektoren aus dem
Falcon-Paket.

## Konstante Laufzeit prüfen

```bash
sh ct/ctgrind.sh          # Valgrind in einem Linux-Container (Docker), Standard -O2
sh ct/ctgrind.sh -O0
make dudect               # Zeitmessung nach dudect
make dudect DIT=1         # mit DIT-Flag (aarch64 ab Armv8.4)
```

`ctgrind` markiert alle geheimen Zufallsbytes für Valgrind als „nicht
initialisiert“ und meldet jede Verzweigung und Adresse, die davon abhängt;
das Protokoll liegt danach in `build/ctgrind.log`. `dudect` misst die
Laufzeit direkt und findet so auch Instruktionen mit variabler Dauer.
Stand: beide ohne Befund auf dem Apple M3; die Prüfung auf x86-64 steht aus.

Auf aarch64 setzen `keygen`, `load_secret_key` und `sign` für die Dauer des
Aufrufs das DIT-Flag (Data Independent Timing), falls der Prozessor es kann
(`dit.c`).

## Laufzeiten

Apple M3, Median, ein Thread, Apple clang mit `-O2`:

| Operation | Falcon-512 | Falcon-1024 |
|---|---|---|
| Keygen | 34 ms | 120 ms |
| Secret Key laden | 93 µs | 195 µs |
| Sign | 233 µs | 466 µs |
| Verify | 18 µs | 37 µs |

Keygen schwankt stark mit der Zahl verworfener Kandidaten. Vergleich mit
Python und Rust in der Dokumentation.

## Aufbau

| Ordner | Inhalt |
|---|---|
| `src/` | die Implementierung: je ein Modul wie in Python (`params`, `modq`, `poly`, `fft`, `hashing`, `encoding`, `sampler`, `ntrugen`, `tree`, `ffsampling`, `falcon`), dazu `shake256`, `ct.h` (konstante Laufzeit, Löschen), `dit`, `dd.h` (double-double), `fixint`, `fixpoly` und `ntrusolve` (NTRUSolve mit konstanter Laufzeit) |
| `tests/` | ein Testprogramm je Modul; dazu `vectors.c` (Testdaten lesen) und die Fassungen mit variabler Laufzeit `bigint.c`, `ref_poly.c`, `ref_ntrugen.c`, die nur noch als Vergleich in den Tests dienen |
| `ct/` | Prüfung der konstanten Laufzeit (`ctgrind`, `dudect`) |
| `bench/` | Laufzeitmessung |
| `scripts/` | `gen_fft_dd_table.py` erzeugt `src/fft_dd_table.h` |

Die übrigen Tabellen in `src/` (`fft_table.h`, `ntt_table.h`,
`sampler_table.h`) erzeugt `Python/scripts/gen_c_tables.py` aus der
Python-Version, damit die Werte bitgleich sind. Keine der Tabellen von Hand
ändern.

Die Web-Oberfläche (`../UI`) übersetzt `src/` mit Emscripten nach
WebAssembly; dort gelten die Prüfungen der konstanten Laufzeit nicht.
