# Plan: Keygen in Rust mit denselben Schlüsseln wie C und Python

Stand: 4.12.2026. Umgesetzt (Phasen 1–5 und 7), Ergebnisse in
Abschnitt 11.

Ziel: Ein zweiter Keygen-Weg in Rust, der aus demselben Seed **byte-genau
denselben Schlüssel** (f, g, F, G, h) erzeugt wie `falcon_keygen` in C und
`falcon.keygen` in Python, und dabei auf geheimen Daten mit konstanter Laufzeit
läuft. Der bisherige Weg (`keygen_from_seed`, Referenz/NIST-KAT, L10) bleibt
unverändert und bleibt der Standard.

Nicht Ziel: gleiche **Signaturen** wie C und Python. Sign bleibt beim
strengen BerExp (L7) und ChaCha20; Signaturen sind ohnehin zufällig, alle
drei prüfen sich gegenseitig.

---

## 1. Warum die Schlüssel heute verschieden sind

| Schritt | C / Python | Rust heute (Referenz) |
|---|---|---|
| Zufall | SHAKE-256(seed) als fortlaufender Bytestrom (`ShakeRNG`) | SHAKE-256(seed), 64-Bit-Werte little-endian |
| f, g ziehen | je Koeffizient Summe von 4096/n SamplerZ(0, σ\*), σ\* = 1,17·√(q/8192) | Tabellen-Gauss (`poly_small_mkgauss`), Neuziehen einzelner Koeffizienten |
| BerExp | bricht nach dem ersten entscheidenden Byte ab (1–8 Bytes) | streng konstant, immer 8 Bytes (L7) |
| Prüfungen | invertierbar mod q, dann γ ≤ 1,17·√q, dann NTRUSolve | FG_BITS, ‖(g,−f)‖², γ², h, NTRUSolve mit \|F\|,\|G\| ≤ 127 |
| NTRUSolve | C: feste Wortbreiten, `ct_xgcd`, Reduce in double-double mit fester Rundenzahl | Referenz: RNS/NTT, Reduce mit `fft_ref` |
| Speicherbarkeit | Schlüssel mit \|F\| > 127 wird behalten (nur nicht speicherbar) | wird verworfen (L6) |

Jede Zeile allein reicht schon, damit ein anderer Schlüssel herauskommt. Der
neue Weg muss also **alle** Zeilen wie C machen.

**Massstab ist C, nicht Python.** C rechnet bitgleich mit Python, aber laut
`C/README.md` erzeugt es nur „fast immer“ dieselben Schlüssel: Reduce rechnet
in C mit double-double statt double. Auf den Vektoren `flow.keygen` stimmen
beide überein. Rust bildet C nach; wo C und Python in seltenen Fällen
auseinanderliegen, stimmt Rust mit C überein. C ist auch die Vorlage mit
konstanter Laufzeit, Python nicht.

## 2. Was Rust schon kann

- `fpr` rundet korrekt; FFT (`fft.rs`, Tabelle aus Python), SamplerZ, x/z
  und ApproxExp sind **bitgleich** mit den Python-Vektoren (PLAN.md 3.3).
- BaseSampler liest 9 Bytes wie `falcon_uniform_bits(72)`.
- `RandomSource::ber_u64(z)` ist schon der Haken für einen anderen
  Byteverbrauch in BerExp (heute nur im Test `Replay`).
- NTT mod q (`modq.rs`) für die Prüfung „invertierbar“ und für h = g/f.
- SHAKE-256 (`sha3`), `SigningKey::from_polys`.

Neu zu bauen ist also vor allem: der Bytestrom mit Pythons BerExp-Verbrauch,
die Summe von SamplerZ, die γ-Formel von C und **NTRUSolve von C**.

## 3. Der eine echte Konflikt: BerExp und konstante Laufzeit

Alg. 14 vergleicht die Zufallsbytes mit z von oben und hört beim ersten
Unterschied auf. Verbraucht werden k ∈ {1, …, 8} Bytes, und k hängt von z ab,
z hängt vom gezogenen Wert ab (geheim). Danach liest der nächste Aufruf ab
einer um k verschobenen Stelle im Strom. Für byte-gleiche Schlüssel muss Rust
**genau k** Bytes verbrauchen, sonst verschiebt sich alles Folgende.

Streng konstant (L7) ist das nicht zu haben:
- Die Stelle im Strom wäre geheim. Lesen an einer geheimen Stelle ohne
  Verzweigung heisst, jedes Mal den ganzen möglichen Bereich abzutasten. Der
  Bereich wächst mit jeder Runde um bis zu 7 Bytes; bei rund 10⁵ SamplerZ-
  Runden pro Schlüssel wird das quadratisch und unbrauchbar langsam.
- Auch die Menge an SHAKE-Ausgabe, die am Ende gebraucht wird, hängt von der
  Summe der k ab; sie ist nur mit unbegrenztem Vorrat zu verbergen.

**Vorschlag (Entscheidung K1):** k ohne Verzweigung berechnen (Index des
ersten verschiedenen Bytes über Masken, alle 8 Bytes werden angeschaut) und
**nur k freigeben** (`declassify`), dann genau k Bytes verbrauchen. Das
Vergleichsergebnis selbst (u < z) bleibt geheim und wird wie bisher als Maske
geliefert. Das ist genau das, was die Spezifikation in Alg. 14, Zeile 9
erlaubt, was C (`sampler.c:104–122`, Z2-Ausnahme), Python und die Referenz
machen.

Was dabei durchsickert (für die Doku): k > 1 kommt nur vor, wenn das oberste
Zufallsbyte gleich dem obersten Byte von z ist, also mit Wahrscheinlichkeit
etwa 1/256 je Runde. Dann verrät k die oberen Bytes von z und damit grob x,
also die Grösse von z0 der laufenden Runde. Beim Keygen wird jede Stichprobe
mit 4096/n weiteren zu einem Koeffizienten summiert; der Angreifer erfährt
von einzelnen Summanden einige Bits. Das ist dieselbe Menge wie in C.

Diese Ausnahme gilt **nur** im neuen Keygen-Weg. Sign und der
Referenz-Keygen bleiben streng konstant (L7 unverändert).

Verworfen: ein strenger Weg, bei dem nur die Summe der k je Kandidat
freigegeben wird. Er bräuchte einen Lesepuffer mit Abtasten über den ganzen
möglichen Versatz und wäre um Grössenordnungen langsamer, bei kaum weniger
Leck.

## 4. Ablauf des neuen Wegs (nach `C/src/ntrugen.c`, `falcon.c`)

1. `ShakeStream::new(seed)`: SHAKE-256 über den Seed (beliebige Länge wie in
   C/Python; die Oberfläche nutzt 48 Bytes), Bytes fortlaufend wie
   `ShakeRNG.random_bytes`. Implementiert `RandomSource`:
   - `fill`: nächste Bytes, öffentliche Anzahl.
   - `ber_u64(z)`: 8 Bytes **vorausschauen**, k nach Abschnitt 3 bestimmen,
     k freigeben, k Bytes verbrauchen, die 8 Bytes als u zurückgeben (das
     Ergebnis u < z ist dasselbe wie beim Byte-für-Byte-Vergleich, weil nur
     das erste verschiedene Byte entscheidet).
   - Puffer wird nach Gebrauch gelöscht (`zeroize`).
2. Bis zu 5000 Versuche (`MAX_ATTEMPTS` wie in C), danach Fehler:
   1. f, g mit `sample_short_poly`: je Koeffizient Summe von 4096/n Aufrufen
      `sampler_z(0, σ*)`; σ\* in `fpr` wie in C berechnet
      (`1.17 * sqrt(q / 8192.0)`, bitgleich).
   2. `good = invertierbar(f) & (γ ≤ 1,17·√q)` ohne Verzweigung, nur `good`
      freigeben (wie `ntrugen.c:29–31`).
      - γ genau nach `falcon_gram_schmidt_norm`: √(‖f‖²+‖g‖²) mit Umwandlung
        über `i64` (nicht `u64`, siehe ctgrind-Befund in C), FFT von f und g,
        Summe von q²/den in derselben Reihenfolge, Nenner 0 → ∞, Maximum.
   3. NTRUSolve von C (Abschnitt 5); nur „gelöst ja/nein“ freigeben.
3. Public Key h = g/f mod q wie bisher.
4. `SigningKey::from_polys` (Basis, Baum, Prüfungen). Hier gibt es die zweite
   Frage (K2), siehe Abschnitt 6.

Reihenfolge des Zufallsverbrauchs exakt wie C: für jede SamplerZ-Runde
9 Bytes BaseSampler, 1 Byte Vorzeichen, dann k Bytes BerExp; f vollständig,
dann g. Das ist schon heute die Reihenfolge in `sampler_z`.

## 5. NTRUSolve von C nach Rust übertragen

Der grösste Teil. Der Referenz-NTRUSolve in `zint.rs` liefert ein anderes
(F, G); es gibt keine Abkürzung, die Rechnung muss Schritt für Schritt wie in
C laufen.

| C | Zeilen | Rust (neu) | Inhalt |
|---|---|---|---|
| `fixint.c` | 252 | `compat/fixint.rs` | Ganzzahlen fester Wortzahl, alle Wörter immer verarbeitet |
| `fixpoly.c` | 196 | `compat/fixpoly.rs` | Polynome daraus, Karatsuba, Feldnorm, Lift, Galois-Konjugat |
| `dd.h` | 156 | `compat/dd.rs` | double-double auf `Fpr` (two_sum, two_prod mit Dekker-Split, div) |
| `ntrusolve.c` | 752 | `compat/ntrusolve.rs` | `ct_xgcd` (Pornin, feste Blockzahl), `ct_scaled_dd`, `ct_round_dd`, `ct_reduce` (feste Runden, PROGRESS 50/90, K_SLACK 32, Endprüfung k = 0), `plan_levels`, `finish_top` |

Regeln:
- Konstanten, Wortbreiten je Ebene und Rundenzahlen 1:1 übernehmen
  (`plan_levels` rechnet mit öffentlichen Werten; `log2`/`ldexp` dort dürfen
  über `f64` laufen, weil nur n und die Schranke eingehen).
- Jedes `double` auf geheimen Werten wird `Fpr`. Weil `fpr` korrekt rundet
  und C mit `-ffp-contract=off` baut, sind die Ergebnisse bitgleich, solange
  keine subnormalen Zahlen, ∞ oder NaN vorkommen. Das ist bei double-double
  zu prüfen (der untere Teil ist klein): Test mit Zählern für Unterlauf an
  allen Vektoren, und `debug_assert` im Testlauf.
- Bitoperationen auf Gleitkommazahlen (`bits_to_double`, `make_double`,
  `split_double`) werden in `Fpr` direkt zu Ganzzahloperationen, wie in C.
- Division in `dd_div` läuft emuliert; damit entfällt in Rust das C-Risiko
  „Hardware-Division auf geheimen Werten“.
- `F`, `G` müssen wie in C in `i32` passen, sonst „nicht gelöst“.

## 6. Schlüssel, die nicht ins sk-Format passen (Entscheidung K2)

C und Python behalten einen Schlüssel auch, wenn \|F\| oder \|G\| > 127; er
lässt sich dann nur nicht speichern (`UI/py/webapi.py`: `sk_len = 0`). Rust
speichert f, g, F intern als `i8` und kann so einen Schlüssel nicht halten.

Vorschlag: In diesem seltenen Fall gibt der neue Weg den Fehler
`Error::KeyNotEncodable` zurück, zusammen mit dem Public Key (h ist gültig
und gleich wie in C). Kein neuer Versuch, sonst entstünde ein **anderer**
Schlüssel als in C. Wie oft das vorkommt, wird in Phase 4 gemessen (aus
Python-Statistik und C). Alternative wäre ein zweiter Schlüsseltyp mit
`i32`-Koeffizienten nur zum Signieren; mehr Code für einen seltenen Fall.

## 7. Schnittstelle

```rust
/// Wie falcon_keygen in C und falcon.keygen in Python: gleicher Seed,
/// gleicher Schlüssel. Nicht kompatibel mit den NIST-KAT.
pub fn keygen_compat_from_seed(logn: LogN, seed: &[u8])
    -> Result<(SigningKey, VerifyingKey), Error>;
```

- Hinter dem Cargo-Feature `compat-keygen`, standardmässig **aus**, damit der
  geprüfte Standardweg ohne die Ausnahme aus Abschnitt 3 bleibt. Die
  Web-Hülle (`Rust/wasm`) schaltet es ein.
- `DitGuard` wie im Standardweg.
- Danach in `UI/README.md` Zeile 49–52 anpassen: alle drei erzeugen aus
  demselben Seed denselben Schlüssel, im Vergleich der Oberfläche sichtbar.

## 8. Reihenfolge der Umsetzung

1. **Bytestrom:** `ShakeStream` mit `ber_u64` nach Abschnitt 3. Test: die
   bestehenden Vektoren `sampler.ber_exp` und `sampler.sample_integer_gaussian`
   jetzt **mit** Pythons Byteverbrauch (bisher nur aufgefüllt auf 8 Bytes).
2. **f, g und γ:** `sample_short_poly`, `gram_schmidt_norm`. Test gegen
   `ntrugen.sample_short_poly` und `ntrugen.gram_schmidt_norm`.
3. **NTRUSolve von C:** fixint, fixpoly, dd, xgcd, reduce, solve. Tests
   gegen `ntrugen.xgcd`, `ntrugen.reduce`, `ntrugen.solve_ntru`,
   `ntrugen.field_norm`, `poly.lift`, `poly.galois_conjugate`; die dd-Teile
   (`scaled_dd`, `round_dd`) haben kein Python-Gegenstück und werden wie in
   `C/tests/test_ntrusolve.c` exakt gegen grosse Ganzzahlen nachgerechnet.
4. **Ganzer Keygen:** `keygen_compat_from_seed`. Test gegen `flow.keygen`
   (Python) und gegen **neue Vektoren aus C**: ein kleines C-Programm
   erzeugt für z. B. 50 Seeds je Parametersatz f, g, F, G, h
   (`Rust/tests/data/compat_keygen.txt`, im Docker-Image von `ctgrind.sh`
   gebaut). Dabei auch zählen: Kandidaten je Schlüssel, Fälle aus K2,
   Fälle mit k > 1 in BerExp.
5. **Konstante Laufzeit:** `examples/ctgrind.rs` um den neuen Weg erweitern;
   einzige erlaubte Freigaben: `good`, `solved`, Annahme je SamplerZ-Runde
   und k in BerExp. dudect für den Keygen ist nicht sinnvoll (Laufzeit hängt
   gewollt von der Zahl der Kandidaten ab), stattdessen dudect auf
   `ber_u64` mit festem k gegen zufälliges u.
6. **Messung und Doku:** Laufzeit gegen C und gegen den Referenz-Keygen
   (emuliertes `fpr` im double-double-Reduce wird deutlich langsamer sein als
   C mit Hardware-double; Feature `native-fpu` als Vergleich). Abschnitt in
   PLAN.md und in der Doku: Zweck, Ausnahme K1, Unterschied C/Python.
7. Oberfläche: Feature in `Rust/wasm` einschalten, `UI/README.md` anpassen.

Umfang grob: 1500–2000 Zeilen Rust, davon gut die Hälfte NTRUSolve.

## 9. Risiken

- **Bitgleichheit von double-double mit `Fpr`:** hängt daran, dass kein
  Zwischenwert subnormal wird. Wenn doch: `Fpr` an diesen Stellen um
  subnormale Werte erweitern (nur im neuen Weg) oder die Skalierung prüfen.
- **C ändert sich:** Der neue Weg ist an den heutigen Stand von
  `C/src/ntrusolve.c` gebunden. Die Vektoren aus Phase 4 halten das fest;
  bei Änderungen in C neu erzeugen.
- **Leck aus K1** ist klein, aber vorhanden; muss in der Doku stehen.
- Laufzeit: Reduce mit emulierter double-double-Arithmetik; falls zu langsam,
  zuerst messen, wo die Zeit liegt.

## 10. Entscheidungen

- **K1:** BerExp im neuen Weg: k ohne Verzweigung berechnen und nur k
  freigeben. **Ja** (3.12.2026).
- **K2:** Schlüssel, die Rust nicht halten kann, ergeben einen Fehler, kein
  neuer Versuch (sonst entstünde ein anderer Schlüssel als in C). Umgesetzt
  mit dem schon vorhandenen `Error::KeyOutOfRange` statt eines neuen
  Fehlers mit Public Key. Geprüft werden f, g, F **und G**: G steht nicht im
  sk-Format, deshalb behält C einen Schlüssel mit \|G\| > 127 und kann ihn
  sogar speichern; Rust verlangt wie die Referenz \|G\| ≤ 127 (L6, auch
  beim Laden).
- **K3:** Feature `compat-keygen` standardmässig **aus**.

## 11. Ergebnisse (3.12.2026)

Umgesetzt in `src/compat/` (rund 1500 Zeilen mit Tests), öffentlich als
`keygen_compat_from_seed(logn, seed)`. Vom Standard-Keygen getrennt: eigenes
Modul, nur mit Feature übersetzt, kein gemeinsamer Keygen-Code.

- **Python:** alle 30 Fälle aus `flow.keygen` (n = 2 … 1024) byte-genau
  gleich (f, g, F, G). Dazu `sample_short_poly`, `gram_schmidt_norm` und
  `sample_integer_gaussian` jetzt mit Pythons Byteverbrauch, auch Fälle mit
  k > 1.
- **C:** 80 Schlüssel aus C (40 je Parametersatz, Seeds
  `compat-<n>-<i>`, `tests/data/compat_keygen.txt`). 79 davon sind
  byte-genau gleich (Public Key und Secret Key). Beim übrigen
  (`compat-512-21`) ist \|G\| = 134; C behält ihn, Rust meldet
  `KeyOutOfRange` (K2). Das ist häufiger als im Plan angenommen (hier
  1 von 80); die Referenz verwirft solche Kandidaten und zieht neu.
- **double-double auf `Fpr`:** bitgleich mit denselben Formeln auf
  Hardware-`f64` (20 000 Zufallsfälle); in Reduce trat kein subnormaler
  Wert auf (sonst wichen die Schlüssel ab).
- **ctgrind** (Valgrind, Docker, x86-64, Release und opt-level 0): keine
  Meldung, auch nicht im C-kompatiblen Keygen. Freigegeben werden dort nur
  „Kandidat verwerfen“, die Annahme je SamplerZ-Runde und k in BerExp.
  Die drei Stellen, die ctgrind in C findet (`floor`, `(uint64_t)double`,
  unsigned → double), gibt es in Rust nicht: `Fpr` rundet ohne Hardware.
- **Laufzeit:** grob 1–2 s je Schlüssel im Mittel (80 Schlüssel in rund
  130 s, Release, Windows), deutlich langsamer als C wegen der emulierten
  double-double-Arithmetik in Reduce. Nicht nach Messprotokoll gemessen.
- Ohne das Feature ändert sich nichts: alle bisherigen Tests unverändert
  grün.

**Phase 7 (4.12.2026):** `Rust/wasm` nutzt `keygen_compat_from_seed`.
Im Vergleich der Oberfläche zeigen Rust, C und Python bei Falcon-512 und
Falcon-1024 denselben Public Key, 9 von 9 gegenseitigen Prüfungen gültig
(Chrome-Pane der Desktop-App, lokaler Server). Für den seltenen Fall K2
zeigt die Oberfläche einen Hinweis statt eines anderen Schlüssels.

Noch offen: eine Messung nach Messprotokoll.
