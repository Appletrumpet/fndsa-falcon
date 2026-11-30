# FN-DSA (Falcon)

Drei eigenständige Implementierungen des Signaturverfahrens Falcon
(FN-DSA) für Falcon-512 und Falcon-1024, geschrieben nach der
Spezifikation v1.2 aus der NIST-Einreichung (Runde 3), ohne Rückgriff auf
die Referenzimplementierung (mit Ausnahme der Schlüsselerzeugung in Rust,
siehe dort), dazu eine Web-Oberfläche, die alle drei vorführt.

| Ordner | Inhalt |
|---|---|
| [`Python/`](Python/README.md) | Prototyp, nah an der Spezifikation; Quelle der gemeinsamen Testvektoren |
| [`C/`](C/README.md) | Portierung in C11, bitgleich mit Python, konstante Laufzeit auf geheimen Daten |
| [`Rust/`](Rust/README.md) | Implementierung in Rust mit konstanter Laufzeit auf geheimen Daten |
| [`UI/`](UI/README.md) | Vorführung im Browser mit allen drei Implementierungen (WebAssembly, Pyodide) |

Alle drei können Schlüssel erzeugen, signieren und prüfen, und alle drei
prüfen die Signaturen der anderen. Python und C erzeugen aus denselben
Zufallsbytes dieselben Signaturen und fast immer dieselben Schlüssel (C
rechnet einen Schritt der Schlüsselerzeugung genauer); Rust erzeugt
Schlüssel wie die Referenzimplementierung und trifft damit die
NIST-KAT-Schlüssel byte-genau.

## Schnellstart

```bash
(cd Python && python -m pytest -m "not slow")   # Python (pytest)
(cd C && make test)                             # C (cc, make)
(cd Rust && cargo test)                         # Rust (ab 1.87)
bash UI/build.sh                                # Web-Oberfläche bauen,
python -m http.server -d UI 8000                # dann http://localhost:8000
```

Einzelheiten zu Voraussetzungen, Tests, Prüfung der konstanten Laufzeit
und Messungen stehen in den README-Dateien der Ordner.

## Gemeinsame Testdaten

`Python/data/` enthält die Daten, die alle drei Implementierungen lesen:

- `kat/`: Known Answer Tests der NIST-Einreichung (`.req`, `.rsp`);
- `sampler/`: Testvektoren für den Sampler aus dem Falcon-Paket;
- `vectors/`: Ein- und Ausgaben je Baustein, erzeugt von
  `Python/scripts/gen_vectors.py`.

## Dokumentation

Die Projektdokumentation (Quellen, Algorithmus, Bausteine, Python-Prototyp
und die Portierungen nach C und Rust) liegt nicht in diesem Repository.
Pläne und Entscheidungen der Rust-Version stehen zusätzlich in
[`Rust/PLAN.md`](Rust/PLAN.md) und [`Rust/UI-PLAN.md`](Rust/UI-PLAN.md).

## CI

`.github/workflows/rust.yml` prüft bei jedem Push die Rust-Version (Tests
auf x86-64 und ARM, Valgrind, dudect, Fuzzing, 32 Bit und Big-Endian) und
baut die Web-Oberfläche; auf `main` wird sie auf GitHub Pages
veröffentlicht. Die C-Version hat noch keinen eigenen Job.
