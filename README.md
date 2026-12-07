# FN-DSA (Falcon)

![Web-Oberfläche: Prüfen einer Signatur aus den NIST-KAT-Daten mit der Rust-Implementierung](docs/ui.png)

Dieses Repository ist im Rahmen einer Bachelorarbeit von Silvan Guntlin
und Jonas Gassmann entstanden. Ziel war, das Post-Quanten-Signaturverfahren
Falcon (FN-DSA) Schritt für Schritt aus der Spezifikation herzuleiten und
umzusetzen: zuerst als Prototyp in Python, nah am Text der Spezifikation,
danach als Portierung nach C und Rust mit Blick auf konstante Laufzeit,
Umgang mit Geheimnissen und Geschwindigkeit. Jeder Schritt ist in einer
eigenen Dokumentation begründet.

Entstanden sind drei eigenständige Implementierungen für Falcon-512 und
Falcon-1024, geschrieben nach der Spezifikation v1.2 aus der
NIST-Einreichung (Runde 3), ohne Rückgriff auf die Referenzimplementierung
(mit Ausnahme der Schlüsselerzeugung in Rust, siehe dort), dazu eine
Web-Oberfläche, die alle drei vorführt.

## Wichtiger Hinweis

Dies ist eine studentische Arbeit zu Lern- und Forschungszwecken, keine
geprüfte Kryptobibliothek und keine Referenz für das Verfahren.

- Der Code ist von niemandem ausserhalb des Projekts begutachtet worden
  (kein Audit).
- Grundlage ist die Falcon-Spezifikation v1.2, nicht der NIST-Standard
  FIPS 206 (FN-DSA); dieser kann in Details abweichen. Konformität mit
  dem Standard ist nicht geprüft.
- Die Prüfungen der konstanten Laufzeit decken nur die genannten
  Plattformen, Compiler und Einstellungen ab (Einzelheiten in den
  README-Dateien der Ordner); auf anderen kann der Code Geheimnisse über
  die Laufzeit preisgeben. In der Web-Oberfläche gelten sie nicht.
- Die Testvektoren in `Python/data/vectors/` stammen aus dem eigenen
  Prototyp und sind keine offiziellen Vektoren.
- Die Schnittstellen der Bibliotheken sind nicht stabil und können sich
  ändern.

Für echte Schlüssel und Produktivsysteme eine etablierte, geprüfte
Implementierung verwenden. Die Nutzung erfolgt auf eigene Verantwortung
und ohne jede Gewährleistung.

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
