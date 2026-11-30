# FN-DSA (Falcon) in Python – Ebene 4 der Dokumentation

Prototyp von Falcon-512 und Falcon-1024 nach Spec v1.2, Funktion für
Funktion nah an den Algorithmen der Spezifikation und ohne Rücksicht auf
Laufzeit oder Seitenkanäle. Er diente als Vorlage für die Portierung nach C
und liefert die Testvektoren, gegen die C und Rust geprüft werden. Nur
Standardbibliothek; für die Tests `pytest`.

## Verwendung

```python
from falcon import FALCON_512, keygen, sign, verify

sk, pk = keygen(FALCON_512)
sig = sign(sk, b"Hallo", FALCON_512)
assert verify(pk, b"Hallo", sig, FALCON_512)
```

Ein vollständiges Beispiel steht in `scripts/demo.py`.

## Testen

```bash
cd Python
python -m venv .venv && .venv/bin/pip install -r requirements.txt
.venv/bin/python -m pytest -m "not slow"   # schnell, rund 20 s
.venv/bin/python -m pytest                 # alles, mit Keygen 1024 und allen KAT-Schlüsseln
PYTHONPATH=. .venv/bin/python scripts/demo.py
```

## Aufbau

| Pfad | Inhalt |
|---|---|
| `falcon/` | ein Modul je Baustein: `params`, `datatypes`, `modq`, `poly`, `fft`, `hashing`, `encoding`, `sampler`, `ntrugen`, `tree`, `ffsampling`, `falcon` |
| `tests/` | ein Testmodul je Baustein, dazu KAT und Rundlauf |
| `data/kat/`, `data/sampler/` | NIST-KAT-Dateien und Sampler-Testvektoren aus dem Falcon-Paket |
| `data/vectors/` | Testvektoren für C und Rust, erzeugt von `scripts/gen_vectors.py` |
| `scripts/gen_c_tables.py` | erzeugt die Tabellen `fft_table.h`, `ntt_table.h`, `sampler_table.h` für C |
