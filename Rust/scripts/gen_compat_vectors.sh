#!/bin/sh
# Erzeugt tests/data/compat_keygen.txt mit der C-Implementierung (scripts/compat_vectors.c),
# im Docker-Image von C/ct/ctgrind.sh (Debian, gcc). Aus Rust/:
#
#   sh scripts/gen_compat_vectors.sh
#
# Unter Git Bash auf Windows: MSYS_NO_PATHCONV=1 verhindert, dass die Container-Pfade
# umgeschrieben werden; ROOT ist dann der Windows-Pfad des Projekts.
set -eu
cd "$(dirname "$0")/../.."
ROOT="$(pwd -W 2>/dev/null || pwd)"
IMAGE=falcon-ctgrind
mkdir -p Rust/tests/data

if ! docker image inspect "$IMAGE" >/dev/null 2>&1; then
    docker build -q -t "$IMAGE" - <<'EOF'
FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends gcc libc6-dev valgrind make \
    && rm -rf /var/lib/apt/lists/*
EOF
fi

MSYS_NO_PATHCONV=1 docker run --rm -v "$ROOT":/src falcon-ctgrind sh -c "
  cd /src/C &&
  gcc -std=c11 -O2 -ffp-contract=off -fno-math-errno -Isrc -Itests -DFALCON_DATA_DIR='\"../Python/data\"' \
      src/*.c tests/vectors.c tests/bigint.c tests/ref_poly.c tests/ref_ntrugen.c ../Rust/scripts/compat_vectors.c -lm -o /tmp/compat_vectors &&
  /tmp/compat_vectors > ../Rust/tests/data/compat_keygen.txt"
echo Rust/tests/data/compat_keygen.txt
