#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
SDK="$ROOT/sdk-cache/sdk"
UNIX="$ROOT/sdk-cache/unix"
COMMON="$ROOT/sdk-cache"
OUT="$ROOT/out"
LIB="$OUT/libOSURP.Profiler.so"

python3 "$ROOT/fetch_profiler_sdk.py"
mkdir -p "$OUT"

CXX="${CXX:-}"
if [[ -z "$CXX" ]]; then
    CXX="$(command -v clang++ || command -v c++ || true)"
fi
if [[ -z "$CXX" ]] || ! command -v "$CXX" >/dev/null 2>&1; then
    echo "error: OSURP's native profiler requires a C++17 compiler (g++ or clang++)." >&2
    exit 1
fi

echo "[build] Compiling OSURP native CoreCLR profiler with $CXX"
"$CXX" \
    -std=c++17 -O2 -fPIC -fms-extensions -pthread \
    -DBIT64 -DPAL_STDCPP_COMPAT -DPLATFORM_UNIX -DHOST_64BIT \
    -Wno-pragma-pack -Wno-int-to-pointer-cast \
    -I"$SDK" -I"$UNIX" -I"$COMMON" \
    -shared "$ROOT/profiler.cpp" "$COMMON/guids.cpp" \
    -Wl,--no-undefined \
    -o "$LIB"

echo "[build] $LIB"
