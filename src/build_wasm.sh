#!/usr/bin/env sh
set -eu

DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$DIR/.." && pwd)"

clang --target=wasm32 -O3 -nostdlib -Wl,--no-entry -Wl,--strip-all \
    -o "$DIR/sha1_scalar.wasm" "$DIR/sha1_scalar.c"

clang --target=wasm32 -msimd128 -O3 -nostdlib -Wl,--no-entry -Wl,--strip-all \
    -o "$DIR/sha1_simd.wasm" "$DIR/sha1_simd.c"

node -e '
const fs = require("fs");
const dir = process.argv[1];
const root = process.argv[2];
const b64Scalar = fs.readFileSync(dir + "/sha1_scalar.wasm").toString("base64");
const b64Simd = fs.readFileSync(dir + "/sha1_simd.wasm").toString("base64");
for (const rel of ["js/webminer/sha1.js", "js/webminer/sha1-qx7m.js"]) {
    const p = root + "/" + rel;
    let src = fs.readFileSync(p, "utf8");
    src = src.replace(/const WASM_SIMD_B64 = '\''[^'\'']*'\'';/, "const WASM_SIMD_B64 = '\''" + b64Simd + "'\'';");
    src = src.replace(/const WASM_SCALAR_B64 = '\''[^'\'']*'\'';/, "const WASM_SCALAR_B64 = '\''" + b64Scalar + "'\'';");
    fs.writeFileSync(p, src, "utf8");
}
console.log("Embedded WASM binaries:", {
    simdBytes: fs.statSync(dir + "/sha1_simd.wasm").size,
    scalarBytes: fs.statSync(dir + "/sha1_scalar.wasm").size
});
' "$DIR" "$ROOT"

rm -f "$DIR/sha1_scalar.wasm" "$DIR/sha1_simd.wasm"
