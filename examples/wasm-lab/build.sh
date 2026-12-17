#!/bin/sh
# build.sh: compile the lab to examples/wasm-lab/scopedrift_lab.wasm.
#
#   rustup target add wasm32-wasip1    (once)
#   sh examples/wasm-lab/build.sh
set -eu

cd "$(dirname "$0")"
# Keep build output out of the source tree that tests/lints.rs scans.
out=../../target/wasm-lab
cargo build --release --locked --offline --target wasm32-wasip1 --target-dir "$out"
cp "$out/wasm32-wasip1/release/scopedrift-wasm-lab.wasm" scopedrift_lab.wasm
echo "scopedrift_lab.wasm: $(wc -c < scopedrift_lab.wasm | tr -d ' ') bytes"
