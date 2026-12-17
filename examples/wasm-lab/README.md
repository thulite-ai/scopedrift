# scopedrift browser lab

`scopedrift` compiled to WebAssembly, in a self-contained browser page with live before/after editors,
five presets, verified witnesses and the `thulite-evidence-v1` receipt. No CDN,
no npm packages, no crates beyond `scopedrift` itself, and
`#![forbid(unsafe_code)]` in the Rust entry point.

```sh
rustup target add wasm32-wasip1
sh examples/wasm-lab/build.sh          # writes scopedrift_lab.wasm
node examples/wasm-lab/verify.mjs      # runs every preset through the module (Node 22.7+)
python3 -m http.server -d examples/wasm-lab 8000
```

Then open <http://localhost:8000>. Browsers do not load modules from `file://`,
so the page needs a local server. Link to a preset with `#exfiltration`,
`#homoglyph`, `#defs`, `#a2a` or `#clean`.

The module is a WASI command: JSON in on stdin, JSON out on stdout.
[`engine.js`](engine.js) supplies those streams and nothing else, so the module
has no clock, files, randomness or network. The page and `verify.mjs` share it.

The lab is its own Cargo package, so `cargo package` leaves it out of the
published crate.
