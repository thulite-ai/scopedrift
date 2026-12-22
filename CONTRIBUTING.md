# Contributing

Thanks for looking. A few rules keep this codebase small, auditable, and fail-closed.

## The rules

1. **No dependencies.** The workspace is one crate and nothing else. The
   browser lab in `examples/wasm-lab` is a separate package that depends only
   on this one.
   `sh scripts/check-zero-deps.sh` must pass. If you need something a crate
   would give you, write the minimal, strict, well-tested piece you need.
2. **Zero `unsafe` code.** The entire workspace sets `#![forbid(unsafe_code)]`.
   `tests/lints.rs` reads every `.rs` file of the package as code (comments and
   literals stripped) and fails if `unsafe` or any attribute loosening
   `unsafe_code` appears anywhere.
3. **Fail closed.** Duplicate JSON keys, duplicate tool names, unknown manifest
   keys, malformed waivers, tampered lockfiles, deeply nested inputs, and
   option-like Git arguments must return an explicit error and exit 2, never
   succeed silently.
4. **Be honest about heuristics.** Structural capability and schema checks are
   deterministic. Prompt-injection cue checks on natural-language descriptions
   are heuristics and must remain explicitly marked as `heuristic: true` with
   their limitations documented in `README.md`.
5. **Every change keeps `cargo fmt`, `cargo clippy`, `cargo test`, `cargo doc`,
   `check-zero-deps.sh`, and `leak-scan.sh` clean.**

## Checks to run

```sh
cargo fmt --all --check
cargo clippy --all-targets -- -D warnings
cargo test
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps
sh scripts/check-zero-deps.sh
sh scripts/leak-scan.sh
```

`leak-scan.sh` holds generic checks only; point `SCOPEDRIFT_LEAK_EXTRA` at a
pattern file kept outside the repository to scan the tree for names of your
own.

## Licence

`scopedrift` is dual-licensed under MIT OR Apache-2.0. By sending a change you
agree it is licensed the same way.
