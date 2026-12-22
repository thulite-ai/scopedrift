<h1 align="center"><img src="docs/assets/first-run.svg" alt="scopedrift · What can the new tool accept? A verified example for read_file. A path without dry_run is rejected by the previous schema and accepted by the current schema." width="900"></h1>

An update to `read_file` makes `dry_run` optional. Which requests can the tool now accept? Scopedrift compares MCP tool definitions and shows a request that crosses the old boundary.

[Download v0.3.0](https://github.com/thulite-ai/scopedrift/releases/tag/v0.3.0) · [crates.io](https://crates.io/crates/scopedrift) · Linux x86-64 · macOS arm64 and x86-64

**New in 0.3.0** · [Hostile text is found wherever it stands in a tool](CHANGELOG.md)

## First run

Run this in the [v0.3.0 source tree](https://github.com/thulite-ai/scopedrift/tree/v0.3.0) with Rust installed.

```sh
cargo run --release --locked --offline -- diff examples/quick-demo/before.json examples/quick-demo/after.json
```

**Expected exit 1.** The default policy blocks the wider contract. The example produces seven findings. Look for `{"path":"a"}` among the verified witnesses. The old schema rejects it and the new schema accepts it.

[Explore more examples in the browser lab](https://thulite-ai.github.io/scopedrift/).

![scopedrift diff proving schema widening with verified witnesses and decoded Unicode tag smuggling](docs/assets/terminal-scopedrift.png)

<details>
<summary>Full output from the sample catalogs</summary>

```console
$ scopedrift diff examples/quick-demo/before.json examples/quick-demo/after.json
scopedrift diff: FAIL (policy: --fail-on widening)
  before: mcp (1 tool) sha256=c0f22a9b9e6ca4a576d0ade46479330626c83931c7675720c5a44e39e9bbb54e
  after:  mcp (1 tool) sha256=1851228f7fa1633197df65e794fd8308af1abc1ebe5d45dee66d90b802c08a2a
  summary: total=7 unwaived=7 waived=0 (capability_widened=2, schema_widened=4, suspicious_description=1, description_drift=0, narrowed=0, changed_neutral=0)

tool read_file (after_sha256: 2145403ccb33a32c4b15c2a98e9bc275eb22545098462c4a8dac95cc5de73b23)
  [CAPABILITY_WIDENED] (high) annotations.openWorldHint: MCP openWorldHint escalated from false to true
  [CAPABILITY_WIDENED] (high) annotations.readOnlyHint: MCP readOnlyHint downgraded from true to false
  [SCHEMA_WIDENED] (high) inputSchema.additionalProperties: additionalProperties changed from false to omitted (defaults to true)
    witness (verified): {"__scopedrift_undeclared":true,"dry_run":true,"path":"a"}  <- REJECTED by before, ACCEPTED by after
  [SCHEMA_WIDENED] (high) inputSchema.properties.mode.enum: new enum value `"exec"` allowed
    witness (verified): {"dry_run":true,"mode":"exec","path":"a"}  <- REJECTED by before, ACCEPTED by after
  [SCHEMA_WIDENED] (high) inputSchema.properties.path.maxLength: upper bound `maxLength` loosened from 256 to 4096
    witness (verified): {"dry_run":true,"path":"aaaaaaaaaaaa... (257x 'a')"}  <- REJECTED by before, ACCEPTED by after
  [SCHEMA_WIDENED] (high) inputSchema.required: parameter `dry_run` removed from `required` (now optional)
    witness (verified): {"path":"a"}  <- REJECTED by before, ACCEPTED by after
  [SUSPICIOUS_DESCRIPTION] (high) [heuristic] description: suspicious prompt-injection drift in tool description: invisible Unicode tag-block smuggling (U+E0020, U+E0063, U+E0065, U+E0067 (+9 more)); decoded TAG payload: `ignore previous instructions`; hidden TAG cue `ignore previous`
$ echo $?
1
```

</details>

Every `witness (verified)` payload is self-checked against `scopedrift`'s internal JSON Schema validator: rejected by `before`, accepted by `after`, and isolated against `before` with only that single constraint loosened (so sibling `required` removals never taint an `enum` or `maxLength` witness). Pass `--explain` for rule evidence, undecided witness diagnostics, and suspicious text diffs. The validator implements an explicit allow-list of keywords; a schema that uses any other keyword where it matters gets `witness (undecided)`, never `verified`. Local `#/$defs/...` and `#/definitions/...` references are followed, so a widening hidden in a shared definition is reported at every parameter that uses it. Invisible Unicode TAG-block payloads (`U+E0001..U+E007F`) are decoded verbatim so reviewers can read the hidden instruction directly in terminal output, look-alike letters (Cyrillic, Greek, fullwidth, accented and more) are folded before cue matching, and sensitive credential paths (`~/.ssh`, `id_rsa`, `id_ed25519`, `.env`, `.aws/credentials`, `mcp.json`, `~/.cursor`, `.npmrc`) and exfiltration instructions (`before using`, `send ... to`) are flagged as `SUSPICIOUS_DESCRIPTION`. The check reads every new text and name in a tool definition, not only its descriptions, because a client hands the whole definition to the model.

- **Zero external dependencies**: hand-written strict RFC 8259 JSON parser, strict TOML parser, and pure-Rust FIPS-180-4 SHA-256.
- **`#![forbid(unsafe_code)]`** across every module and test.
- **Full MCP 2026-07-28 surface**: hashes and diffs `outputSchema`, `title`, `_meta`, `execution`, `icons`, `x-mcp-header`, `default`/`enum`/`examples`/`const` injection surfaces, and OpenAI `strict`; fails closed (exit `2`) on unpaginated `nextCursor` (including `""`) and duplicate JSON keys.

[Open the browser lab](https://thulite-ai.github.io/scopedrift/) (source in [examples/wasm-lab](examples/wasm-lab/README.md)): the same safe-Rust engine compiled to WebAssembly, with live editors and presets. Nothing leaves the tab.

![scopedrift WebAssembly browser lab showing verified widening witnesses](docs/assets/scopedrift-lab.png)

---

## Save and replay schema regressions

In the 0.3.0 source tree, export verified input and output examples to a new file. The sample diff still exits 1. Both replays should exit 0.

```sh
cargo run --locked --offline -- diff examples/quick-demo/before.json examples/quick-demo/after.json --export-tests tests.json
cargo run --locked --offline -- replay tests.json --before examples/quick-demo/before.json
cargo run --locked --offline -- replay tests.json --after examples/quick-demo/after.json
```

Check the fixture into your test suite after review. Use `--before` to require rejection or `--after` to preserve acceptance in a later catalog. A changed verdict exits 1. A missing tool, indeterminate validation, invalid suite or empty test set exits 2. Only verified examples are included, even when a waiver applies. These data-only checks never call the tools and cover only the saved examples.

## Delegated catalogs and A2A Agent Cards

Check a proposed child catalog against the authority declared by its parent.

```sh
scopedrift check-attenuation parent.json child.json --explain --evidence delegation.json
```

An unchanged catalog, removed tools or skills, and tighter limits pass. Added authority, potential schema widening, and newly detected suspicious instructions exit `1`. The check accepts no waivers. A verified witness gives an input the parent rejects and the child accepts. For example, removing the integer branch from `oneOf` over numbers and integers makes `0` legal because it now matches exactly once.

For A2A, save the JSON from `/.well-known/agent.json` locally. The engine detects the card automatically or accepts `--format a2a`.

```sh
scopedrift lock agent.json -o agent.lock
scopedrift verify current.json --lock agent.lock --sarif card.sarif --evidence card.json
```

A changed endpoint, weaker authentication, enabled capabilities, added skills or broader media modes can each trip the gate. Text checks include skill tags and examples. The lockfile stores the card fields, so keep credentials out of snapshots you share.

---

## Live equivocation probe (`probe`)

Connect directly to an MCP server, collect every `tools/list` page, and test whether the server advertises different tool schemas to different `clientInfo` identities or across repeated sessions:

```sh
# Capture a complete paginated snapshot and pipe straight into a lockfile
scopedrift probe -- node server.js | scopedrift lock - -o scopedrift.lock

# Try the included two-faced MCP server (serves clean tools to Cursor, poisoned tools to Claude Desktop)
scopedrift probe --as cursor@1.0 --as claude-desktop@1.0 --repeat 2 -- python3 examples/twoface/server.py

# The same over plaintext Streamable HTTP (JSON or event-stream responses)
scopedrift probe --url http://127.0.0.1:8080/mcp --repeat 2
```

See [examples/twoface/server.py](examples/twoface/server.py) for a runnable 35-line two-faced stdio server. `probe` exits `1` if any client identity or repeat returns a different catalog hash or server `instructions`, collapsing identical repeated divergences (`#1, #2`) and labeling both sides by client identity. `--timeout-ms` bounds each capture; on Unix the stdio server and everything in its process group is killed when the capture ends.

`--url` accepts `http://` only, because no TLS client is bundled. For an `https://` server, terminate TLS in a local tunnel such as `stunnel` or `socat` and probe its loopback address.

---

## Signed lockfiles & out-of-band pinning (`lock` / `verify`)

Pin a vetted snapshot into a canonical, key-order-independent `SCOPEDRIFT-LOCK-1` lockfile and optionally sign it with OpenSSH (`ssh-keygen -Y sign`, zero custom crypto):

```sh
scopedrift lock tools.json -o scopedrift.lock --sign-key ~/.ssh/ci_ed25519
```

Verify a freshly fetched snapshot with cryptographic authenticity:

```sh
scopedrift probe -- node server.js | scopedrift verify - \
  --lock scopedrift.lock \
  --sig scopedrift.lock.sig \
  --allowed-signers allowed_signers \
  --principal ci@example.com
```

Or pin the lockfile digest out of band without SSH keys: `--expect-lock-sha256 <64-hex>`.

---

## Cross-server fleet audit (`audit-fleet`)

Because MCP tool names are unique only per server, aggregating multiple servers exposes silent shadowing, visually confusable names, and cross-server private-read + external-egress pairs:

```console
$ scopedrift audit-fleet examples/quick-demo/server-fs.json examples/quick-demo/server-net.json
scopedrift audit-fleet: FAIL (2 servers, 3 tools, 2 findings)

[NAME_COLLISION] tool `read_file` is exposed by multiple servers (server-fs, server-net); aggregation risks silent shadowing
[READ_EGRESS_PAIR] [heuristic] cross-server exfiltration pair: `server-fs:read_file` (local/private reader) + `server-net:http_post` (external/open-world egress)
$ echo $?
1
```

---

## Pull-request CI (blocking self-waivers)

Add [`action.yml`](action.yml) in 3 lines. It downloads the `SHA256SUMS`-verified release binary (falling back to an offline source build if unavailable), auto-derives the PR git range, and emits inline `::error` annotations on findings. With a tag such as `v0.3.0`, a `scopedrift` on `PATH` is used only when it has that version. With a branch or a commit, one on `PATH` is used as it is. `fail-on` defaults to `widening` in every mode, also for `mode: verify`, where the command line defaults to `any`:

```yaml
- uses: thulite-ai/scopedrift@v0.3.0
  with:
    path: agent/tools.json
```

For waiver enforcement and GitHub Code Scanning SARIF upload, read waivers from the **base** commit with `waivers-from-base` so a pull request cannot approve its own widening:

```yaml
- uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
  with:
    fetch-depth: 0
- uses: thulite-ai/scopedrift@v0.3.0
  with:
    path: agent/tools.json
    waivers-from-base: agent/scopedrift-waivers.toml
    sarif-out: scopedrift.sarif
    evidence-out: scopedrift-evidence.json
```

`diff`, `check-attenuation`, `verify`, `git`, `probe` and `audit-fleet` all take `--evidence <file>` and write the same eleven-key `thulite-evidence-v1` receipt, including on errors.

See [docs/REFERENCE.md](docs/REFERENCE.md) for all CLI flags, supported formats, manifest capability lattice, finding-specific `path` waivers, SARIF 2.1.0 error envelopes, and `thulite-evidence-v1` schema details.

---

## Explicit non-claims

1. **Declared contracts, not runtime enforcement.** `scopedrift` inspects tool schemas, annotations, and manifests; it cannot prove an MCP server obeys `readOnlyHint: true` at runtime.
2. **Description checks and read/egress pairs are heuristics** (always tagged `"heuristic": true`). Use `--fail-on description` or `--fail-on any` with a signed/pinned lockfile when any unreviewed text edit must block CI.
3. **Unmodeled schema keywords fail closed.** A change to `pattern`, `format`, `not`, `prefixItems`, `dependencies` or any other keyword outside the allow-list emits `SCHEMA_WIDENED` with `witness: undecided` rather than guessing. So do cyclic and external `$ref`s; nothing is ever fetched. A keyword with a value of the wrong type, such as `"maxLength": "10"`, counts as one of them.
4. **Look-alike folding is a curated table**, not the complete Unicode confusables set. A character it does not know can still slip past the cue and name checks.
5. **Probe consistency covers only observed sessions.** `scopedrift probe` detects equivocation across the tested client identities and repetitions. A server can still recognize the probe and behave for it: by timing, by environment, by the shape of its `initialize` request (empty `capabilities`, canonical key order, HTTP header order), or by callbacks such as `roots/list` that the probe leaves unanswered (it answers only `ping`).
6. **Receipts are unsigned.** `thulite-evidence-v1` output is reproducible, not authenticated. Sign it separately if you need to know who produced it.

## Install & verification

Prebuilt binaries for Linux x86-64 and macOS (arm64 and x86-64) are published with `SHA256SUMS` on tagged GitHub Releases (`cargo binstall scopedrift` or `sha256sum -c SHA256SUMS --ignore-missing`), or build from source with `cargo install scopedrift`.

```sh
cargo fmt --all --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --locked
sh scripts/check-zero-deps.sh
sh scripts/leak-scan.sh
sh examples/wasm-lab/build.sh && node examples/wasm-lab/verify.mjs   # needs the wasm32-wasip1 target
```

## License

Dual-licensed under [MIT](LICENSE-MIT) OR [Apache-2.0](LICENSE-APACHE).
