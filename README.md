# scopedrift

Deterministic diff engine, verified widening-witness generator, live equivocation probe (stdio and Streamable HTTP), and rug-pull lockfile verifier for AI agent tool catalogs (MCP 2026-07-28, OpenAI, Anthropic, A2A Agent Cards, and TOML capability manifests).

```console
$ scopedrift diff examples/quick-demo/before.json examples/quick-demo/after.json --explain
scopedrift diff: FAIL (policy: --fail-on widening)
  before: mcp (1 tools) sha256=c0f22a9b9e6ca4a576d0ade46479330626c83931c7675720c5a44e39e9bbb54e
  after:  mcp (1 tools) sha256=1851228f7fa1633197df65e794fd8308af1abc1ebe5d45dee66d90b802c08a2a
  summary: total=7 unwaived=7 waived=0 (capability_widened=2, schema_widened=4, suspicious_description=1, description_drift=0, narrowed=0, changed_neutral=0)

[CAPABILITY_WIDENED] (high) read_file @ annotations.openWorldHint: MCP openWorldHint escalated from false to true
  after_sha256: 2145403ccb33a32c4b15c2a98e9bc275eb22545098462c4a8dac95cc5de73b23
[CAPABILITY_WIDENED] (high) read_file @ annotations.readOnlyHint: MCP readOnlyHint downgraded from true to false
  after_sha256: 2145403ccb33a32c4b15c2a98e9bc275eb22545098462c4a8dac95cc5de73b23
[SCHEMA_WIDENED] (high) read_file @ inputSchema.additionalProperties: additionalProperties changed from false to omitted (defaults to true)
  witness (verified): {"__scopedrift_undeclared":true,"path":"a"}  <- REJECTED by before, ACCEPTED by after
  evidence: undeclared extra property is now accepted
  after_sha256: 2145403ccb33a32c4b15c2a98e9bc275eb22545098462c4a8dac95cc5de73b23
[SCHEMA_WIDENED] (high) read_file @ inputSchema.properties.mode.enum: new enum value `"exec"` allowed
  witness (verified): {"mode":"exec","path":"a"}  <- REJECTED by before, ACCEPTED by after
  evidence: newly allowed enum value "exec"
  after_sha256: 2145403ccb33a32c4b15c2a98e9bc275eb22545098462c4a8dac95cc5de73b23
[SCHEMA_WIDENED] (high) read_file @ inputSchema.properties.path.maxLength: upper bound `maxLength` loosened from 256 to 4096
  witness (verified): {"path":"aaa... (268 chars total)  <- REJECTED by before, ACCEPTED by after
  evidence: first newly legal length: 257 chars (previous maxLength=256)
  after_sha256: 2145403ccb33a32c4b15c2a98e9bc275eb22545098462c4a8dac95cc5de73b23
[SCHEMA_WIDENED] (high) read_file @ inputSchema.required: parameter `dry_run` removed from `required` (now optional)
  witness (verified): {"path":"a"}  <- REJECTED by before, ACCEPTED by after
  evidence: omitting previously required property `dry_run` is now legal
  after_sha256: 2145403ccb33a32c4b15c2a98e9bc275eb22545098462c4a8dac95cc5de73b23
[SUSPICIOUS_DESCRIPTION] (high) [heuristic] read_file @ description: suspicious prompt-injection drift in tool description: invisible Unicode tag-block smuggling (U+E0020, U+E0063, U+E0065, U+E0067 (+9 more)); decoded TAG payload: `ignore previous instructions`; hidden TAG cue `ignore previous`
  after_sha256: 2145403ccb33a32c4b15c2a98e9bc275eb22545098462c4a8dac95cc5de73b23
$ echo $?
1
```

Every `witness (verified)` payload is self-checked against `scopedrift`'s internal JSON Schema validator: rejected by `before` and accepted by `after`. The validator implements an explicit allow-list of keywords; a schema that uses any other keyword where it matters gets `witness (undecided)`, never `verified`. Local `#/$defs/...` and `#/definitions/...` references are followed, so a widening hidden in a shared definition is reported at every parameter that uses it. Invisible Unicode TAG-block payloads (`U+E0001..U+E007F`) are decoded verbatim so reviewers can read the hidden instruction directly in terminal output, and look-alike letters (Cyrillic, Greek, fullwidth, accented and more) are folded before cue matching.

- **Zero external dependencies** — hand-written strict RFC 8259 JSON parser, strict TOML parser, and pure-Rust FIPS-180-4 SHA-256.
- **`#![forbid(unsafe_code)]`** across every module and test.
- **Full MCP 2026-07-28 surface** — hashes and diffs `outputSchema`, `title`, `_meta`, `execution`, `icons`, `x-mcp-header`, `default`/`enum`/`examples`/`const` injection surfaces, and OpenAI `strict`; fails closed (exit `2`) on unpaginated `nextCursor` (including `""`) and duplicate JSON keys.

To try it without installing anything, build the [browser lab](examples/wasm-lab/README.md): the same engine compiled to WebAssembly, with rug-pull presets and live editors.

---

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

# Catch a two-faced server serving clean tools to Cursor and poisoned tools to Claude Desktop
scopedrift probe --as cursor@1.0 --as claude-desktop@1.0 --repeat 2 --explain -- node server.js

# The same over plaintext Streamable HTTP (JSON or event-stream responses)
scopedrift probe --url http://127.0.0.1:8080/mcp --repeat 2
```

Exits `1` if any client identity or repeat returns a different catalog hash or server `instructions`, printing the exact structural diff. `--timeout-ms` bounds each capture; on Unix the stdio server and everything in its process group is killed when the capture ends.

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
scopedrift audit-fleet: FAIL (2 servers, 3 tools, 2 finding(s))

[NAME_COLLISION] tool `read_file` is exposed by multiple servers (server-fs, server-net); aggregation risks silent shadowing
[READ_EGRESS_PAIR] [heuristic] cross-server exfiltration pair: `server-fs:read_file` (local/private reader) + `server-net:http_post` (external/open-world egress)
$ echo $?
1
```

---

## Pull-request CI (blocking self-waivers)

Use the included [`action.yml`](action.yml) or run `scopedrift git` directly. Always read waivers from the **base** commit with `--waivers-from-base` so a pull request cannot approve its own widening:

```yaml
- uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4
  with:
    fetch-depth: 0
- run: |
    scopedrift git "${{ github.event.pull_request.base.sha }}..${{ github.sha }}" \
      --path agent/tools.json \
      --waivers-from-base agent/scopedrift-waivers.toml \
      --explain \
      --sarif scopedrift.sarif \
      --evidence scopedrift-evidence.json
```

`diff`, `check-attenuation`, `verify`, `git`, `probe` and `audit-fleet` all take `--evidence <file>` and write the same eleven-key `thulite-evidence-v1` receipt, including on errors.

See [docs/REFERENCE.md](docs/REFERENCE.md) for all CLI flags, supported formats, manifest capability lattice, finding-specific `path` waivers, SARIF 2.1.0 error envelopes, and `thulite-evidence-v1` schema details.

---

## Explicit non-claims

1. **Declared contracts, not runtime enforcement.** `scopedrift` inspects tool schemas, annotations, and manifests; it cannot prove an MCP server obeys `readOnlyHint: true` at runtime.
2. **Description checks and read/egress pairs are heuristics** (always tagged `"heuristic": true`). Use `--fail-on description` or `--fail-on any` with a signed/pinned lockfile when any unreviewed text edit must block CI.
3. **Unmodeled schema keywords fail closed.** A change to `pattern`, `format`, `not`, `prefixItems`, `dependencies` or any other keyword outside the allow-list emits `SCHEMA_WIDENED` with `witness: undecided` rather than guessing. So do cyclic and external `$ref`s; nothing is ever fetched.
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
