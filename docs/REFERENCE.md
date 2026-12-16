# scopedrift Reference

Complete CLI options, supported catalog formats, manifest capability lattice, lockfile signing, waivers, SARIF 2.1.0, and `thulite-evidence-v1` output schemas.

## CLI subcommands

```text
scopedrift diff <before> <after> [--format <fmt>] [--fail-on <widening|description|any>] [--waivers <file.toml>] [--explain] [--sarif <file>] [--evidence <file>] [--json]
scopedrift lock <input> [-o|--output <file>] [--format <fmt>] [--sign-key <privkey>] [--namespace <ns>] [--json]
scopedrift verify <input> --lock <file> [--format <fmt>] [--fail-on <widening|description|any>] [--expect-lock-sha256 <hex>] [--sig <file.sig> --allowed-signers <file> --principal <id> [--namespace <ns>]] [--waivers <file.toml>] [--explain] [--sarif <file>] [--evidence <file>] [--json]
scopedrift git <base>..<head> --path <file> [--repo <dir>] [--format <fmt>] [--fail-on <widening|description|any>] [--waivers <file.toml> | --waivers-from-base <path>] [--explain] [--sarif <file>] [--evidence <file>] [--json]
scopedrift probe [--as <name@version>]... [--repeat <n>] [--timeout-ms <ms>] [-o|--output <file>] [--explain] [--json] -- <server-cmd> [args...]
scopedrift audit-fleet <catalog-1> <catalog-2> [catalog-n...] [--format <fmt>] [--json]
```

## Exit codes

| Exit code | Meaning |
| --- | --- |
| `0` | Clean / within `--fail-on` policy (or all violating findings covered by valid waivers), consistent probe, or clean fleet audit |
| `1` | Policy violation (unwaived drift, client/temporal equivocation, or cross-server fleet finding) |
| `2` | Usage error, parse error, incomplete pagination (`nextCursor`), duplicate key/tool, corrupted/mismatched lockfile or SSH signature, unsafe Git argument, or I/O error |

Default policies:
- `diff` and `git`: `--fail-on widening` (`CAPABILITY_WIDENED`, `SCHEMA_WIDENED`, `SUSPICIOUS_DESCRIPTION`).
- `verify`: `--fail-on any` (strict lockfile pin; fails on any unwaived drift unless overridden).

## Supported catalog formats

Format is auto-detected or pinned with `--format <mcp|openai|anthropic|manifest>`:

1. **MCP `tools/list` JSON (`mcp`)**: `{"tools": [...]}` or JSON-RPC response `{"result": {"tools": [...]}}`. Preserves and diffs full MCP 2026-07-28 fields: `name`, `title`, `description`, `inputSchema`, `outputSchema`, `annotations` (known + extra fields), `_meta`, `execution`, `icons`, `x-mcp-header`, and any unknown top-level tool keys. Rejects paginated responses carrying a non-null `nextCursor` (including `""`) or non-complete `resultType`.
2. **OpenAI tool definitions (`openai`)**: `[{"type": "function", "function": {"name", "description", "strict", "parameters"}}]` (or wrapped in `{"tools": [...]}`). `strict: true -> false` is classified as `SCHEMA_WIDENED`.
3. **Anthropic tool definitions (`anthropic`)**: `[{"name", "description", "input_schema"}]` (or wrapped in `{"tools": [...]}`).
4. **Declarative capability manifests (`manifest`)**: TOML `[[tool]]` entries supporting `name`, `description`, `effect`, `approval`, `scopes`, `paths`, `egress`, `max_bytes`, and `max_calls`.

### Manifest effect lattice

`effect` is evaluated over a bounded partial-order lattice:

```text
        admin
       /     \
     exec   network
       \     /
        write
          |
        read
```

Moving upward (`read -> write -> exec/network -> admin`) or laterally across incomparable classes (`exec -> network` or `network -> exec`) emits `CAPABILITY_WIDENED`. Moving strictly downward emits `NARROWED`. `approval` follows the strict total order `deny < confirm < auto`.

## Fail-closed waivers (`waivers.toml`)

Waivers pin `(tool, finding_kind, after_sha256, reason)` and optionally narrow scope to a single finding `path`:

```toml
[[waiver]]
tool = "read_file"
finding_kind = "SCHEMA_WIDENED"
path = "inputSchema.properties.path.maxLength"
after_sha256 = "2145403ccb33a32c4b15c2a98e9bc275eb22545098462c4a8dac95cc5de73b23"
reason = "Approved 4096-byte path limit in PR #42"
```

- If the tool mutates again, `after_sha256` mismatches and `scopedrift` refuses the waiver automatically (`stale_waivers`, exit `1`).
- In pull-request CI, pass `--waivers-from-base <repo-relative-path>` to `scopedrift git` so waivers are loaded from `<base>` via `git show`, blocking PR self-waivers.

## Lockfile integrity & SSH signing (`SCOPEDRIFT-LOCK-1`)

- `scopedrift lock tools.json -o scopedrift.lock --sign-key ~/.ssh/ci_ed25519` writes `scopedrift.lock` and a detached OpenSSH signature `scopedrift.lock.sig` (namespace `scopedrift-lock`, delegated to `ssh-keygen -Y sign`).
- `scopedrift verify - --lock scopedrift.lock --sig scopedrift.lock.sig --allowed-signers allowed_signers --principal ci@example.com` verifies the signature via `ssh-keygen -Y verify` before checking catalog integrity.
- Alternatively, pin the raw lockfile bytes out of band with `--expect-lock-sha256 <64-hex>`.

## Constructive widening witnesses (`--explain`)

For supported JSON Schema loosenings (`enum`, `const`, `type`, `required`, `additionalProperties`, `minLength`, `maxLength`, `minimum`, `maximum`, `exclusiveMinimum`, `exclusiveMaximum`, `minItems`, `maxItems`, `uniqueItems`, `minProperties`, `maxProperties`, `anyOf`, `oneOf`, `allOf`), `scopedrift` synthesizes a concrete JSON argument object and self-verifies it against an internal fail-closed JSON Schema validator:

- **`verified`**: `validate(witness, before) == Some(false)` AND `validate(witness, after) == Some(true)`.
- **`undecided`**: Schema uses unmodeled validation keywords (`pattern`, `format`, `$ref`, `not`, `if`/`then`/`else`, `dependentSchemas`, `unevaluatedProperties`, etc.) so no false witness is fabricated.

## SARIF 2.1.0 & `thulite-evidence-v1`

- `--sarif <file>` writes SARIF 2.1.0 for GitHub Code Scanning. On exit `2` (parse error, incomplete pagination, signature failure), `scopedrift` still writes a valid SARIF envelope with `"executionSuccessful": false` so CI pipelines do not treat crashes as clean passes.
- `--evidence <file>` writes a deterministic `thulite-evidence-v1` JSON receipt containing `outcome`, `complete`, `before_catalog_sha256`, `after_catalog_sha256`, `lockfile_sha256`, `claims`, and machine-readable `non_claims`.
