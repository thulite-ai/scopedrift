# scopedrift Reference

Complete CLI options, supported catalog formats, manifest capability lattice, lockfile signing, waivers, SARIF 2.1.0, and `thulite-evidence-v1` output schemas.

## CLI subcommands

```text
scopedrift diff <before> <after> [--format <fmt>] [--fail-on <widening|description|any>] [--waivers <file.toml>] [--explain] [--sarif <file>] [--evidence <file>] [--json]
scopedrift check-attenuation <parent> <child> [--format <fmt>] [--explain] [--sarif <file>] [--evidence <file>] [--json]
scopedrift lock <input> [-o|--output <file>] [--format <fmt>] [--sign-key <privkey>] [--namespace <ns>] [--json]
scopedrift verify <input> --lock <file> [--format <fmt>] [--fail-on <widening|description|any>] [--expect-lock-sha256 <hex>] [--sig <file.sig> --allowed-signers <file> --principal <id> [--namespace <ns>]] [--waivers <file.toml>] [--explain] [--sarif <file>] [--evidence <file>] [--json]
scopedrift git <base>..<head> --path <file> [--repo <dir>] [--format <fmt>] [--fail-on <widening|description|any>] [--waivers <file.toml> | --waivers-from-base <path>] [--explain] [--sarif <file>] [--evidence <file>] [--json]
scopedrift probe [--as <name@version>]... [--repeat <n>] [--timeout-ms <ms>] [-o|--output <file>] [--explain] [--evidence <file>] [--json] (-- <server-cmd> [args...] | --url http://<host>[:port]/<path>)
scopedrift audit-fleet <[label=]catalog-1> <[label=]catalog-2> [...] [--format <fmt>] [--evidence <file>] [--json]
```

## Exit codes

| Exit code | Meaning |
| --- | --- |
| `0` | Clean / within `--fail-on` policy (or all violating findings covered by valid waivers), consistent probe, or clean fleet audit |
| `1` | Policy violation (unwaived drift, client/temporal equivocation, or cross-server fleet finding) |
| `2` | Usage error, parse error, incomplete pagination (`nextCursor`), duplicate key/tool, corrupted/mismatched lockfile or SSH signature, unsafe Git argument, or I/O error |

Default policies:
- `diff` and `git`: `--fail-on widening` (`CAPABILITY_WIDENED`, `SCHEMA_WIDENED`, `SUSPICIOUS_DESCRIPTION`).
- `verify`: `--fail-on any` (strict lockfile pin; fails on any unwaived drift unless overridden). A tool whose digest moved while no other rule fires, such as one with reordered `anyOf` branches, is reported as `CHANGED_NEUTRAL`. `diff` leaves such a change out.

## Delegation check

`check-attenuation` compares the parent to the child with a fixed widening policy. Equal contracts, tool or skill removals and recognized restrictions pass. Any `CAPABILITY_WIDENED`, `SCHEMA_WIDENED` or `SUSPICIOUS_DESCRIPTION` finding exits `1`. Neither `--waivers` nor `--fail-on` is accepted. Either input can be `-` for stdin.

JSON and SARIF use the same findings as `diff`. The parent is `before` and the child is `after`. Receipt subjects `parent_catalog` and `child_catalog` bind the raw input bytes. The canonical SHA-256 digests are in `details.before` and `details.after`. Parse errors and otherwise passing comparisons with unresolved references in changed schemas return `unknown` and exit `2`. A detected violation still fails if another part of the comparison is incomplete.

This is a structural policy check. It cannot establish general schema containment, authenticate a delegation or enforce the declared limits on a running service.

## Supported catalog formats

Use `--format auto` (the default) or pin the input format with `--format mcp|openai|anthropic|manifest|a2a`.

1. **MCP `tools/list` JSON (`mcp`)**: `{"tools": [...]}` or JSON-RPC response `{"result": {"tools": [...]}}`. Preserves and diffs full MCP 2026-07-28 fields: `name`, `title`, `description`, `inputSchema`, `outputSchema`, `annotations` (known + extra fields), `_meta`, `execution`, `icons`, `x-mcp-header`, and any unknown top-level tool keys. Rejects paginated responses carrying a non-null `nextCursor` (including `""`) or non-complete `resultType`.
2. **OpenAI tool definitions (`openai`)**: `[{"type": "function", "function": {"name", "description", "strict", "parameters"}}]` (or wrapped in `{"tools": [...]}`). `strict: true -> false` is classified as `SCHEMA_WIDENED`.
3. **Anthropic tool definitions (`anthropic`)**: `[{"name", "description", "input_schema"}]` (or wrapped in `{"tools": [...]}`).
4. **Declarative capability manifests (`manifest`)**: TOML `[[tool]]` entries supporting `name`, `description`, `effect`, `approval`, `scopes`, `paths`, `egress`, `max_bytes`, and `max_calls`. `scopes`, `paths`, and `egress` are explicit grant allowlists (omitting them grants none); `effect`, `approval`, `max_bytes`, and `max_calls` are upper bounds (omitting them leaves that bound unconstrained).
5. **A2A Agent Card JSON (`a2a`)** requires nonempty string fields `name` and `url`, and a `skills` array. Each skill needs a unique nonempty string `id`. Mixed card and tool envelopes are rejected, including when the format is pinned.

### A2A Agent Cards

Supply a local snapshot of `/.well-known/agent.json`. Comparison never contacts the advertised URL. Skills are indexed by ID, independent of their order. The card header is stored as `agent_card` in the lockfile and bound to the skill digests, even when there are no skills. Reports use `@agent` for card fields and the skill ID for paths such as `skills.lookup.inputModes`. A2A finding digests bind the complete card because skills inherit card settings.

- A different `url`, a newly enabled `streaming`, `pushNotifications` or `stateTransitionHistory` flag, and added or modified `capabilities.extensions` are high-severity capability changes.
- The checker compares `authentication`, `securitySchemes` and `security`. Removing a declaration or introducing an empty or anonymous alternative fails the gate. Each new `security` alternative must require all schemes and scopes of at least one previous alternative when the parent specifies requirements. Changes to existing scheme definitions fail closed because the checker cannot rank authentication mechanisms by strength.
- New skills and additions to `defaultInputModes`, `defaultOutputModes`, skill `inputModes` or skill `outputModes` widen authority. A missing skill mode list inherits the corresponding card default. Removing a restriction with no declared fallback is treated conservatively.
- Names, descriptions, `provider`, `documentationUrl`, `version`, tags, examples and unrecognized fields are pinned. Modes, tags and security scopes are sets. Example order is preserved. Look-alike and invisible Unicode checks cover card and skill descriptions, tags and examples. Changes to unmodeled fields fail closed.
- Use public card data. Legacy `authentication.credentials` values are stored in the lockfile. Authentication findings omit the raw values.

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
- `path` joins segments with `.`. Names taken from the catalog are escaped so a path has one meaning: `~` is written `~0`, `/` is `~1` and `.` is `~2`. A property literally named `a.b` appears as `inputSchema.properties.a~2b`.
- In pull-request CI, pass `--waivers-from-base <repo-relative-path>` to `scopedrift git` so waivers are loaded from `<base>` via `git show`, blocking PR self-waivers.

## Lockfile integrity & SSH signing (`SCOPEDRIFT-LOCK-1`)

- `scopedrift lock tools.json -o scopedrift.lock --sign-key ~/.ssh/ci_ed25519` writes `scopedrift.lock` and a detached OpenSSH signature `scopedrift.lock.sig` (namespace `scopedrift-lock`, delegated to `ssh-keygen -Y sign`). The signed bytes are the bytes written, passed over stdin; if signing fails neither file is touched. Paths starting with `-` are refused.
- `scopedrift verify - --lock scopedrift.lock --sig scopedrift.lock.sig --allowed-signers allowed_signers --principal ci@example.com` verifies the signature via `ssh-keygen -Y verify` before checking catalog integrity.
- Alternatively, pin the raw lockfile bytes out of band with `--expect-lock-sha256 <64-hex>`.
- Digests cover numbers by value: `1`, `1.0` and `1e0` are the same. Integers are exact up to 2^127. A larger one, or a decimal, is refused with exit `2` when it has more digits than a 64-bit float can hold, as with `0.10000000000000001`. Two such numbers would look the same.
- Digests ignore order where it has no meaning in JSON Schema: in `required`, in `enum` and in a list of types. Any other list keeps its order, and so does everything under a keyword that `scopedrift` does not know.

## Constructive widening witnesses (default & `--explain`)

Removing a `oneOf` branch is a potential `SCHEMA_WIDENED` change. An input that matched two branches used to be rejected and can now match exactly once. Duplicate branches count individually. Even when the branches are disjoint and no witness exists, the widening gate fails conservatively. Removing a branch from `anyOf` still narrows the union.

For a `SCHEMA_WIDENED` finding, `scopedrift` synthesizes a concrete JSON argument and checks it against both schemas with an internal validator:

- **`verified`**: `before` definitely rejects the value, `after` definitely accepts it, and (where constructible) `before` with only that single constraint loosened accepts it too. Core verified witnesses are printed by default; `--explain` adds rule evidence, undecided witness diagnostics, and suspicious description diffs.
- **`undecided`**: no isolated value was found, or a schema that applies to it is not fully modeled, or either schema has a `$ref` that cannot be resolved.

Human terminal output uses subtle ANSI colors only when stdout/stderr is a TTY and honors `NO_COLOR`, `CLICOLOR=0`, and `TERM=dumb`; piped output is always ANSI-free.

The validator works from an allow-list. These keywords are implemented: `type`, `enum`, `const`, `minLength`, `maxLength`, `minimum`, `maximum`, `exclusiveMinimum`, `exclusiveMaximum`, `multipleOf` (integers), `minItems`, `maxItems`, `uniqueItems`, `items` (one schema), `minProperties`, `maxProperties`, `required`, `properties`, `additionalProperties`, `allOf`, `anyOf` and `oneOf`. Annotations (`title`, `description`, `default`, `examples`, `deprecated`, `readOnly`, `writeOnly`, `$comment`, `x-mcp-header`) are ignored. Any other keyword, a malformed value, or an unknown `$schema` leaves the schema undecided.

Validators disagree about a keyword whose value has the wrong type, such as `"maxLength": "10"` or `"required": true`. Every change from, to or between such values is a `SCHEMA_WIDENED` finding, or `DESCRIPTION_DRIFT` for `title` and `description`. A `null` counts as a missing keyword.

## Suspicious text

Every text and name that is new in a tool definition is checked for instructions and hidden characters, wherever it stands: in a `pattern`, under an unknown keyword or in a value of the wrong type as well as in a description. Text that stood anywhere in the previous definition was reviewed there and is left out. So is a single word such as `base64` outside the usual places for text, unless it hides a character.

## Local `$ref` resolution

References of the form `#/...` that address a subschema (`#/$defs/Name`, `#/definitions/Name`, `#/properties/name`) are inlined before comparison, so a change to a shared definition is reported where it takes effect, with a witness. The definition itself gets a `CHANGED_NEUTRAL` note, plus `SUSPICIOUS_DESCRIPTION` or `DESCRIPTION_DRIFT` when its text changed.

Constraints beside `$ref` apply together with the target in Draft 2019-09, 2020-12 and when `$schema` is absent.

A changed schema is compared verbatim and fail-closed, with the reason listed in the receipt's `details.unresolved_refs` and `complete` set to `false`, when it contains:

- a cycle, more than 32 chained references, nesting beyond 64 levels, or an expansion beyond 8 MiB;
- an external reference, an anchor, or a pointer that does not address a subschema (nothing is fetched);
- `$dynamicRef`, `$recursiveRef`, an embedded `$id`, or a constraint beside `$ref` in Draft 7 or earlier.

## Probe transports

| | stdio (`-- <cmd>`) | Streamable HTTP (`--url`) |
| --- | --- | --- |
| Scheme | child process | `http://` only; `https://` is refused with advice |
| Responses | newline-delimited JSON | `application/json` or `text/event-stream` |
| Session | one process per capture | `Mcp-Session-Id`, ended with `DELETE` |
| Limits | 4 MiB per message, 32 MiB per capture, 128 pages, `--timeout-ms` | the same |
| On timeout | the server's process group is killed | connections are closed |

Both answer server `ping` requests and leave every other server request unanswered. A process that calls `setsid` leaves the group and survives the kill, but cannot delay the probe. The HTTP client does not follow redirects, accept content codings, or resume a dropped event stream. Receipts name the program or URL without arguments or query string, since those may carry credentials.

## SARIF 2.1.0 & `thulite-evidence-v1`

- `--sarif <file>` writes SARIF 2.1.0 for GitHub Code Scanning. On exit `2` (parse error, incomplete pagination, signature failure), `scopedrift` still writes a valid SARIF envelope with `"executionSuccessful": false` so CI pipelines do not treat crashes as clean passes.
- `--evidence <file>` (`diff`, `check-attenuation`, `verify`, `git`, `probe`, `audit-fleet`) writes a deterministic `thulite-evidence-v1` receipt with exactly these top-level keys:

| Key | Value |
| --- | --- |
| `schema`, `tool`, `tool_version`, `command` | `"thulite-evidence-v1"`, `"scopedrift"`, the crate version, the subcommand |
| `outcome` | `pass` or `fail` for a gate, `info` for a single-capture `probe`, `unknown` on exit `2` |
| `complete` | `false` on any error or unresolved `$ref` in a changed schema |
| `exit_code` | The process exit status |
| `subjects` | `{role, name, sha256}` of the raw bytes of every input read, sorted |
| `claims`, `non_claims` | What the run established, and what it did not |
| `details` | Findings, witnesses, canonical catalog digests, probe captures |

In every JSON output, control, bidi and invisible characters are written as `\uXXXX`.
