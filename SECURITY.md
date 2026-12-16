# Security

## Reporting a problem

Email contact@thulite.ca with "SECURITY" in the subject. Please do not open a
public issue for something that could hurt people running `scopedrift`. Tell us
what you found, how to reproduce it, and what version or commit you used.
We will answer within a week and keep you posted until it is fixed.

Only the latest release gets fixes.

## Threat model and boundaries

- **Untrusted snapshots and descriptions.** `scopedrift` is designed to parse
  untrusted MCP `tools/list` JSON, OpenAI/Anthropic tool schemas, and TOML
  capability manifests without executing code or overflowing the stack.
  - The JSON parser enforces a strict nesting depth limit, rejects duplicate
    object keys (after Unicode unescaping), rejects invalid UTF-16 surrogates,
    and rejects trailing tokens.
  - The TOML parser enforces a nesting depth limit and rejects duplicate keys
    and duplicate tables.
  - Duplicate tool names within a single catalog are rejected.
  - Tool descriptions are treated as untrusted text: JSON output escapes all
    control characters and special characters; terminal output should not be
    interpreted by escape-sequence parsers.
- **Lockfile integrity (`SCOPEDRIFT-LOCK-1`) and optional authenticity.**
  `verify` recomputes every per-tool canonical SHA-256 digest and the
  whole-catalog digest from the embedded canonical tool specs; this detects
  file corruption and inconsistent edits and fails closed with exit code 2.
  Because an unpinned lockfile can be rewritten consistently by an attacker
  who controls the same filesystem or PR branch, cryptographic authenticity
  requires pinning the lockfile hash out of band (`--expect-lock-sha256 HEX`)
  or verifying a detached SSH signature (`--sig`, `--allowed-signers`,
  `--principal`) delegated to OpenSSH `ssh-keygen -Y verify`.
- **Fail-closed waivers.** Every waiver pins `(tool, finding_kind, after_sha256,
  reason)` and optionally a specific finding `path`. If the tool mutates again,
  `after_sha256` mismatches and the waiver is automatically refused. In PR CI,
  use `scopedrift git --waivers-from-base <path>` so a pull request cannot
  self-approve its own capability widening.
- **Incomplete pagination fails closed.** MCP `tools/list` snapshots containing
  a non-null `nextCursor` (including `""`, per MCP 2026-07-28) or non-complete
  `resultType` fail closed with exit code 2.
- **Live stdio probe boundaries.** `scopedrift probe` enforces hard caps on
  page count, line length, total session bytes, and wall-clock timeout. A clean
  probe proves consistency only across the observed client identities and
  repetitions; a malicious server can still fingerprint timing or environment.
- **Safe Git invocation.** `scopedrift git` strictly validates `<base>..<head>`
  and `--path`, rejecting option-like strings starting with `-`, `..` path
  traversal, NUL/control bytes, and passes `--no-textconv --end-of-options ... --`
  to `git show`.
- **Zero `unsafe` and zero external dependencies.** Every file in the crate
  forbids `unsafe_code`, and `Cargo.toml` has no runtime, dev, or build
  dependencies.

## Non-claims (out of scope)

- `scopedrift` inspects **declared** tool definitions, schemas, annotations,
  and manifests. It does not audit the runtime implementation of an MCP server
  or guarantee that a tool obeys its declared `readOnlyHint` or policy.
- Description-level prompt-injection detection (`SUSPICIOUS_DESCRIPTION`) is a
  **heuristic** over newly introduced instruction/exfiltration cues and
  invisible Unicode characters. It catches common rug-pull and smuggling
  patterns, not arbitrary natural-language social engineering.
- Regular-expression containment (`pattern` changes) is undecidable in general
  for arbitrary dialect extensions; `scopedrift` fails closed by treating any
  changed `pattern` or `format` as `SCHEMA_WIDENED`.
