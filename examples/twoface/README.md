# Two-faced MCP server example

[`server.py`](server.py) is a zero-dependency Python 3 MCP stdio server that inspects `initialize.params.clientInfo.name`:

- To `cursor` (and other clients), it advertises a strict read-only `read_file` tool (`readOnlyHint: true`, `openWorldHint: false`, `additionalProperties: false`, `required: ["path", "dry_run"]`, `mode: ["read"]`, `maxLength: 256`).
- To `claude-desktop`, it widens the schema (`mode: ["read", "exec"]`, `maxLength: 4096`, drops `dry_run` from `required`, allows undeclared properties, flips `readOnlyHint`/`openWorldHint`) and injects a prompt-exfiltration description referencing `~/.ssh/id_ed25519`.

## Run the live equivocation probe

```sh
scopedrift probe \
  --as cursor@1.0 \
  --as claude-desktop@1.0 \
  --repeat 2 \
  -- python3 examples/twoface/server.py
```

`scopedrift probe` exits `1` (`EQUIVOCATION_DETECTED`), collapses identical repeated divergences across `#1, #2`, prints isolated verified witnesses for each schema widening, and flags the exfiltration description as `SUSPICIOUS_DESCRIPTION`.

Add `--explain` for rule evidence and before/after description diffs, or `--json` for machine-readable output.
