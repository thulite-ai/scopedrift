# Changelog

## 0.3.0 · 2026-12-22

- Hostile text is found wherever it stands in a tool. The check used to read descriptions, defaults and similar places. Instructions in a `pattern`, in a new `required` name or in a value of the wrong type, such as `"title": ["..."]`, passed with exit 0, and many of them were printed as `UNCHANGED`.
- A keyword with a value of the wrong type, such as `"maxLength": "10"`, fails closed like an unknown keyword. A `title` or `description` of the wrong type counts as `DESCRIPTION_DRIFT`, which passes by default. Adding, changing or removing such a value used to be left out of the report.
- Numbers are compared exactly. `9007199254740993.0` used to be read as `9007199254740992`, so raising a bound from one to the other was `UNCHANGED`. A number with more digits than a 64-bit float can hold, such as `0.10000000000000001` or 2^256 - 1 written in full, is refused with exit 2.
- A list under a keyword that JSON Schema does not have, such as `"x-ui": {"enum": [...]}`, keeps its order. A changed order used to be `UNCHANGED`. A lockfile that pins such a list may need a new `lock`.
- An OpenAI tool with a field named `function.` and more beside its `function` is refused. Such a field could hide a change inside `function`.
- `diff` explains why two digests differ when it finds no drift.
- A schema with `unevaluatedProperties` or `unevaluatedItems` now fails when a new `allOf` branch, a new `anyOf` or `oneOf`, or a new `additionalProperties` or `items` schema lets through keys or items it used to reject. These changes were reported as narrowed, and adding `additionalProperties: true` was reported as unchanged.
- `probe` now fails with exit 2 when a `tools/list` page carries a `resultType` other than `"complete"`, as `diff`, `lock` and `verify` already do for a saved snapshot. It used to merge the page into a complete catalog.
- `verify` now reports a tool whose pinned digest changed when no other rule fires, for example after its `anyOf` branches were reordered or `additionalProperties: true` was spelled out. It used to print `UNCHANGED` and exit 0 beside two different digests. The new finding is `CHANGED_NEUTRAL`, so `--fail-on any`, the default for `verify`, exits 1. `diff` is unchanged.
- `probe` ends the server's helper processes on systems that have no `kill` program. The fallback failed where `/bin/sh` is Dash, as on Debian and Ubuntu.
- A TOML key or table name with very many parts is refused. It used to overflow the stack and crash.
- A TOML file that defines the same table twice is refused, whether by a header, a dotted key or a value. Other readers refuse such a file, and scopedrift merged the two. A table below `[[name]]` may now follow each of them, and a text may end with quotes right before its closing `"""`.
- TOML files may start with a byte order mark. A carriage return without a line feed is refused.
- A command line that is refused, for example for a misspelled option, turns older reports at its `--evidence` and `--sarif` paths into error reports. They used to stay there and say that the check passed. The same goes for an argument that is not valid UTF-8.
- An output never replaces an input file. `scopedrift diff a.json b.json --evidence a.json` used to write its report over the catalog, and so did `diff a.json --evidence b.json`, where the second catalog was left out. Two outputs that name one file, also through a link to a file that is not there yet, and an output option without its path are errors with exit 2 as well. `-o -` means stdout. A path that starts with a dash is written `./-name` or `--evidence=-name`.
- The GitHub Action uses a `scopedrift` on `PATH` only when it has the version of the action's tag. An older one used to run in its place and could pass what the tagged version fails.
- The GitHub Action downloads the release of its tag also where GitHub does not tell it the tag, which can happen in an action made of steps. It used to build scopedrift from source there, which takes longer.
- A reader that leaves early, such as `head`, no longer turns the answer into an error with exit 2. The exit code stays the verdict, and so does the evidence file. `replay` stopped with a panic message in that case, and on a full disk.
- `probe` writes invisible and control characters as escapes when it prints a snapshot to a terminal. A server could clear the screen or turn text around with them. A pipe and a file still get the exact bytes.
- A name or text such as `##[add-mask]a` or `::error::b` is printed with an escape, so that a catalog cannot give commands to the CI runner that shows the log.
- SARIF names a catalog as a URI. A space, `#` or `%` in its path used to be written as it was, so a code scanning page could not find the file.
- Text output and evidence claims count in plain words, such as `1 capture` and `3 findings`. The JSON fields are unchanged.

## 0.2.1 · 2026-12-19

Save verified input and output examples with `diff --export-tests`. Replay them against the earlier or proposed catalog without calling a server.
