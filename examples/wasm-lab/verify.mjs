// Runs every preset through the compiled module, using the same engine.js the
// page uses.
//
//   node examples/wasm-lab/verify.mjs

import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";

import { loadEngine } from "./engine.js";
import { presets } from "./presets.js";

const EVIDENCE_KEYS = [
  "schema", "tool", "tool_version", "command", "outcome", "complete",
  "exit_code", "subjects", "claims", "non_claims", "details",
];

const bytes = await readFile(new URL("./scopedrift_lab.wasm", import.meta.url));
const compare = await loadEngine(bytes);

for (const { id, before, after, expect } of presets) {
  const result = await compare({ before, after });
  const { findings } = result.report;
  assert.equal(result.error, null, id);
  assert.equal(result.exitCode, expect.exitCode, id);
  assert.deepEqual([...new Set(findings.map((f) => f.kind))].sort(), expect.kinds, id);

  const verified = findings.filter((f) => f.witness?.status === "verified");
  if (expect.paths) {
    assert.deepEqual(findings.map((f) => f.path).sort(), expect.paths, id);
    assert.equal(result.report.before.format, "a2a", id);
    assert.equal(result.report.after.format, "a2a", id);
  }
  if (expect.witness) {
    const examples = verified.map((f) => f.witness.example);
    assert.ok(examples.some((e) => expect.witness.test(e)), `${id}: ${examples}`);
  }
  if (expect.message) {
    assert.ok(findings.some((f) => expect.message.test(f.message)), id);
  }

  const evidence = JSON.parse(result.evidence);
  assert.deepEqual(Object.keys(evidence), EVIDENCE_KEYS, id);
  assert.equal(evidence.outcome, expect.exitCode === 0 ? "pass" : "fail", id);
  assert.equal(evidence.subjects.length, 2, id);
  assert.notEqual(evidence.non_claims.length, 0, id);
  assert.equal((await compare({ before, after })).evidence, result.evidence, `${id}: not deterministic`);

  console.log(`ok  ${id}: exit ${result.exitCode}, ${findings.length} finding(s), ${verified.length} verified witness(es)`);
  for (const f of verified) {
    const { example } = f.witness;
    console.log(`      ${f.path}: ${example.length > 72 ? `${example.slice(0, 72)}...` : example}`);
  }
}

const broken = await compare({ before: "{", after: "{}" });
assert.equal(broken.exitCode, 2);
assert.match(broken.error, /before\.json:1:/);
assert.equal(JSON.parse(broken.evidence).outcome, "unknown");
console.log("ok  malformed input: exit 2, outcome unknown");

console.log(`scopedrift_lab.wasm: ${bytes.length} bytes`);
