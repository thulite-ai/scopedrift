import { loadEngine } from "./engine.js";
import { presets } from "./presets.js";

const $ = (id) => document.getElementById(id);

const KIND_LABELS = {
  CAPABILITY_WIDENED: "Capability widened",
  SCHEMA_WIDENED: "Schema widened",
  SUSPICIOUS_DESCRIPTION: "Suspicious text",
  DESCRIPTION_DRIFT: "Text changed",
  NARROWED: "Narrowed",
  CHANGED_NEUTRAL: "Neutral change",
};

// Catalog text is hostile input: every node is built with textContent.
function element(tag, className, ...children) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  node.append(...children);
  return node;
}

/** Names every character a reader could mistake for something else. */
function unusualCharacters(text) {
  const seen = new Map();
  for (const char of text) {
    if (!/[\n\t\x20-\x7e]/.test(char)) seen.set(char, (seen.get(char) ?? 0) + 1);
  }
  if (seen.size === 0) return "";
  const names = [...seen].slice(0, 6).map(([char, count]) => {
    const code = `U+${char.codePointAt(0).toString(16).toUpperCase().padStart(4, "0")}`;
    const shown = /[\p{L}\p{N}\p{P}\p{S}]/u.test(char) ? `${char} ` : "";
    return `${shown}${code}${count > 1 ? ` ×${count}` : ""}`;
  });
  const more = seen.size > 6 ? `, and ${seen.size - 6} more` : "";
  return `Not plain ASCII: ${names.join(", ")}${more}`;
}

function compactWitnessExample(raw) {
  try {
    const parsed = JSON.parse(raw);
    const compact = (value) => {
      if (typeof value === "string") {
        const chars = [...value];
        if (chars.length <= 64) return value;
        const first = chars[0];
        if (chars.every((c) => c === first) && /^[\x21-\x7e]$/.test(first) && !/["'\\]/.test(first)) {
          return `${first.repeat(12)}... (${chars.length}x '${first}')`;
        }
        return `${chars.slice(0, 32).join("")}... (${chars.length} chars)`;
      }
      if (Array.isArray(value)) {
        if (value.length <= 8) return value.map(compact);
        return [...value.slice(0, 3).map(compact), `... (${value.length} items total)`];
      }
      if (value && typeof value === "object") {
        const entries = Object.entries(value);
        const kept = entries.length <= 16 ? entries : entries.slice(0, 8);
        const out = Object.fromEntries(kept.map(([k, v]) => [k, compact(v)]));
        if (entries.length > 16) out["..."] = `(${entries.length} keys total)`;
        return out;
      }
      return value;
    };
    return JSON.stringify(compact(parsed));
  } catch {
    return raw.length > 400 ? `${raw.slice(0, 400)}... (${raw.length} characters)` : raw;
  }
}

function renderWitness({ status, example, explanation }) {
  const verified = status === "verified";
  const box = element(
    "div",
    `witness ${status}`,
    element("strong", "", verified ? "Verified example" : "No verified example"),
    verified ? " rejected before, accepted now" : `: ${explanation}`,
  );
  if (example) {
    box.append(element("pre", "", compactWitnessExample(example)));
  }
  return box;
}

function renderFinding(finding) {
  const label = KIND_LABELS[finding.kind] ?? finding.kind;
  const heading = element("h2", "", element("span", "", label), ` in ${finding.tool}`);
  const box = element("article", `finding ${finding.severity}`, heading, element("code", "", finding.path));
  box.append(element("p", "", finding.message));
  if (finding.witness) box.append(renderWitness(finding.witness));
  return box;
}

function show(state, status, counts) {
  $("result").dataset.state = state;
  $("status").textContent = status;
  $("counts").textContent = counts;
}

function render(result) {
  const panel = $("panel-findings");
  $("terminal").textContent = result.human;
  $("evidence").textContent = result.evidence;
  if (result.error !== null) {
    show("error", "No verdict", result.error);
    panel.replaceChildren(element("p", "", "Fix the catalog above to compare again."));
    return;
  }
  const { findings } = result.report;
  const verified = findings.filter((f) => f.witness?.status === "verified").length;
  const plural = (n, word) => `${n} ${word}${n === 1 ? "" : "s"}`;
  show(
    result.exitCode === 0 ? "pass" : "fail",
    result.exitCode === 0 ? "Pass" : "Fail",
    `exit ${result.exitCode}, ${plural(findings.length, "finding")}, ${plural(verified, "verified example")}`,
  );
  panel.replaceChildren(
    ...(findings.length ? findings.map(renderFinding) : [element("p", "", "The two catalogs are equivalent.")]),
  );
}

let compare;
let latest = 0;

async function run() {
  if (!compare) return;
  const ticket = ++latest;
  $("before-chars").textContent = unusualCharacters($("before").value);
  $("after-chars").textContent = unusualCharacters($("after").value);
  try {
    const result = await compare({
      before: $("before").value,
      after: $("after").value,
      failOn: $("policy").value,
    });
    if (ticket === latest) render(result);
  } catch (error) {
    if (ticket !== latest) return;
    show("error", "The module stopped", error.message);
    for (const id of ["terminal", "evidence", "panel-findings"]) $(id).textContent = "";
  }
}

/** Scrolls the After editor so the first changed line is in view. */
function revealChange(before, after) {
  const old = before.split("\n");
  const changed = after.split("\n").findIndex((line, i) => line !== old[i]);
  const style = getComputedStyle($("after"));
  $("after").scrollTop = Math.max(0, changed - 3) * parseFloat(style.lineHeight);
}

function choose(preset) {
  $("before").value = preset.before;
  $("after").value = preset.after;
  revealChange(preset.before, preset.after);
  $("summary").textContent = preset.summary;
  for (const button of $("presets").children) {
    button.setAttribute("aria-pressed", String(button.dataset.id === preset.id));
  }
  run();
}

for (const preset of presets) {
  const button = element("button", "", preset.title);
  button.type = "button";
  button.dataset.id = preset.id;
  button.addEventListener("click", () => choose(preset));
  $("presets").append(button);
}

let pending;
for (const id of ["before", "after"]) {
  $(id).addEventListener("input", () => {
    for (const button of $("presets").children) button.setAttribute("aria-pressed", "false");
    $("summary").textContent = "Your own edit.";
    clearTimeout(pending);
    pending = setTimeout(run, 120);
  });
}
$("policy").addEventListener("change", run);

const tabs = [...document.querySelectorAll('[role="tab"]')];
function selectTab(tab) {
  for (const other of tabs) {
    const selected = other === tab;
    other.setAttribute("aria-selected", String(selected));
    other.tabIndex = selected ? 0 : -1;
    $(other.getAttribute("aria-controls")).hidden = !selected;
  }
}
for (const [index, tab] of tabs.entries()) {
  tab.addEventListener("click", () => selectTab(tab));
  tab.addEventListener("keydown", (event) => {
    const step = { ArrowRight: 1, ArrowLeft: -1 }[event.key];
    if (!step) return;
    const next = tabs[(index + step + tabs.length) % tabs.length];
    selectTab(next);
    next.focus();
  });
}

$("copy").addEventListener("click", async () => {
  let label = "Copied";
  try {
    await navigator.clipboard.writeText($("evidence").textContent);
  } catch {
    label = "Copy failed";
  }
  $("copy").textContent = label;
  setTimeout(() => ($("copy").textContent = "Copy"), 1500);
});
$("download").addEventListener("click", () => {
  const url = URL.createObjectURL(new Blob([$("evidence").textContent], { type: "application/json" }));
  const link = element("a");
  link.href = url;
  link.download = "scopedrift-evidence.json";
  link.click();
  URL.revokeObjectURL(url);
});

choose(presets.find((p) => p.id === location.hash.slice(1)) ?? presets[0]);
try {
  const response = await fetch("scopedrift_lab.wasm");
  if (!response.ok) throw new Error("scopedrift_lab.wasm is missing. Run build.sh, then reload.");
  compare = await loadEngine(await response.arrayBuffer());
  run();
} catch (error) {
  show("error", "The module did not load", error.message);
}
