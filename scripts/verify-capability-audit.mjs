// Check the 78 defensive capability contracts offline. Only --test invokes
// the local Go toolchain. The default check reads files and runs no tests.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { readFileSync, realpathSync, statSync } from "node:fs";
import { isAbsolute, join, posix, relative } from "node:path";
import { fileURLToPath } from "node:url";

const root = realpathSync(fileURLToPath(new URL("../", import.meta.url)));
const docs = "docs/enterprise/";
const files = new Map();

function read(name) {
  assert.match(name, /^[\w./-]+$/, "Expected a local repository path");
  assert(!posix.isAbsolute(name) && !name.split("/").some(p => !p || p === ".." || p === "."), name);
  if (!files.has(name)) {
    const path = realpathSync(join(root, name));
    const local = relative(root, path);
    assert(!isAbsolute(local) && !/^\.\.(?:[\\/]|$)/.test(local) && statSync(path).isFile(), name);
    const content = readFileSync(path, "utf8").replace(/\r\n/g, "\n");
    assert(content.trim(), "Empty evidence file " + name);
    files.set(name, content);
  }
  return files.get(name);
}

const raw = read(docs + "capability-audit.json");
const audit = JSON.parse(raw);
assert.equal(JSON.stringify(audit, null, 2), raw.trimEnd(), "Expected unique keys and two-space audit JSON");
const markdown = read(docs + "capability-audit.md");
const contracts = read(docs + "capabilities.md");
const delivery = read(docs + "delivery.md");
const upstreams = read(docs + "upstreams.md");
const labels = { synthetic: "合成验收", partial: "部分支持", uncovered: "未覆盖" };
const ids = [..."ABCDEFGH"].flatMap(group =>
  Array.from({ length: group === "G" ? 27 : group === "H" ? 15 : 6 },
    (_, i) => "K-" + group + String(i + 1).padStart(group >= "G" ? 2 : 1, "0")));
const dependencies = new Map();
for (const m of delivery.matchAll(/^### (W\d+)　[^\n]*\n\n\*\*主责\*\*[^\n]*?\*\*前置\*\*\s*(.*?)\s*·/gm)) {
  assert(!dependencies.has(m[1]), "Duplicate work package " + m[1]);
  assert(m[2] === "无" || m[2].includes("[W"), m[1]);
  dependencies.set(m[1], [...m[2].matchAll(/\[(W\d+)\]/g)].map(v => v[1]));
}
assert.equal(dependencies.size, 30, "Original work package count");

function rows(md) {
  return md.split("\n").filter(line => line.startsWith("| **K-"));
}

function checkContract(r, original) {
  const fields = original.split("|").map(s => s.trim());
  assert.equal(fields.length, 7, r.id);
  assert(fields[1].startsWith("**" + r.id + " " + r.name + "**<br>"), r.id);
  assert.equal(fields[2].split("<br>")[0].split(" · ").at(-1), r.mode, r.id);
  const refs = [...fields[2].matchAll(/\[(U\d\d)\]\(upstreams\.md#(u\d\d)\)/g)].map(([, id, anchor]) => {
    assert.equal(anchor, id.toLowerCase(), r.id + " upstream anchor");
    return id;
  });
  assert.deepEqual(r.upstream_refs, refs, r.id + " upstream references");
  assert.equal(new Set(refs).size, refs.length, r.id + " duplicate upstream");
  assert.equal(fields[3], r.contract, r.id + " contract");
  assert.equal(fields[4], r.acceptance, r.id + " acceptance");
  const w = r.work_package;
  assert.equal(fields[5], r.stage + " [" + w + "](delivery.md#" + w.toLowerCase() + ")", r.id);
  assert(dependencies.has(w), r.id + " work package");
  assert.equal(r.issue, 28 + Number(w.slice(1)), r.id + " original issue");
  assert.deepEqual(r.original_prerequisites, dependencies.get(w), w + " original prerequisites");
}

function upstreamLink(id) {
  return "[" + id + "](upstreams.md#" + id.toLowerCase() + ")";
}

function displayRow(r) {
  const gates = r.start_gates.filter(g => g !== "L").join(" · ") || "L";
  const evidence = r.status === "uncovered" ? "[边界](../../" + r.context[0] + ")" :
    "[实现](../../" + r.implementation[0] + ") · " +
    "[测试](../../" + r.tests[0].path + ")";
  const w = r.work_package;
  const refs = r.upstream_refs.length ? "<br>" + r.upstream_refs.map(upstreamLink).join(" ") : "";
  return "| **" + r.id + " " + r.name + "**<br>[" + w + "](delivery.md#" + w.toLowerCase() +
    ") · " + r.mode + refs + " | " + labels[r.status] + "<br>" + gates + " | " +
    r.observed + r.limit + " " + evidence + " | " + r.next_acceptance + " |";
}

function displayRevision({ issue, pull_request: pr, topic, items, guide }) {
  const repo = "https://github.com/Coff0xc/catchclaw/";
  const link = pr === null ? "本地核对" : "[PR #" + pr + "](" + repo + "pull/" + pr + ")";
  return "| [#" + issue + "](" + repo + "issues/" + issue + ") · " + link + " | [" + topic +
    "](" + guide + ") | " + items.join("、") + " |";
}

function sourceRow(sources, usage, name) {
  const members = sources.filter(s => s.usage === usage);
  return "| " + name + " | " + members.length + " | " + members.map(s => upstreamLink(s.id)).join(" ") + " |";
}

const usageLabels = { dependency: "直接依赖", fixture: "公开测试样例", projection: "限定格式或字段", reference: "仅作设计参考" };

// Match the historical source register, not the latest branch contents.
// Local format readers are separate from imported modules and test data.
function checkSources(a, md) {
  assert.equal(a.upstream_source, docs + "upstreams.md");
  const upstreamRows = upstreams.split("\n").filter(l => l.startsWith('| <a id="u'));
  const mentions = a.items.flatMap(r => r.upstream_refs);
  assert.equal(upstreamRows.length, 45);
  assert.equal(mentions.length, 114);
  assert.equal(a.upstream_register.length, upstreamRows.length);
  const known = new Set();
  for (const [i, s] of a.upstream_register.entries()) {
    const id = "U" + String(i + 1).padStart(2, "0");
    assert.equal(s.id, id);
    known.add(id);
    const fields = upstreamRows[i].split("|").map(t => t.trim());
    assert.equal(fields.length, 7, id);
    assert.equal(fields[1], '<a id="' + id.toLowerCase() + '"></a>' + id, id);
    assert(fields[2].startsWith("[" + s.repository + "](https://github.com/" + s.repository + "/"), id);
    assert(fields[2].endsWith("<br>\x60" + s.path + "\x60"), id + " upstream file");
    assert(fields[4].startsWith("[" + s.license_hint + "]("), id + " license hint");
    assert.match(s.blob_id, /^[a-f0-9]{40}$/, id);
    assert.equal(fields[5], "\x60" + s.blob_id + "\x60", id + " upstream blob");
    assert(Object.hasOwn(usageLabels, s.usage), id + " source usage");
    if (s.usage === "reference") {
      assert(!s.items && !s.evidence && !s.marker && !s.module && !s.version && !s.commit, id);
      continue;
    }
    assert(s.items.length && new Set(s.items).size === s.items.length, id);
    const fixture = s.usage === "fixture";
    for (const item of s.items) {
      const row = a.items.find(r => r.id === item);
      assert(row?.upstream_refs.includes(id) && row.status !== "uncovered", id + " mapped item");
      assert((fixture ? row.context : row.implementation).includes(s.evidence), id + " evidence " + item);
    }
    const body = read(s.evidence);
    assert(s.marker.trim() && body.includes(s.marker), id + " local marker");
    if (fixture) {
      assert.equal(id, "U06");
      assert.match(s.commit, /^[a-f0-9]{40}$/);
      const guide = read(docs + "provenance.md");
      assert(guide.includes(s.repository + "/blob/" + s.commit + "/" + s.path) && guide.includes(s.blob_id), id);
      assert.equal(JSON.parse(body).dataLicense, "CC0-1.0");
    } else if (s.usage === "dependency") {
      const mod = s.module + " " + s.version;
      assert.match(s.version, /^v\d+\.\d+\.\d+$/, id);
      assert(read("go/go.mod").split("\n").some(line => line.trim() === mod), id + " direct dependency");
      assert(read("go/go.sum").split("\n").some(line => line.startsWith(mod + " h1:")), id + " checksum entry");
      assert(s.marker.startsWith('"' + s.module + "/") && body.split("\n").some(line => line.trim() === s.marker),
        id + " direct import");
      assert(md.includes(mod), id + " dependency version");
    } else {
      assert(!s.commit && !s.module && !s.version && s.evidence.endsWith(".go"), id + " format projection");
    }
  }
  assert.deepEqual(new Set(mentions), known, "Upstream IDs in the original contracts");
  const shown = md.split("\n").filter(line => line.startsWith("| ") && line.includes("](upstreams.md#") && !line.startsWith("| **K-"));
  assert.deepEqual(shown, Object.entries(usageLabels).map(([usage, name]) => sourceRow(a.upstream_register, usage, name)),
    "Upstream usage table");
}

function checkEvidence(r, suites) {
  for (const field of ["observed", "limit", "next_acceptance"]) assert(r[field].trim(), r.id + " " + field);
  assert(Object.hasOwn(labels, r.status), r.id + " unknown status");
  if (r.status === "uncovered") {
    assert(r.context.length && !r.implementation.length && !r.tests.length, r.id + " boundary evidence");
  } else {
    assert(r.implementation.length && r.tests.length, r.id + " evidence");
  }
  for (const path of r.implementation) {
    assert(!path.endsWith("_test.go") && /\.(go|js|html|schema\.json)$/.test(path), r.id + " implementation");
  }
  for (const paths of [r.implementation, r.context]) {
    assert.equal(new Set(paths).size, paths.length, r.id + " repeated file");
    for (const file of paths) read(file);
  }
  const named = new Set();
  for (const { path, symbol } of r.tests) {
    assert.match(path, /^go\/(?:internal\/(?:enterprise\/\w+|cli|i18n)|pkg\/catchclaw\/\w+|cmd\/(?:directory-sync|ingress-sync|package-workbench|profile-review|recheck|review-copy|review-mcp|review-summary|ticket-queue))\/[\w-]+_test\.go$/, r.id);
    assert.match(symbol, /^Test[A-Z0-9_]\w*$/, r.id);
    const declaration = new RegExp("^func " + symbol + "\\(\\w+ \\*testing\\.T\\)\\s*\\{", "m");
    assert(declaration.test(read(path)), r.id + " missing Go test " + path + " " + symbol);
    const pkg = posix.dirname(path).slice("go/".length);
    const key = pkg + "/" + symbol;
    assert(!named.has(key), r.id + " repeated test " + key);
    named.add(key);
    if (!suites.has(pkg)) suites.set(pkg, new Map());
    const tests = suites.get(pkg);
    assert(!tests.has(symbol) || tests.get(symbol) === path, "Ambiguous test " + key);
    tests.set(symbol, path);
  }
}

function counts(items) {
  return Object.fromEntries(Object.keys(labels).map(k => [k, items.filter(r => r.status === k).length]));
}

function totals(md, name, items, expected) {
  const tally = counts(items);
  assert.deepEqual(expected, tally, name);
  const line = "| " + [name, ...Object.values(tally), items.length].join(" | ") + " |";
  assert.equal(md.split("\n").filter(l => l === line).length, 1, "Missing or duplicate group " + name);
}

function checkHistory(a, md) {
  const previous = a.previous_snapshot;
  const changed = Object.keys(previous.prior_status);
  assert.deepEqual(previous.counts, { synthetic: 17, partial: 41, uncovered: 20 }, "Previous snapshot");
  assert(md.includes("保留 " + changed.length + " 项分类变化前的状态"), "Status change summary");
  assert(md.includes("covers " + a.counts.synthetic + " contracts in bounded synthetic scenarios. Another " +
    a.counts.partial + " have partial support and " + a.counts.uncovered + " lack direct coverage."), "English summary");
  const old = a.items.map(r => ({ status: previous.prior_status[r.id] ?? r.status }));
  assert.deepEqual(counts(old), previous.counts, "Recomputed previous snapshot");
  const touched = new Set(), issues = new Set();
  const shown = md.split("\n").filter(l => l.startsWith("| [#"));
  assert.deepEqual(shown, a.revisions.map(displayRevision), "Issue, PR, guide and affected item links");
  for (const { issue, pull_request: pr, topic, items, guide } of a.revisions) {
    assert(Number.isInteger(issue) && issue > 0 && !issues.has(issue), topic);
    issues.add(issue);
    assert(pr === null || (Number.isInteger(pr) && pr > 0), topic);
    assert.match(guide, /^[\w-]+\.md$/);
    read(docs + guide);
    assert(items.length && new Set(items).size === items.length, topic);
    for (const id of items) {
      assert(ids.includes(id), "Unknown revision item " + id);
      touched.add(id);
    }
  }

  for (const id of changed) {
    const status = previous.prior_status[id];
    assert(touched.has(id) && Object.hasOwn(labels, status) && a.items.find(r => r.id === id).status !== status, id);
  }
  for (const set of [previous, a]) {
    const c = set.counts;
    assert(md.includes(c.synthetic + " 项合成验收、" + c.partial + " 项部分支持、" + c.uncovered + " 项未覆盖") ||
      md.includes(c.synthetic + " 项具备限定场景的合成验收，" + c.partial + " 项部分支持，" + c.uncovered + " 项未覆盖"), "Count summary");
    const t = set.test_set;
    assert(md.includes(t.named_references + " 次测试引用") && md.includes(t.packages + " 个包中的 " + t.unique_tests + " 个"), "Test summary");
  }
}

function verify(a, md) {
  assert.equal(a.schema, "catchclaw.capability-audit/v1");
  assert.equal(a.path_base, "repository_root");
  assert.equal(a.source, docs + "capabilities.md");
  assert.equal(a.dependency_source, docs + "delivery.md");
  assert.equal(a.priority_source, "https://github.com/Coff0xc/catchclaw/issues/28");
  assert.match(a.as_of_utc, /^\d{4}-\d\d-\d\d$/);
  assert(md.includes(a.as_of_utc + " UTC") && md.includes(a.priority_source) && md.includes(a.priority_updated_at), "Roadmap snapshot");
  assert.match(a.priority_updated_at, /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/);
  assert.deepEqual(Object.keys(a.status_definitions).sort(), Object.keys(labels).sort());
  assert.deepEqual(a.items.map(r => r.id), ids, "Unique K-A1 through K-H15 in the original order");
  const original = rows(contracts), shown = rows(md), suites = new Map();
  assert.equal(original.length, 78);
  assert.equal(shown.length, 78);
  for (const [gate, description] of Object.entries(a.start_gates)) {
    assert(md.includes("| `" + gate + "` | " + description + " |"), gate);
  }
  for (const [i, r] of a.items.entries()) {
    checkContract(r, original[i]);
    assert(r.start_gates[0] === "L" && new Set(r.start_gates).size === r.start_gates.length &&
      r.start_gates.every(g => Object.hasOwn(a.start_gates, g)), r.id + " gate");
    checkEvidence(r, suites);
    assert.equal(shown[i], displayRow(r), r.id + " Markdown does not match the JSON");
  }
  totals(md, "总计", a.items, a.counts);
  assert.deepEqual(Object.keys(a.groups), [..."ABCDEFGH"]);
  for (const [group, { name, items, ...expected }] of Object.entries(a.groups)) {
    const members = a.items.filter(r => r.id[2] === group);
    assert.equal(items, members.length, group);
    assert(contracts.includes("## " + group + "　" + name) && md.includes("## " + group + " · " + name), group);
    totals(md, group + " · " + name, members, expected);
  }
  assert.equal(a.test_set.named_references, a.items.reduce((n, r) => n + r.tests.length, 0));
  assert.equal(a.test_set.unique_tests, [...suites.values()].reduce((n, tests) => n + tests.size, 0));
  assert.equal(a.test_set.packages, suites.size);
  checkHistory(a, md);
  checkSources(a, md);
  for (const [, href] of md.matchAll(/\[[^\]]+\]\(([^)\s]+)\)/g)) {
    if (href.startsWith("https://")) continue;
    const [file, fragment] = href.split("#");
    const target = read(posix.join(docs, file));
    if (fragment) assert(target.includes('<a id="' + fragment + '"></a>'), href);
  }
  return suites;
}

// A name such as TestScenarios occurs in many packages. Use one selector
// per package to avoid running any unrelated top-level test with that name.
function runTests(suites) {
  const module = read("go/go.mod").match(/^module\s+(\S+)/m)[1];
  const env = { ...process.env, GOPROXY: "off", GONOPROXY: "none", GOSUMDB: "off",
    GOWORK: "off", GOTOOLCHAIN: "local", GOFLAGS: "" };
  let total = 0, packages = 0;
  for (const pkg of [...suites.keys()].sort()) {
    const names = [...suites.get(pkg).keys()].sort();
    const pattern = "^(" + names.join("|") + ")$";
    const run = spawnSync("go",
      ["test", "-mod=readonly", "-buildvcs=false", "-count=1", "-p=4", "-json", "-run", pattern, "./" + pkg],
      { cwd: join(root, "go"), windowsHide: true, encoding: "utf8", maxBuffer: 32 * 1024 * 1024, env });
    if (run.error) throw run.error;
    const events = run.stdout.split("\n").filter(Boolean).map(line => JSON.parse(line));
    if (run.status !== 0) {
      const failed = new Set(events.filter(e => e.Action === "fail" && e.Test).map(e => e.Test));
      const detail = events.filter(e => e.Output && (!e.Test || failed.has(e.Test))).map(e => e.Output).join("");
      console.error(run.stderr, detail.slice(-4000));
      throw new Error("Audit test failure in " + pkg + " " + [...failed].join(", "));
    }
    const passed = events.filter(e => e.Action === "pass" && e.Test && !e.Test.includes("/"))
      .map(e => e.Package + "/" + e.Test);
    assert.deepEqual(passed.sort(), names.map(name => module + "/" + pkg + "/" + name),
      "Missing, skipped or unexpected top-level tests in " + pkg);
    total += passed.length;
    if (++packages % 10 === 0) console.log("Checked " + packages + "/" + suites.size + " Go packages.");
  }
  console.log("Passed " + total + " named Go tests across " + suites.size + " packages.");
}

// Exercise failure paths on isolated in-memory copies only.
function selfTest() {
  const edits = [
    a => a.items.pop(),
    a => { a.items[1].id = a.items[0].id; },
    a => { a.items[0].acceptance = "different"; },
    a => { a.items[1].original_prerequisites = []; },
    a => { a.items[0].tests = []; },
    a => { a.items[0].tests[0].symbol = "TestMissingCapabilityEvidence"; },
    a => { a.items[0].implementation = ["../outside.go"]; },
    a => { a.groups.C.synthetic++; },
    a => { a.items.find(r => r.status === "partial").tests = []; },
    a => { a.test_set.unique_tests++; },
    a => { a.items[0].tests.push(a.items[0].tests[0]); },
    a => { a.items[0].start_gates.push(a.items[0].start_gates[0]); },
    a => { a.previous_snapshot.counts.partial--; },
    a => { a.items[0].start_gates.push("UNAUTHORIZED"); },
    a => { a.items[0].upstream_refs = []; },
    a => { a.upstream_register[0].blob_id = "0".repeat(40); },
    a => { a.upstream_register[5].license_hint = "Other"; },
    a => { a.upstream_register[5].commit = "1".repeat(40); },
    a => { a.upstream_register[9].items = ["K-F6"]; },
    a => { a.upstream_register[35].version = "v0.0.0"; },
    a => { a.upstream_register[39].marker = '"github.com/coreos/go-oidc/v3/other"'; },
    a => { a.revisions[0].items.push("K-X1"); },
    a => { a.items[0].status = "uncovered"; }
  ];
  for (const edit of edits) {
    const altered = JSON.parse(raw);
    edit(altered);
    assert.throws(() => verify(altered, markdown), { code: "ERR_ASSERTION" });
  }
  const stale = markdown.replace(audit.items[0].next_acceptance, "outdated");
  assert.throws(() => verify(audit, stale), { code: "ERR_ASSERTION" });
  console.log("Rejected " + (edits.length + 1) + " inconsistent audit fixtures.");
}

const args = process.argv.slice(2);
assert(args.length === 0 || (args.length === 1 && ["--test", "--self-test"].includes(args[0])),
  "Run node scripts/verify-capability-audit.mjs [--self-test | --test]");
const suites = verify(audit, markdown);
console.log("Verified " + ids.length + " capabilities, " + audit.upstream_register.length + " upstream sources, " +
  audit.test_set.named_references + " test references and " + files.size + " local files.");
if (args[0] === "--test") runTests(suites);
if (args[0] === "--self-test") selfTest();
