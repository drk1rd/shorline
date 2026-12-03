"use strict";
const test = require("node:test");
const assert = require("node:assert");
const lib = require("../lib");

const f = (over) => ({
  rule_id: "SL-X-001", title: "RSA key generation", category: "quantum-vulnerable", severity: "high",
  confidence: "high", remediation: "Use ML-KEM.", guide: "rsa",
  location: { path: "src/a.py", line: 11, column: 5 }, ...over,
});

test("levels by category, severity and confidence", () => {
  assert.equal(lib.levelFor(f({})), lib.LEVEL.Warning);
  assert.equal(lib.levelFor(f({ severity: "critical" })), lib.LEVEL.Warning);
  assert.equal(lib.levelFor(f({ severity: "medium" })), lib.LEVEL.Information);
  assert.equal(lib.levelFor(f({ severity: "low" })), lib.LEVEL.Hint);
  assert.equal(lib.levelFor(f({ category: "secret" })), lib.LEVEL.Error);
  assert.equal(lib.levelFor(f({ category: "pq-ready" })), null);
  assert.equal(lib.levelFor(f({ category: "info" })), null);
  assert.equal(lib.levelFor(f({ confidence: "low" })), null);
});

test("report to diagnostics: 0-based positions, grouping, guide links", () => {
  const report = { findings: [f({}), f({ location: { path: "src/a.py", line: 20 } }), f({ guide: null, location: { path: "b.go", line: 1, column: 1 } })] };
  const out = lib.toDiagnostics(report);
  assert.deepEqual(Object.keys(out).sort(), ["b.go", "src/a.py"]);
  assert.equal(out["src/a.py"].length, 2);
  const d = out["src/a.py"][0];
  assert.equal(d.line, 10);
  assert.equal(d.col, 4);
  assert.equal(d.code, "SL-X-001");
  assert.equal(d.message, "RSA key generation\nUse ML-KEM.");
  assert.equal(d.guide, lib.GUIDE_BASE + "rsa.md");
  assert.equal(out["b.go"][0].guide, lib.GUIDE_BASE + "hybrid-why.md");
  assert.equal(out["src/a.py"][1].col, 0);
});

test("findings without a file location (probes) are skipped", () => {
  assert.deepEqual(lib.toDiagnostics({ findings: [f({ location: null, target: "h:443" })] }), {});
  assert.deepEqual(lib.toDiagnostics({}), {});
  assert.deepEqual(lib.toDiagnostics(null), {});
});

test("minimum severity filter", () => {
  const report = { findings: [f({}), f({ severity: "low", location: { path: "c.js", line: 2 } })] };
  assert.deepEqual(Object.keys(lib.toDiagnostics(report, lib.LEVEL.Warning)), ["src/a.py"]);
});

test("status text and exit codes", () => {
  assert.equal(lib.statusText({ score: 82, grade: "B" }), "PQ B 82");
  assert.equal(lib.statusText({}), null);
  assert.ok(lib.scanSucceeded(0) && lib.scanSucceeded(1));
  assert.ok(!lib.scanSucceeded(2) && !lib.scanSucceeded(3) && !lib.scanSucceeded(-1));
});

test("works on a real shorline report", () => {
  const fs = require("node:fs");
  const p = process.env.SHORLINE_REPORT;
  if (!p || !fs.existsSync(p)) return; // set by CI after running shorline
  const out = lib.toDiagnostics(JSON.parse(fs.readFileSync(p, "utf8")));
  assert.ok(Object.keys(out).length > 0);
});
