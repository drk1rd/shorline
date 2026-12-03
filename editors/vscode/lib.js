// Pure helpers, kept free of the vscode module so they can be unit-tested with `node --test`.
"use strict";

const GUIDE_BASE = "https://github.com/drk1rd/shorline/blob/main/docs/migration-guides/";

/** Severity level names, in VS Code's DiagnosticSeverity numbering. */
const LEVEL = { Error: 0, Warning: 1, Information: 2, Hint: 3 };

/** Which findings become diagnostics, and how loud they are. */
function levelFor(f) {
  if (f.category === "secret") return LEVEL.Error;
  if (f.category === "pq-ready" || f.category === "info") return null; // good news is not a problem
  if (f.confidence === "low") return null;
  if (f.severity === "critical" || f.severity === "high") return LEVEL.Warning;
  if (f.severity === "medium") return LEVEL.Information;
  return LEVEL.Hint;
}

/**
 * Turn a shorline JSON report into { "<relative path>": [diagnostic-like objects] }.
 * Lines and columns are converted to VS Code's 0-based positions.
 */
function toDiagnostics(report, minLevel = LEVEL.Hint) {
  const byFile = {};
  for (const f of (report && report.findings) || []) {
    const level = levelFor(f);
    if (level === null || level > minLevel || !f.location || !f.location.path) continue;
    const line = Math.max(0, (f.location.line || 1) - 1);
    const col = Math.max(0, (f.location.column || 1) - 1);
    const message = f.remediation ? `${f.title}\n${f.remediation}` : f.title;
    (byFile[f.location.path] ||= []).push({
      line,
      col,
      level,
      message,
      code: f.rule_id,
      guide: GUIDE_BASE + (f.guide || "hybrid-why") + ".md",
      source: "shorline",
    });
  }
  return byFile;
}

/** "B 82" style status text, or null when the report has no score. */
function statusText(report) {
  if (!report || typeof report.score !== "number") return null;
  return `PQ ${report.grade} ${report.score}`;
}

/** shorline exits 1 when findings meet --fail-on; that is still a successful scan. */
function scanSucceeded(code) {
  return code === 0 || code === 1;
}

const MIN_LEVEL = { error: LEVEL.Error, warning: LEVEL.Warning, information: LEVEL.Information, hint: LEVEL.Hint };

module.exports = { LEVEL, MIN_LEVEL, levelFor, toDiagnostics, statusText, scanSucceeded, GUIDE_BASE };
