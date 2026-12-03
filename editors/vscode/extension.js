// shorline for VS Code: runs the shorline CLI and shows its findings as diagnostics.
// The extension never scans anything itself and never touches the network.
"use strict";

const vscode = require("vscode");
const cp = require("child_process");
const path = require("path");
const lib = require("./lib");

let collection, status, output, timer;
const running = new Map();

function cfg() {
  return vscode.workspace.getConfiguration("shorline");
}

function run(args, cwd) {
  return new Promise((resolve, reject) => {
    const exe = cfg().get("path") || "shorline";
    cp.execFile(exe, args, { cwd, maxBuffer: 64 * 1024 * 1024 }, (err, stdout, stderr) => {
      const code = err && typeof err.code === "number" ? err.code : err ? -1 : 0;
      if (err && err.code === "ENOENT") {
        reject(new Error(`Could not run "${exe}". Install shorline (pipx install shorline) or set shorline.path.`));
        return;
      }
      resolve({ code, stdout, stderr });
    });
  });
}

async function scanFolder(folder) {
  const root = folder.uri.fsPath;
  if (running.get(root)) return;
  running.set(root, true);
  status.text = "$(sync~spin) shorline";
  try {
    const extra = cfg().get("args") || [];
    const { code, stdout, stderr } = await run(["scan", ".", "--format", "json", ...extra], root);
    if (!lib.scanSucceeded(code)) {
      output.appendLine(stderr || stdout);
      throw new Error(`shorline exited with code ${code}. See the "shorline" output channel.`);
    }
    const report = JSON.parse(stdout);
    const minLevel = lib.MIN_LEVEL[cfg().get("minimumSeverity")] ?? lib.LEVEL.Hint;
    const byFile = lib.toDiagnostics(report, minLevel);
    // Clear this folder's old diagnostics, then set the new ones.
    collection.forEach((uri) => {
      if (uri.fsPath.startsWith(root + path.sep)) collection.delete(uri);
    });
    for (const [rel, items] of Object.entries(byFile)) {
      const uri = vscode.Uri.file(path.join(root, rel));
      collection.set(
        uri,
        items.map((d) => {
          const range = new vscode.Range(d.line, d.col, d.line, Number.MAX_SAFE_INTEGER);
          const diag = new vscode.Diagnostic(range, d.message, d.level);
          diag.source = d.source;
          diag.code = { value: d.code, target: vscode.Uri.parse(d.guide) };
          return diag;
        })
      );
    }
    const text = lib.statusText(report);
    status.text = text ? `$(shield) ${text}` : "$(shield) shorline";
    status.tooltip = `shorline: ${report.summary ? report.summary.total : 0} findings in ${folder.name}. Click to rescan.`;
  } catch (e) {
    status.text = "$(warning) shorline";
    vscode.window.showWarningMessage(String(e.message || e));
  } finally {
    running.delete(root);
  }
}

function scanAll() {
  for (const f of vscode.workspace.workspaceFolders || []) scanFolder(f);
}

async function explain(ruleId) {
  if (!ruleId) {
    ruleId = await vscode.window.showInputBox({ prompt: "Rule ID", placeHolder: "SL-TLS-001" });
    if (!ruleId) return;
  }
  const cwd = (vscode.workspace.workspaceFolders || [])[0]?.uri.fsPath;
  const { code, stdout } = await run(["explain", ruleId], cwd);
  if (code !== 0) {
    vscode.window.showWarningMessage(`Unknown rule ${ruleId}`);
    return;
  }
  const doc = await vscode.workspace.openTextDocument({ content: stdout, language: "markdown" });
  await vscode.window.showTextDocument(doc, { preview: true });
}

function activate(context) {
  collection = vscode.languages.createDiagnosticCollection("shorline");
  output = vscode.window.createOutputChannel("shorline");
  status = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Left, 0);
  status.command = "shorline.scan";
  status.text = "$(shield) shorline";
  status.show();

  context.subscriptions.push(
    collection,
    output,
    status,
    vscode.commands.registerCommand("shorline.scan", scanAll),
    vscode.commands.registerCommand("shorline.explain", explain),
    vscode.workspace.onDidSaveTextDocument(() => {
      if (!cfg().get("scanOnSave")) return;
      clearTimeout(timer);
      timer = setTimeout(scanAll, 800);
    })
  );
  if (cfg().get("scanOnOpen")) scanAll();
}

function deactivate() {
  clearTimeout(timer);
}

module.exports = { activate, deactivate };
