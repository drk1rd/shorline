# shorline for VS Code

Shows RSA, elliptic-curve and other quantum-vulnerable cryptography in your workspace as
editor diagnostics, with a link from each one to its migration guide. It runs the
[shorline](https://github.com/drk1rd/shorline) CLI, which scans **offline**; the extension
itself makes no network requests and has no dependencies.

## Requirements

shorline 0.3 or later on your `PATH`:

```bash
pipx install shorline
```

or set `shorline.path` to the executable.

## Features

- Scans on open and after each save (both configurable).
- Problems panel entries for quantum-vulnerable findings and committed private keys; each
  rule ID links to its guide.
- Status bar score (`PQ B 82`); click it to rescan.
- **shorline: Explain a rule** opens the full migration guide.

| Finding | Shown as |
|---|---|
| Private key committed to the repo | Error |
| High / critical | Warning |
| Medium | Information |
| Low | Hint |
| PQ-ready, informational, low-confidence | not shown |

## Settings

| Setting | Default | Meaning |
|---|---|---|
| `shorline.path` | `shorline` | Executable to run |
| `shorline.args` | `[]` | Extra `scan` arguments, e.g. `["--hygiene"]` |
| `shorline.scanOnOpen` | `true` | Scan when the workspace opens |
| `shorline.scanOnSave` | `true` | Rescan after saving |
| `shorline.minimumSeverity` | `hint` | Hide diagnostics below this level |

Suppressions, baselines and `.shorline.toml` work exactly as on the command line.

## Build

```bash
node --test test/lib.test.js   # unit tests, no install needed
npx @vscode/vsce package   # produces shorline-<version>.vsix
```
