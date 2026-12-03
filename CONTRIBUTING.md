# Contributing to shorline

Thanks for helping. Small, focused pull requests with tests are easiest to review.

## Setup

```bash
git clone https://github.com/drk1rd/shorline && cd shorline
python -m venv .venv && . .venv/bin/activate
pip install -e '.[dev]'
pytest
```

Before you push:

```bash
ruff check src tests && ruff format --check src tests
mypy
pytest --cov
python scripts/gen_docs.py --check     # docs/rules.md and docs/migration-guides are generated
shorline scan . --fail-on low          # dogfood: shorline must stay clean on itself
```

## Add a code rule (about 10 minutes)

1. Pick the language pack in `src/shorline/rules/<language>.yaml`.
2. Add a rule with a unique `SL-<LANG>-<ALGO>-NNN` id, a `category`
   (`quantum-vulnerable` / `pq-ready` / `not-agile` / `classical-weak`), a `severity`, and
   `patterns` (Python regex, searched per file). For Python, prefer `ast:` globs of
   fully-qualified call names. `patterns` then act as the fallback for files that don't parse.
3. Add at least one `examples.positive` and one `examples.negative` snippet.
4. Point `guide:` at an existing page in `docs/migration-guides/`, or add one in
   `src/shorline/guides/` and run `python scripts/gen_docs.py`.
5. Run `pytest tests/test_rules_examples.py`.

Optional fields: `exclude_patterns` (ignore a match if its line matches),
`unless_file_matches` (skip the whole file if any of these match), `filenames` (exact names such
as `Dockerfile`), `match_comments: true` (don't downgrade matches in comments, for directives
like `//go:debug`), `in_strings: true` (keep matches that start inside a string literal; by
default, in JS/TS/Go/Java files tree-sitter drops them as example text), and for Go
`go_packages` + `go_qualifier` (the rule only runs when one of the packages is imported, and
follows import aliases; every pattern must start with `\b<qualifier>\.`).

String constants are followed automatically (`const ALG = "RSA"` → `getInstance(ALG)`), so a
rule that matches the literal call also matches the call through a constant.

## Add an infrastructure check

Terraform and Kubernetes checks live in `src/shorline/detectors/iac.py`: add a `_tf_<resource
type>` method (or a key in `_kubernetes`), a catalog entry with an official source link in
`src/shorline/catalog.py`, and a fixture under `tests/fixtures/iac-repo/`.

## Add a dependency signal

Add a line to `src/shorline/rules/dependencies.yaml`. `category: config-dependent` is for
libraries whose algorithm depends on how they're used (JWT libraries, for example).

## Accuracy rules for docs and remediation text

- Never claim RSA or ECC has been broken. Be calm and practical.
- Every version claim (OpenSSL, Go, OpenSSH, .NET, Java, Bouncy Castle, Node) must be checked
  against official release notes and linked. If you can't verify it, write "check that your
  version supports X" instead.
- Recommend hybrid by default, and well-reviewed libraries only. Never suggest implementing
  ML-KEM or ML-DSA yourself.

## Decisions

Record non-obvious design decisions in `docs/decisions.md`: the decision, why, and the
alternatives.

## Generated files

- `docs/rules.md` and `docs/migration-guides/`: `python scripts/gen_docs.py` (CI checks they
  are current).
- `docs/assets/demo.svg`: `python scripts/gen_demo.py`, after any change to the terminal
  reporter or the mixed-repo fixture.

## Leaderboard

`scripts/leaderboard.py` collects probe data and builds the static site from `site/`. To work
on the page without probing anything, build it from the committed snapshots:

```bash
python scripts/leaderboard.py build && python -m http.server -d _site
```

Never commit a snapshot that wasn't produced by `collect`. Every number on the page must come
from a real probe.

## Releasing

1. Bump `__version__` in `src/shorline/__init__.py` and the changelog, push, wait for CI.
2. Tag `vX.Y.Z` and push the tag. `release.yml` publishes PyPI, GHCR, binaries, the `.vsix`
   and the GitHub Release, and opens a PR pointing `action/Dockerfile` at the new image.
3. Merge that PR, then move the major tag the GitHub Action uses:
   `git tag -fa v0 -m "v0" && git push -f origin v0` (the release workflow ignores `v0`).

