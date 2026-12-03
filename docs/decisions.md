# Design decisions

Each entry records the decision, why it was made, and the alternatives considered.

## 1. Rule examples live inside the YAML rule packs

**Decision.** Every code rule carries `examples.positive` and `examples.negative` snippets, and
`tests/test_rules_examples.py` runs all of them. **Why.** It meets the "every rule has a
true-positive and a true-negative test" bar without one fixture file per rule (there are 69
code rules), and it keeps "add a rule in 10 minutes" honest: one YAML block is the rule and its
tests. **Alternatives.** One fixture file per rule: more files, easier to drift. Repository-level
end-to-end fixtures (`tests/fixtures/mixed-repo`, `clean-repo`) are still used for integration
and the zero-false-positive check.

## 2. Python AST rules declare `ast:` globs alongside regex `patterns:`

**Decision.** Python rules list fully-qualified call names, such as
`cryptography.hazmat.primitives.asymmetric.rsa.generate_private_key`, matched after resolving
imports and aliases. Regex `patterns:` are the fallback when the file does not parse.
**Why.** This keeps everything data-driven (no engine change per rule), excludes comments and
strings for free, and fixes false positives like a local `generate_private_key()` function.
**Alternatives.** A separate hand-written AST detector: precision is similar, but rules would
live in two places.

## 3. Detector-emitted rules live in `catalog.py`

**Decision.** Rules emitted by built-in detectors and probes (certificates, configs, probes,
JWT, agility, dependencies) are declared in a Python catalog with the same metadata as YAML
rules. **Why.** `shorline rules`, `explain`, SARIF descriptors and `docs/rules.md` need one
complete list. **Alternatives.** YAML for these too. They have no patterns, so YAML would only
hold metadata, and the detectors would need string lookups anyway.

## 4. Extra categories: `secret` and `info`

**Decision.** Besides the four categories in the spec, findings can be `secret` (a private key
committed to the repo) or `info` (for example "relies on library defaults"). **Why.** The spec
asks for a separate SL-SECRET-001 finding and for INFO "relies on defaults" notes. Folding these
into `quantum-vulnerable` would distort the score and confuse readers. Neither affects the
score.

## 5. Agility is computed in two phases

**Decision.** `AgilityDetector.scan` emits per-file observations. The engine aggregates them
once, after all files (and worker processes) finish. The finding's fingerprint is derived from
the literal, not the first location. **Why.** "Same literal in ≥ 3 files" is a repository-level
property, and detectors must stay stateless to work in a process pool.

## 6. Inline suppression scope, plus `ignore-file`

**Decision.** `shorline: ignore RULE -- reason` applies to its own line, or to the next line when
the comment stands alone on its line. `shorline: ignore-file RULE -- reason` applies to the
whole file. **Why.** A trailing comment on line N should not silently suppress line N+1. A
whole-file form is needed for lookup tables, including shorline's own, which the dogfood scan
must not flag.

## 7. The TLS probe offers TLS 1.2 cipher suites and version too

**Decision.** `supported_versions` lists TLS 1.3 **and** 1.2, and the ClientHello includes
common TLS 1.2 ECDHE suites. **Why.** A TLS 1.2-only server then answers with a 1.2 ServerHello
that we can classify ("no TLS 1.3"), instead of an opaque alert. A TLS 1.3 server still selects
1.3 and must send a HelloRetryRequest, because our `key_share` is empty. We never complete the
handshake.

## 8. Probe fixtures: genuine older SSH servers

**Decision.** SSH parser fixtures include stock OpenSSH 8.2p1 (`ubuntu:20.04`, no post-quantum
method) and 8.9p1 (`ubuntu:22.04`, offers `sntrup761x25519-sha512@openssh.com` but not first),
captured from containers, alongside OpenSSH 10.5, a classical-only 10.5 config, and github.com.
**Why.** Every public server we tried already offers `mlkem768x25519-sha256`, so real older
servers had to be run locally. An 8.9 server counts as PQ-ready: in SSH the **client's**
preference order picks the method, so offering it is enough for OpenSSH ≥ 9.0 clients.

## 9. nginx/openssl/HAProxy fixers prepend, they don't replace

**Decision.** When a curve or group list already exists, the fixer **prepends**
`X25519MLKEM768:` and keeps the operator's list. A new `ssl_ecdh_curve` line
(`X25519MLKEM768:X25519:prime256v1`) is inserted only where none exists. **Why.** This is
reversible and least surprising, and it never drops a curve someone depends on. It is also
idempotent.

## 10. Guides ship inside the package; docs/ is generated

**Decision.** The source of truth for migration guides is `src/shorline/guides/*.md`, which
ships in the wheel so `shorline explain` works offline. `scripts/gen_docs.py` copies them to
`docs/migration-guides/` and generates `docs/rules.md`, and a test fails if they drift.

## 11. Version claims are verified and cited

All version-specific claims in guides and remediation text (OpenSSL 3.5, Go 1.24, OpenSSH
9.0/9.9/10.0/10.1, .NET 10, JDK 24, Bouncy Castle 1.79, Caddy 2.10, Node 24.5+) were checked
against official release notes on 2026-12-03 and are linked from the guides. Some behaviour is
inferred rather than documented: nginx and HAProxy passing PQ group names through to OpenSSL,
and Node's `auto` curve list using OpenSSL 3.5 defaults. Where the vendor does not document
it, the guides say so explicitly.

## 12. `pathspec.GitIgnoreSpec`

`.gitignore` and `.shorlineignore` use `GitIgnoreSpec`, which follows Git's own edge cases
(negation, directory patterns) and avoids the deprecated `gitwildmatch` factory.

## 13. The zipapp is platform-specific

`shorline.pyz` is built with `shiv` on Linux x86_64. `cryptography` (and PyYAML's C extension)
ship compiled wheels, so a single `.pyz` cannot run everywhere. The `.pyz` targets the most
common CI environment; other platforms should use `pipx`, Docker, or the PyInstaller binaries.
**Alternative.** Drop compiled dependencies. That isn't possible for X.509 parsing without
writing our own ASN.1 code.

## 14. The Action image runs as root; the published image does not

`ghcr.io/<org>/shorline` runs as a non-root user (uid 10001). GitHub requires Docker actions to
run as the default (root) user so they can write to the mounted workspace (SARIF, step
summary), so `action/Dockerfile` is a two-line wrapper around the published image that sets
`USER root`. The release workflow opens a PR that bumps its tag.

## 15. The leaderboard calls the probe library, not the CLI

**Decision.** `scripts/leaderboard.py collect` imports `shorline.probes.tls` directly instead
of parsing `shorline probe --format json`. **Why.** The site needs per-site fields (status,
negotiated group, TLS version, certificate key, which host answered) that the findings-oriented
JSON report does not carry one-to-one, and it needs the `www.` fallback. The CLI still gained
`--concurrency` (default 5) for anyone probing their own fleet.

## 16. Leaderboard percentages count only sites that answered TLS

**Decision.** Many Tranco entries are CDN or API hostnames with no website (`akamai.net`,
`root-servers.net`). We probe `domain`, then `www.domain`, and sites that answer neither are
shown as "not measured" and excluded from percentages. **Why.** Counting them as "not PQ-ready"
would understate the web; counting them as ready would be invented data. The headline always
states its denominator.

## 17. Snapshots are committed; the site is generated

**Decision.** Each weekly run commits `leaderboard/data/YYYY-MM-DD.json`; the site (`site/`)
is built from those files at deploy time. An opt-out also removes the domain from past
snapshots when the site is built. **Why.** The history is auditable in git, the trend needs no
database, and every number on the page traces to a probe result.

## 18. Cloudflare Pages builds the site; Actions only collects

**Decision.** The weekly workflow probes and commits; Cloudflare Pages, connected to the repo,
runs `scripts/leaderboard.py build` on each push to `main`. **Why.** No Cloudflare API token has
to live in GitHub secrets, and Cloudflare's CDN serves the badge JSON that every README embeds.
**Alternative.** GitHub Pages via `actions/deploy-pages`, which was the first version.

## 19. tree-sitter is a dependency, with a regex fallback

**Decision.** JavaScript, TypeScript (and TSX), Go and Java files are parsed with tree-sitter
(`tree-sitter` >= 0.25 plus the four official grammar wheels, about 4.5 MB). Regex rules still
do the matching; the syntax tree decides whether a match starts in code, a comment (reported
at low confidence, as before) or inside a string (dropped, unless the rule sets
`in_strings: true`). A match that starts on a string's opening quote counts as code, so rules
that match a literal such as `"RS256"` keep working. If tree-sitter cannot be imported, the
old line-based comment heuristic is used. **Why.** It removes the main false-positive classes
(example code in help strings, block comments, Go raw strings) without rewriting 70 rules as
tree queries, and keeps "add a rule in 10 minutes" true. **Alternatives.** An optional
`[precise]` extra: most users would never install it. Tree-sitter queries per rule: more
precise, much harder to contribute. A 10,000-file repo still scans in about 2 s.

## 20. Go rules resolve imports

**Decision.** Go rules may declare `go_packages` and `go_qualifier`. When a file has import
declarations, a rule runs only if one of its packages is imported, and its patterns are
rewritten for the local alias (`r "crypto/rsa"` → `r.GenerateKey`). Blank imports never match;
snippets without imports are not filtered. `x509.ParsePKCS1*` moved to its own rule,
SL-GO-RSA-002, because it belongs to `crypto/x509`.

## 21. Data-flow-lite: one file, one assignment

**Decision.** A string constant assigned exactly once in a file (`const ALG = "RSA"`,
`static final String`, Kotlin `const val`, Go `const`) is substituted at its uses and the rules
are run again; new matches are reported on the use line at medium confidence, titled
"(via constant NAME)", with the constant's line in `details`. Reassigned variables, property
accesses and object keys are skipped. **Why.** It catches the common "algorithm in a constant"
pattern with no new rule syntax. **Not done.** Cross-file constants (an exported `ALG` in
another module).

## 22. Infrastructure-as-code facts are cited, and gaps are left out

**Decision.** The IaC detector only encodes behaviour confirmed in official documentation on
2026-12-03 (linked from each rule and from the `infrastructure` guide), for example that AWS
API/CLI/CloudFormation listeners default to `ELBSecurityPolicy-2016-08` while the console
default is a PQ policy, and that Google Cloud load balancers enable X25519MLKEM768 by default
unless `post_quantum_key_exchange = "DEFERRED"`. Azure Application Gateway (no documented PQ
policy) and the Azure Front Door key-exchange policy (Terraform property not confirmed) are not
checked yet. The Terraform fixer only maps `TLS13-*-2021-06` policies to their `-PQ-2025-09`
twins, because any other change alters which TLS versions clients can use. Helm templates are
parsed after neutralising `{{ … }}`; templated values are skipped rather than guessed.

## 23. The VS Code extension is plain JavaScript with no dependencies

**Decision.** `editors/vscode` shells out to `shorline scan --format json` and maps findings to
diagnostics; pure mapping code lives in `lib.js` and is tested with `node --test`. It has no
npm dependencies, so there is nothing to audit or update, and npm is used only to package the
`.vsix` in CI. **Publishing** to the Marketplace needs a publisher account and token, which is
a manual step.

## 24. The Intel-macOS binary pins cryptography < 49

**Decision.** `cryptography` 49.0 and later publish no macOS x86_64 wheels. Built from source on
the Intel runner, it links Homebrew's OpenSSL, and the PyInstaller bundle then loads an older
OpenSSL (`Symbol not found: _SSL_get0_group_name`). The Intel-macOS binary is therefore built
with `cryptography<49` (48.0.1 has the wheel and covers everything shorline uses), and the
binary job now runs a real scan, not just `version`. `binary.yml` rebuilds one platform's
binary for an existing tag and attaches it to that release. **Note.** `pip install shorline`
on an Intel Mac compiles cryptography from source (Rust and OpenSSL needed); Docker or the
binary avoid that.

