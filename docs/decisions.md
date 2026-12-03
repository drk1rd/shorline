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

