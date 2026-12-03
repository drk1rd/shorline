# shorline

**Find every RSA and elliptic-curve dependency in your code, configs, keys and servers — then fix them.**
One command. Zero config. Open source.

[![CI](https://img.shields.io/github/actions/workflow/status/drk1rd/shorline/ci.yml?branch=main&label=CI&logo=github)](https://github.com/drk1rd/shorline/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/shorline?logo=pypi&logoColor=white&color=3775A9)](https://pypi.org/project/shorline/)
[![Python](https://img.shields.io/pypi/pyversions/shorline?logo=python&logoColor=white)](https://pypi.org/project/shorline/)
[![Docker](https://img.shields.io/badge/docker-ghcr.io%2Fdrk1rd%2Fshorline-2496ED?logo=docker&logoColor=white)](https://github.com/drk1rd/shorline/pkgs/container/shorline)
[![License](https://img.shields.io/pypi/l/shorline?color=blue)](https://github.com/drk1rd/shorline/blob/main/LICENSE)
[![PQ readiness: A 100](https://img.shields.io/badge/PQ%20readiness-A%20100-brightgreen)](https://github.com/drk1rd/shorline/blob/main/docs/scoring.md)
[![Leaderboard](https://img.shields.io/badge/leaderboard-top%201%2C000%20sites-0ca30c)](https://shorline.drk1rd.com/)

<p align="center">
  <img src="https://raw.githubusercontent.com/drk1rd/shorline/main/docs/assets/demo.svg" alt="shorline scan output: a score of 12/100 (grade F), quantum-vulnerable findings in nginx and sshd configs, Python, Java and Go code, certificates and JWTs, one hard-coded algorithm, and one PQ-ready signal" width="860">
</p>

<p align="center"><b>Try it now, nothing to install:</b> <code>uvx shorline scan .</code> &nbsp;·&nbsp; <code>uvx shorline probe yourdomain.com</code></p>

## How ready is the web?

shorline probes the Tranco top 1,000 sites every week and publishes the results:
**[the post-quantum readiness leaderboard](https://shorline.drk1rd.com/)**.
In the first run (2026-12-03), **420 of the 673 sites that answered HTTPS (62%) chose a hybrid post-quantum key exchange**; 151 used classical key exchange only and 102 had no TLS 1.3 at all. Every number comes from a real probe; the raw data is in [`leaderboard/data/`](https://github.com/drk1rd/shorline/tree/main/leaderboard/data/).

> ### Is RSA broken?
> **No.** No public break of RSA or elliptic-curve cryptography has been demonstrated, and US
> agencies say there is no immediate, widespread threat. But the NSA and major technology companies
> are urging everyone to move to post-quantum cryptography now, and NIST has published the
> replacements ([FIPS 203](https://csrc.nist.gov/pubs/fips/203/final),
> [204](https://csrc.nist.gov/pubs/fips/204/final), [205](https://csrc.nist.gov/pubs/fips/205/final)).
> Fix **key exchange first**: traffic recorded today could be decrypted later ("harvest now,
> decrypt later"). shorline tells you where you stand and how to fix it.

## Install

```bash
pipx install shorline
```

Other options:

```bash
uvx shorline scan .                                          # run once, no install (uv)
pip install shorline
pipx install git+https://github.com/drk1rd/shorline          # straight from GitHub
docker run --rm -v "$PWD:/src" ghcr.io/drk1rd/shorline scan /src
curl -LO https://github.com/drk1rd/shorline/releases/latest/download/shorline.pyz && python shorline.pyz scan .
```

Requires Python ≥ 3.10 (or use Docker or a standalone binary from the Releases page).

## 30-second quickstart

```bash
shorline scan .                         # code, dependencies, configs, keys, certificates (offline)
shorline probe example.com              # live TLS: hybrid PQ key exchange? certificate algorithm?
shorline probe ssh://git.example.com    # live SSH: PQ key exchange offered? host key types?
shorline scan . --fix                   # write config fixes to shorline-fixes.patch (nothing is edited)
shorline explain SL-TLS-001             # migration guide for a finding
```

`shorline probe` sends one TLS ClientHello with an **empty key share**. A TLS 1.3 server must
answer with a HelloRetryRequest naming its preferred group, which tells us whether it prefers
`X25519MLKEM768`, without completing a handshake and without any ML-KEM code on your machine.

## What it finds

| Category | Meaning |
|---|---|
| **Quantum-vulnerable** | RSA, DSA, DH, ECDH, ECDSA, EdDSA, X25519 used without a post-quantum hybrid |
| **Secret** | A private key committed to the repository (reported by type and size, never content) |
| **Not agile** | The same hard-coded algorithm literal in ≥ 3 files: harder to swap later |
| **PQ-ready** | ML-KEM, ML-DSA, SLH-DSA, X25519MLKEM768, OpenSSH `mlkem768x25519-sha256`, Go ≥ 1.24 defaults |
| **Classical-weak** (`--hygiene`) | RSA < 2048, MD5/SHA-1 certificate signatures |

| Source | Coverage |
|---|---|
| Code | Python (import-aware AST), JavaScript/TypeScript, Go and Java (tree-sitter: comments and strings are not code; Go imports and aliases resolved; algorithm constants followed to their use), Kotlin, Rust, C#, Ruby, PHP |
| Dependencies | requirements*.txt, pyproject, poetry/uv/Pipfile locks, package.json + npm/yarn/pnpm locks, go.mod/go.sum, Cargo, Maven, Gradle, Gemfile.lock, Composer, .csproj |
| Keys & certs | PEM/DER X.509 (incl. ML-DSA/SLH-DSA/ML-KEM OIDs), private keys, OpenSSH keys, authorized_keys, known_hosts, JWKS, PKCS#12/JKS |
| Server configs | nginx, Apache, HAProxy, Caddy, sshd_config/ssh_config, openssl.cnf, Envoy / ingress-nginx YAML |
| JWT | `RS*`, `PS*`, `ES*`, `EdDSA` in code and config |
| Infrastructure as code | Terraform: AWS load balancers, API Gateway, CloudFront, ACM, KMS; Google Cloud SSL policies and KMS; `tls_private_key`. Kubernetes and Helm: cert-manager, Traefik, Istio |
| Live servers | TLS key exchange + certificate, SSH KEX + host key algorithms |

See [docs/rules.md](https://github.com/drk1rd/shorline/blob/main/docs/rules.md) for every rule, and [docs/migration-guides/](https://github.com/drk1rd/shorline/tree/main/docs/migration-guides/)
for what to do about each one.

## Fixes

`--fix` handles **config files only**, where the change is small, well understood and reversible.
Code changes stay as advice, because swapping a signature algorithm needs human judgment.

```bash
shorline scan . --fix            # writes shorline-fixes.patch and prints it
shorline scan . --fix --apply    # edits files in place
shorline scan . --fix --branch   # commits on branch shorline/pq-fixes (never pushes)
```

| Config | Change |
|---|---|
| nginx | `ssl_ecdh_curve X25519MLKEM768:…` in every TLS `server` block (prepends to an existing list) |
| sshd/ssh_config | prepends `mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com` to `KexAlgorithms` |
| openssl.cnf | `X25519MLKEM768` first in `Groups` |
| HAProxy | `X25519MLKEM768` first in `ssl-default-bind-curves` |
| Terraform (`aws_lb_listener`) | `ssl_policy` `ELBSecurityPolicy-TLS13-*-2021-06` → its `-PQ-2025-09` counterpart (same minimum TLS version) |

Every fix is idempotent. **Read the runtime requirement it prints**: `X25519MLKEM768` needs
OpenSSL ≥ 3.5 (or BoringSSL / AWS-LC). On an older OpenSSL, nginx will refuse to start. Check
`openssl version` first.

## In your editor

The [VS Code extension](https://github.com/drk1rd/shorline/tree/main/editors/vscode) runs the
CLI on open and save and shows findings in the Problems panel, each linked to its guide, with
the score in the status bar. It has no dependencies and makes no network requests.

## CI

GitHub Action, with SARIF upload to code scanning:

```yaml
- uses: drk1rd/shorline@v0
  with:
    path: .
    fail-on: high
    sarif: true            # writes shorline.sarif
- uses: github/codeql-action/upload-sarif@v3
  if: always()
  with:
    sarif_file: shorline.sarif
```

The action also writes a markdown summary to the job summary page.

pre-commit:

```yaml
repos:
  - repo: https://github.com/drk1rd/shorline
    rev: v0.1.0
    hooks:
      - id: shorline
```

Adopt gradually with a baseline, so CI fails only on **new** findings:

```bash
shorline baseline .                      # writes .shorline-baseline.json
shorline scan . --baseline .shorline-baseline.json --fail-on high
```

Exit codes: `0` nothing at or above `--fail-on` (default `none`), `1` findings at or above the
threshold, `2` usage error, `3` internal error or every probe failed.

## CBOM and compliance

```bash
shorline scan . --format cbom > cbom.json
```

This produces a [CycloneDX 1.6](https://cyclonedx.org/docs/1.6/json/) cryptographic bill of
materials: each algorithm is a `cryptographic-asset` with its primitive, parameters,
`nistQuantumSecurityLevel` and file occurrences, and each certificate is its own asset. It is
useful evidence for:

- **EO 14412** (June 2026): PQC key establishment by 31 Dec 2030 for federal civilian agencies
  and their contractors.
- **CNSA 2.0**: [NSA's PQC transition timeline](https://media.defense.gov/2022/Sep/07/2003071834/-1/-1/0/CSA_CNSA_2.0_ALGORITHMS_.PDF)
  for national security systems.
- **NIST IR 8547**: [transition to PQC standards](https://csrc.nist.gov/pubs/ir/8547/ipd).

Other formats: `--format json` ([schema](https://github.com/drk1rd/shorline/blob/main/docs/schema/report.schema.json)), `sarif`, `markdown`.

## Scoring

The score runs from 0 to 100, with grades A–F. It is deterministic: quantum-vulnerable findings
cost points by severity, hard-coded algorithms cost a little, and PQ-ready signals earn a
little back. See [docs/scoring.md](https://github.com/drk1rd/shorline/blob/main/docs/scoring.md) for the full formula and a worked example.
**The score is a motivator, not a certification.**

```bash
shorline badge .          # prints README badge markdown for your score
```

## Configuration

Zero config by default. Optionally, add `.shorline.toml` (or `[tool.shorline]` in `pyproject.toml`):

```toml
fail_on = "high"
hygiene = false
exclude = ["third_party/**", "docs/**"]
disable_rules = ["SL-JS-SIGN-001"]
max_file_size = "2MB"

[baseline]
file = ".shorline-baseline.json"
```

shorline respects `.gitignore` and `.shorlineignore`, and skips vendored and build directories,
binaries and files over 2 MB. Suppress a single finding with a reason:

```python
key = rsa.generate_private_key(65537, 3072)  # shorline: ignore SL-PY-RSA-001 -- legacy HSM interop, JIRA-123
# shorline: ignore-file SL-AGILE-001 -- algorithm lookup table
```

## Privacy

- `shorline scan` is **100% offline**. It never opens a network connection (a test enforces this).
- `shorline probe` connects **only to the hosts you name**: one connection per check, 5-second
  timeout, no ranges or CIDRs.
- **No telemetry, no analytics, no update checks.** Ever.
- Private key material never appears in any output format.

## Contributing: add a rule in 10 minutes

Rules are YAML in [`src/shorline/rules/`](https://github.com/drk1rd/shorline/tree/main/src/shorline/rules/). Each rule carries its own tests:

```yaml
- id: SL-GO-ECDH-001
  title: ECDH / X25519 (crypto/ecdh)
  languages: [go]
  extensions: [".go"]
  algorithm: ECDH
  primitive: key-exchange
  category: quantum-vulnerable
  severity: high
  confidence: high
  patterns:
    - '\becdh\.(P256|P384|P521|X25519)\s*\(\s*\)'
  remediation: >
    Combine with ML-KEM-768 (crypto/mlkem, Go 1.24+) in a hybrid.
  guide: docs/migration-guides/ecdh-x25519.md
  examples:
    positive: ["k, _ := ecdh.X25519().GenerateKey(rand.Reader)"]
    negative: ["k, _ := mlkem.GenerateKey768()"]
```

Then run `pytest tests/test_rules_examples.py`. See [CONTRIBUTING.md](https://github.com/drk1rd/shorline/blob/main/CONTRIBUTING.md).

## Non-goals

- Breaking, attacking or "testing the strength" of any cryptography.
- Implementing cryptographic primitives. shorline only detects, and recommends well-reviewed
  libraries (OpenSSL ≥ 3.5, BoringSSL, AWS-LC, Go stdlib, liboqs, Bouncy Castle).
- Scanning networks or hosts you didn't name.
- Cryptocurrency wallet scanning or advice.
- Binary / compiled-artifact analysis.
- A SaaS backend.

## Roadmap

- **v0.2** (shipped): public PQ-readiness leaderboard, CBOM, more languages and fixers,
  baselines, signed binaries, pre-commit.
- **v0.3** (shipped): tree-sitter precision for JS/TS/Go/Java, Go import resolution,
  algorithm-constant data flow, Terraform / Kubernetes / Helm scanning, VS Code extension.
- **Next**: cross-file constant tracing, Azure resources once their PQ settings are documented,
  more languages on tree-sitter (Kotlin, C#, Rust).

## License

[Apache-2.0](https://github.com/drk1rd/shorline/blob/main/LICENSE)
