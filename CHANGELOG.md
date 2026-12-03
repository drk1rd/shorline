# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.3.0] - 2026-12-03

### Added

- Syntax-aware scanning for JavaScript, TypeScript/TSX, Go and Java with tree-sitter: matches
  inside strings are dropped and matches in comments (including block comments) are low
  confidence. Falls back to the previous regex mode if tree-sitter is unavailable
- Go import resolution: aliased imports are followed, and files that don't import the crypto
  package aren't flagged. New rule SL-GO-RSA-002 (crypto/x509 PKCS#1 parsing)
- Data-flow-lite: algorithm string constants are followed to the line that uses them
  ("(via constant ALG)", medium confidence) in JS/TS, Java, Kotlin and Go
- Infrastructure as code: Terraform (AWS ELB listeners, API Gateway, CloudFront, ACM, KMS;
  Google Cloud SSL policies and Cloud KMS; `tls_private_key`) and Kubernetes / Helm
  (cert-manager, Traefik, Istio), 19 rules, and an `infrastructure` migration guide
- `--fix` for Terraform `aws_lb_listener` policies with a same-version `-PQ-2025-09` twin
- VS Code extension (`editors/vscode`): diagnostics, status bar score, "Explain a rule"
- Rule fields `in_strings`, `go_packages` and `go_qualifier`

## [0.1.0] - 2026-12-03

### Added

- `shorline scan`: offline detection of RSA, DSA, DH, ECDH, ECDSA, EdDSA and X25519 usage
  - code rules for Python (import-aware AST), JavaScript/TypeScript, Go, Java/Kotlin, Rust, C#,
    Ruby and PHP, each with positive and negative examples
  - dependency signals from Python, npm, Go, Cargo, Maven/Gradle, RubyGems, Composer and NuGet
    manifests and lockfiles
  - X.509 certificates (including ML-DSA, SLH-DSA and ML-KEM OIDs), private keys committed to
    the repository (reported without key material), OpenSSH keys and JWKS
  - nginx, Apache, HAProxy, Caddy, sshd/ssh_config, openssl.cnf and Envoy/ingress TLS settings
  - JWT algorithm usage and crypto-agility (repeated algorithm literals)
- `shorline probe`: TLS key-exchange preference via an empty-key-share ClientHello and
  HelloRetryRequest, certificate inspection, and SSH KEXINIT inspection
- `--fix` for nginx, sshd/ssh_config, openssl.cnf and HAProxy: patch, `--apply` or `--branch`
- Output formats: terminal, JSON (with a schema), SARIF 2.1.0, CycloneDX 1.6 CBOM and markdown;
  `shorline badge`
- Deterministic 0–100 score and A–F grade
- Baselines, inline and file-wide suppressions, `.shorline.toml` / `[tool.shorline]`
- `shorline explain` with 12 migration guides; `shorline rules`
- GitHub Action, pre-commit hook, Docker image, zipapp and release pipeline
- Public post-quantum readiness leaderboard of the Tranco top 1,000 sites: weekly GitHub
  Actions probe, committed snapshots in `leaderboard/data/`, static site in `site/` served
  from Cloudflare Pages, per-site badges, opt-out list and issue template
- `shorline probe --concurrency N` (default 5)
- SSH probe fixtures from genuine OpenSSH 8.2p1 and 8.9p1 servers
- README demo image generated from a real scan (`scripts/gen_demo.py`)
- Issue templates (false positive, new rule, leaderboard opt-out) and a PR template

[Unreleased]: https://github.com/drk1rd/shorline/compare/v0.3.0...HEAD
[0.3.0]: https://github.com/drk1rd/shorline/compare/v0.1.0...v0.3.0
[0.1.0]: https://github.com/drk1rd/shorline/releases/tag/v0.1.0
