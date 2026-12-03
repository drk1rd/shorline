# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/).

## [Unreleased]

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
