# Security policy

## Reporting a vulnerability

Please report vulnerabilities **privately** through GitHub's
[private vulnerability reporting](https://github.com/drk1rd/shorline/security/advisories/new).
Do not open a public issue. We aim to acknowledge reports within 3 working days.

In scope: anything that makes shorline leak secrets (for example private key material in any
output format), execute code from scanned content, make network connections other than the
documented probes, or crash on crafted input in a way that hides findings.

## What shorline does on the network

- **`shorline scan`**, `badge`, `baseline`, `rules`, `explain` and `version` make **no network
  connections**. The test suite enforces this for `scan`.
- **`shorline probe`** connects only to the hosts you list on the command line or in
  `--targets FILE`. It rejects CIDR ranges and wildcards. For each TLS target it opens:
  1. one TCP connection, sends one TLS 1.3 ClientHello with an empty `key_share` (so a TLS 1.3
     server answers with a HelloRetryRequest), reads the reply and closes the socket without
     completing the handshake;
  2. one normal TLS handshake with Python's `ssl` module to read the certificate. If
     verification fails, it retries once with verification disabled, only to read the
     certificate, and reports "certificate did not verify".

  For each SSH target it opens one TCP connection, sends the identification string
  `SSH-2.0-shorline_<version>`, reads the server's banner and KEXINIT, and closes. It never sends
  its own KEXINIT and never authenticates.
- The default timeout is 5 seconds per connection.
- TLS has no User-Agent. Server operators can recognise shorline's SSH probe by its
  identification string.

## No telemetry

shorline has no telemetry, analytics or update checks.

## Secrets in output

When shorline finds a private key it reports the path, key type, size and whether it is
encrypted, and nothing else. Snippets are redacted (PEM private-key blocks and long base64 runs
are removed), and a dedicated test checks every output format for key material.

## The public leaderboard

`.github/workflows/leaderboard.yml` runs weekly in GitHub Actions (never on users' machines). It
probes the Tranco top 1,000 domains listed in `leaderboard/domains.txt`, minus
`leaderboard/optout.txt`, five at a time, with the same two connections per site as
`shorline probe`. To opt a domain out, use the "Leaderboard opt-out" issue template or the
private reporting form above.

## Releases

Release artifacts are signed with Sigstore and carry GitHub build-provenance attestations.
PyPI uploads use Trusted Publishing (OIDC), with no long-lived API tokens.
