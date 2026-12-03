# Leaderboard data

- `domains.txt`: the Tranco top 1,000 (list ID and date in its header).
- `optout.txt`: domains that are never probed and are removed from every published snapshot.
- `data/YYYY-MM-DD.json`: one snapshot per weekly run, written by
  `python scripts/leaderboard.py collect`. Each site row has `rank`, `domain`, the `host` that
  answered (`domain` or `www.domain`), `status`, and when known `tls`, `group`, `cert`, `error`.

| status | meaning |
|---|---|
| `pq` | TLS 1.3 server chose a standardized hybrid ML-KEM group (X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024) |
| `pq-draft` | chose the obsolete pre-standard X25519Kyber768Draft00 group |
| `classical` | TLS 1.3 with a classical group only (e.g. x25519) |
| `tls12` | no TLS 1.3 |
| `unreachable` | no TLS answer on port 443 from `domain` or `www.domain`; not counted in percentages |

The site is hosted on Cloudflare Pages; see `docs/leaderboard-hosting.md`.

Build the site locally with `python scripts/leaderboard.py build` and open `_site/index.html`
through a local web server (`python -m http.server -d _site`).

The data is published under the same Apache-2.0 license as the code. Tranco:
Le Pochat et al., "Tranco: A Research-Oriented Top Sites Ranking Hardened Against
Manipulation", NDSS 2019, https://tranco-list.eu/.
