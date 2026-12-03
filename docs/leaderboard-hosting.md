# Hosting the leaderboard on Cloudflare Pages

The site is static. GitHub Actions collects the data (`.github/workflows/leaderboard.yml`,
weekly) and commits it; Cloudflare Pages builds and serves the site from the repository.

## One-time setup

1. Cloudflare dashboard → **Workers & Pages** → **Create** → **Pages** →
   **Connect to Git** → choose `drk1rd/shorline`.
2. Build settings:

   | Setting | Value |
   |---|---|
   | Project name | `shorline` (gives `shorline.pages.dev` if free) |
   | Production branch | `main` |
   | Framework preset | None |
   | Build command | `pip install . && python scripts/leaderboard.py build --out _site` |
   | Build output directory | `_site` |
   | Root directory | *(leave empty)* |
   | Environment variable | `PYTHON_VERSION` = `3.12` |

3. **Save and Deploy.** The first build publishes the snapshot already in `leaderboard/data/`.
4. Optional: **Settings → Build → Build watch paths**, include `site/*`,
   `leaderboard/*` and `scripts/leaderboard.py`, so code-only commits don't rebuild the site.
5. Optional: **Custom domains** to serve it from your own domain.
6. If the project name or domain differs from `shorline.pages.dev`, update the leaderboard
   link in `README.md`. Per-site badges use the page's own address, so they need no change.

## How updates flow

```
Monday 06:17 UTC  GitHub Actions: probe → commit leaderboard/data/YYYY-MM-DD.json → push main
                  Cloudflare Pages: sees the push → builds _site → deploys
```

Run the probe early from **Actions → leaderboard → Run workflow**. To rebuild the site
without probing, use **Retry deployment** in the Cloudflare Pages project.

## Opt-outs

Add the domain to `leaderboard/optout.txt` and push. Cloudflare rebuilds, and the build removes
the domain from every snapshot it publishes. The next weekly run won't probe it.
