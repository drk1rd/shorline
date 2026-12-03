"""Public post-quantum readiness leaderboard: collect real probe data and build the static site.

Usage:
  python scripts/leaderboard.py domains TRANCO_CSV_OR_ZIP --list-id ID [--top 1000]
  python scripts/leaderboard.py collect [--date YYYY-MM-DD] [--concurrency 5] [--limit N]
  python scripts/leaderboard.py build [--out _site]

Every number on the site comes from a snapshot in leaderboard/data/, written by `collect`
from real probes. Nothing is estimated. Each site gets one ClientHello (and one ordinary TLS
handshake to read its certificate), the same as a browser visit or less.
"""

from __future__ import annotations

import argparse
import csv
import datetime as dt
import io
import json
import shutil
import sys
import zipfile
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

from shorline import __version__
from shorline.probes import tls as tls_probe

ROOT = Path(__file__).resolve().parent.parent
LB = ROOT / "leaderboard"
DATA = LB / "data"
DOMAINS = LB / "domains.txt"
OPTOUT = LB / "optout.txt"
SITE_SRC = ROOT / "site"

# Status values, best first. Shared with site/app.js.
PQ = "pq"  # TLS 1.3 with a standardized hybrid ML-KEM group (e.g. X25519MLKEM768)
PQ_DRAFT = "pq-draft"  # obsolete pre-standard Kyber draft group
CLASSICAL = "classical"  # TLS 1.3, classical group only (e.g. x25519)
TLS12 = "tls12"  # no TLS 1.3
UNREACHABLE = "unreachable"  # no TLS answer on 443 (not counted in percentages)
STATUSES = (PQ, PQ_DRAFT, CLASSICAL, TLS12, UNREACHABLE)


# ------------------------------------------------------------------ domain list
def read_list(path: Path) -> list[str]:
    out = []
    for line in path.read_text("utf-8").splitlines():
        s = line.split("#", 1)[0].strip().lower()
        if s:
            out.append(s)
    return out


def read_tranco(path: Path, top: int) -> list[str]:
    if path.suffix == ".zip":
        with zipfile.ZipFile(path) as z:
            text = z.read(z.namelist()[0]).decode("utf-8")
    else:
        text = path.read_text("utf-8")
    rows = csv.reader(io.StringIO(text))
    return [r[1].strip().lower() for r in rows if len(r) >= 2][:top]


def cmd_domains(args: argparse.Namespace) -> int:
    domains = read_tranco(Path(args.source), args.top)
    header = (
        f"# Top {len(domains)} domains from the Tranco list (https://tranco-list.eu/list/"
        f"{args.list_id}/1000000), list ID {args.list_id}, downloaded {dt.date.today()}.\n"
        "# Tranco is freely licensed for research use. Regenerate with:\n"
        "#   python scripts/leaderboard.py domains top-1m.csv.zip --list-id ID\n"
        "# To be excluded from the leaderboard, add your domain to leaderboard/optout.txt.\n"
    )
    DOMAINS.write_text(header + "\n".join(domains) + "\n", "utf-8")
    print(f"wrote {len(domains)} domains to {DOMAINS}")
    return 0


def list_id() -> str:
    for line in DOMAINS.read_text("utf-8").splitlines():
        if "list ID " in line:
            return line.split("list ID ", 1)[1].split(",", 1)[0].strip()
    return "unknown"


# ------------------------------------------------------------------ probing
def classify(rep: tls_probe.TlsProbeReport) -> dict[str, Any]:
    """Turn one probe report into a leaderboard row (without rank/domain)."""
    row: dict[str, Any] = {"status": UNREACHABLE}
    kex = rep.kex
    if kex is not None and kex.alert is None:
        row["tls"] = kex.version_name
        if kex.version != 0x0304:
            row["status"] = TLS12
        elif kex.selected_group in tls_probe.PQ_GROUPS:
            row["status"] = PQ
        elif kex.selected_group in tls_probe.LEGACY_PQ_GROUPS:
            row["status"] = PQ_DRAFT
        elif kex.selected_group is not None:
            row["status"] = CLASSICAL
        if kex.selected_group is not None:
            row["group"] = kex.group_name
    elif rep.errors:
        row["error"] = rep.errors[0].split(": ", 1)[-1][:120]
    if rep.certificate:
        row["cert"] = str(rep.certificate.get("key_algorithm"))
    return row


def probe_domain(domain: str, timeout: float) -> dict[str, Any]:
    """Probe the bare domain; if it does not answer TLS on 443, try www.<domain>."""
    row: dict[str, Any] = {}
    for host in (domain, f"www.{domain}"):
        try:
            rep = tls_probe.probe(host, 443, timeout)
        except Exception as exc:  # one odd server must never abort a 1,000-site run
            rep = tls_probe.TlsProbeReport(f"{host}:443", None, [], None, [f"probe: {exc}"])
        row = classify(rep)
        row["host"] = host
        if row["status"] != UNREACHABLE:
            break
    return row


def cmd_collect(args: argparse.Namespace) -> int:
    opted_out = set(read_list(OPTOUT)) if OPTOUT.exists() else set()
    domains = [d for d in read_list(DOMAINS) if d not in opted_out]
    if args.limit:
        domains = domains[: args.limit]
    date = args.date or dt.datetime.now(dt.timezone.utc).date().isoformat()
    print(f"probing {len(domains)} domains, {args.concurrency} at a time…", file=sys.stderr)
    done = 0

    def work(item: tuple[int, str]) -> dict[str, Any]:
        nonlocal done
        rank, domain = item
        row = {"rank": rank, "domain": domain, **probe_domain(domain, args.timeout)}
        done += 1
        if done % 50 == 0:
            print(f"  {done}/{len(domains)}", file=sys.stderr)
        return row

    with ThreadPoolExecutor(max_workers=args.concurrency) as pool:
        rows = list(pool.map(work, enumerate(domains, 1)))
    snapshot = {
        "date": date,
        "shorline_version": __version__,
        "tranco_list_id": list_id(),
        "sites": rows,
    }
    DATA.mkdir(parents=True, exist_ok=True)
    out = DATA / f"{date}.json"
    out.write_text(json.dumps(snapshot, indent=1, ensure_ascii=False) + "\n", "utf-8")
    s = summarize(snapshot)
    print(f"wrote {out}: {s}", file=sys.stderr)
    return 0


# ------------------------------------------------------------------ site
def summarize(snapshot: dict[str, Any]) -> dict[str, Any]:
    counts = Counter(r["status"] for r in snapshot["sites"])
    reachable = sum(counts[s] for s in STATUSES if s != UNREACHABLE)
    pct = round(100 * counts[PQ] / reachable, 1) if reachable else 0.0
    return {
        "date": snapshot["date"],
        "listed": len(snapshot["sites"]),
        "reachable": reachable,
        "pct_pq": pct,
        **{s: counts[s] for s in STATUSES},
    }


def badge(row: dict[str, Any]) -> dict[str, Any]:
    """shields.io endpoint JSON for one site."""
    label, color = {
        PQ: ("hybrid PQ ✓", "brightgreen"),
        PQ_DRAFT: ("obsolete PQ draft", "yellow"),
        CLASSICAL: ("classical only", "orange"),
        TLS12: ("no TLS 1.3", "red"),
        UNREACHABLE: ("not measured", "lightgrey"),
    }[row["status"]]
    return {"schemaVersion": 1, "label": "PQ key exchange", "message": label, "color": color}


def load_snapshots() -> list[dict[str, Any]]:
    return [json.loads(p.read_text("utf-8")) for p in sorted(DATA.glob("*.json"))]


def cmd_build(args: argparse.Namespace) -> int:
    snaps = load_snapshots()
    if not snaps:
        print("no snapshots in leaderboard/data/; run `collect` first", file=sys.stderr)
        return 1
    opted_out = set(read_list(OPTOUT)) if OPTOUT.exists() else set()
    for s in snaps:  # an opt-out also removes a site from past snapshots
        s["sites"] = [r for r in s["sites"] if r["domain"] not in opted_out]
    out = Path(args.out)
    if out.exists():
        shutil.rmtree(out)
    shutil.copytree(SITE_SRC, out)
    (out / "data").mkdir()
    (out / "badge").mkdir()
    latest = snaps[-1]
    (out / "data" / "latest.json").write_text(json.dumps(latest, ensure_ascii=False), "utf-8")
    history = [summarize(s) for s in snaps]
    (out / "data" / "history.json").write_text(json.dumps(history), "utf-8")
    for r in latest["sites"]:
        (out / "badge" / f"{r['domain']}.json").write_text(json.dumps(badge(r)), "utf-8")
    (out / ".nojekyll").write_text("", "utf-8")
    print(f"built {out} from {len(snaps)} snapshot(s); latest {history[-1]}", file=sys.stderr)
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    d = sub.add_parser("domains", help="write leaderboard/domains.txt from a Tranco CSV/zip")
    d.add_argument("source")
    d.add_argument("--list-id", required=True)
    d.add_argument("--top", type=int, default=1000)
    c = sub.add_parser("collect", help="probe every domain and write a snapshot")
    c.add_argument("--date")
    c.add_argument("--concurrency", type=int, default=5)
    c.add_argument("--timeout", type=float, default=5.0)
    c.add_argument("--limit", type=int, default=0)
    b = sub.add_parser("build", help="build the static site")
    b.add_argument("--out", default=str(ROOT / "_site"))
    args = ap.parse_args(argv)
    if args.cmd == "collect" and not 1 <= args.concurrency <= 16:
        ap.error("--concurrency must be between 1 and 16")
    return {"domains": cmd_domains, "collect": cmd_collect, "build": cmd_build}[args.cmd](args)


if __name__ == "__main__":
    sys.exit(main())
