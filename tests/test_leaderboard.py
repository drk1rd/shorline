"""scripts/leaderboard.py: classification, opt-out, summaries and site build (no network)."""

from __future__ import annotations

import importlib.util
import json
import zipfile
from pathlib import Path

import pytest

from shorline.probes import tls as T

ROOT = Path(__file__).resolve().parent.parent
_spec = importlib.util.spec_from_file_location("leaderboard", ROOT / "scripts" / "leaderboard.py")
assert _spec and _spec.loader
LB = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(LB)


def rep(version=0x0304, group=0x11EC, alert=None, errors=(), cert=None):
    kex = T.TlsKexResult(version=version, selected_group=group, alert=alert)
    return T.TlsProbeReport("h:443", kex, [], cert, list(errors))


@pytest.mark.parametrize(
    ("r", "status", "group"),
    [
        (rep(), LB.PQ, "X25519MLKEM768"),
        (rep(group=0x11EB), LB.PQ, "SecP256r1MLKEM768"),
        (rep(group=0x6399), LB.PQ_DRAFT, None),
        (rep(group=0x001D), LB.CLASSICAL, "x25519"),
        (rep(version=0x0303, group=None), LB.TLS12, None),
        (rep(alert=40), LB.UNREACHABLE, None),
        (
            T.TlsProbeReport("h:443", None, [], None, ["key exchange: refused"]),
            LB.UNREACHABLE,
            None,
        ),
    ],
)
def test_classify(r, status, group):
    row = LB.classify(r)
    assert row["status"] == status
    if group:
        assert row["group"] == group


def test_classify_cert_and_error():
    row = LB.classify(rep(cert={"key_algorithm": "RSA-2048", "key_size": 2048}))
    assert row["cert"] == "RSA-2048"
    row = LB.classify(T.TlsProbeReport("h:443", None, [], None, ["key exchange: nope"]))
    assert row["error"] == "nope"


def test_probe_domain_falls_back_to_www(monkeypatch):
    seen = []

    def fake(host, port, timeout):
        seen.append(host)
        if host.startswith("www."):
            return rep()
        return T.TlsProbeReport(host, None, [], None, ["key exchange: refused"])

    monkeypatch.setattr(LB.tls_probe, "probe", fake)
    row = LB.probe_domain("example.org", 1.0)
    assert seen == ["example.org", "www.example.org"]
    assert row["status"] == LB.PQ and row["host"] == "www.example.org"


def test_summarize_and_badge():
    snap = {
        "date": "2026-12-03",
        "sites": [{"status": s} for s in [LB.PQ, LB.PQ, LB.CLASSICAL, LB.TLS12, LB.UNREACHABLE]],
    }
    s = LB.summarize(snap)
    assert s["reachable"] == 4 and s["pq"] == 2 and s["pct_pq"] == 50.0 and s["listed"] == 5
    assert LB.badge({"status": LB.PQ})["color"] == "brightgreen"
    assert all(LB.badge({"status": st})["schemaVersion"] == 1 for st in LB.STATUSES)


@pytest.fixture
def lbdir(tmp_path, monkeypatch):
    data = tmp_path / "data"
    data.mkdir()
    monkeypatch.setattr(LB, "DATA", data)
    monkeypatch.setattr(LB, "DOMAINS", tmp_path / "domains.txt")
    monkeypatch.setattr(LB, "OPTOUT", tmp_path / "optout.txt")
    return tmp_path


def test_domains_from_tranco_zip(lbdir):
    z = lbdir / "top.zip"
    with zipfile.ZipFile(z, "w") as f:
        f.writestr("top-1m.csv", "1,Google.com\n2,example.org\n3,example.net\n")
    assert LB.main(["domains", str(z), "--list-id", "ABC12", "--top", "2"]) == 0
    assert LB.read_list(LB.DOMAINS) == ["google.com", "example.org"]
    assert LB.list_id() == "ABC12"


def test_collect_respects_optout(lbdir, monkeypatch):
    LB.DOMAINS.write_text("# list ID X1, test\na.example\nb.example\n", "utf-8")
    LB.OPTOUT.write_text("# comment\nb.example\n", "utf-8")
    probed = []

    def fake(domain, timeout):
        probed.append(domain)
        return {"status": LB.PQ, "host": domain}

    monkeypatch.setattr(LB, "probe_domain", fake)
    assert LB.main(["collect", "--date", "2026-01-05"]) == 0
    snap = json.loads((LB.DATA / "2026-01-05.json").read_text())
    assert probed == ["a.example"]
    assert [r["domain"] for r in snap["sites"]] == ["a.example"]
    assert snap["tranco_list_id"] == "X1"


def test_build_site(lbdir):
    for date, sites in [
        ("2026-01-05", [{"rank": 1, "domain": "a.example", "status": LB.CLASSICAL}]),
        (
            "2026-01-12",
            [
                {"rank": 1, "domain": "a.example", "status": LB.PQ},
                {"rank": 2, "domain": "gone.example", "status": LB.TLS12},
            ],
        ),
    ]:
        (LB.DATA / f"{date}.json").write_text(json.dumps({"date": date, "sites": sites}))
    LB.OPTOUT.write_text("gone.example\n")
    out = lbdir / "site"
    assert LB.main(["build", "--out", str(out)]) == 0
    assert (out / "index.html").exists() and (out / "app.js").exists()
    hist = json.loads((out / "data" / "history.json").read_text())
    assert [h["pct_pq"] for h in hist] == [0.0, 100.0]
    latest = json.loads((out / "data" / "latest.json").read_text())
    assert [r["domain"] for r in latest["sites"]] == ["a.example"]  # opt-out applied
    assert (out / "badge" / "a.example.json").exists()
    assert not (out / "badge" / "gone.example.json").exists()


def test_build_without_data(lbdir):
    assert LB.main(["build", "--out", str(lbdir / "s")]) == 1


def test_bad_concurrency():
    with pytest.raises(SystemExit):
        LB.main(["collect", "--concurrency", "99"])
