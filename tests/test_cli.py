from __future__ import annotations

import json
import shutil

import pytest
from typer.testing import CliRunner

from shorline import __version__
from shorline.cli import app, should_fail
from shorline.models import Category, Finding, Severity
from shorline.probes import ssh as ssh_probe
from shorline.probes import tls as tls_probe
from tests.conftest import FIXTURES

runner = CliRunner()


def run(*args, **kw):
    return runner.invoke(app, list(args), catch_exceptions=False, **kw)


def test_no_args_prints_help_and_quickstart():
    r = run()
    assert r.exit_code == 0 and "Quickstart:" in r.output and "scan" in r.output


def test_version():
    assert run("version").output.strip() == f"shorline {__version__}"


def test_scan_json_default_when_not_tty():
    r = run("scan", str(FIXTURES / "mixed-repo"))
    assert r.exit_code == 0
    data = json.loads(r.stdout)
    assert data["tool"] == "shorline" and data["findings"]


def test_scan_terminal_and_quiet(tmp_path):
    out = tmp_path / "t.txt"
    r = run("scan", str(FIXTURES / "mixed-repo"), "--format", "terminal", "--output", str(out))
    assert r.exit_code == 0 and "QUANTUM-VULNERABLE" in out.read_text(encoding="utf-8")
    r = run("scan", str(FIXTURES / "mixed-repo"), "-f", "terminal", "--quiet", "-o", str(out))
    assert r.exit_code == 0 and out.read_text(encoding="utf-8").startswith("shorline: score")


def test_scan_terminal_to_tty(monkeypatch):
    monkeypatch.setattr("shorline.cli._stdout_is_tty", lambda: True)
    r = run("scan", str(FIXTURES / "mixed-repo"))
    assert r.exit_code == 0 and "Score:" in r.stdout and "Next steps" in r.stdout
    r = run("scan", str(FIXTURES / "mixed-repo"), "--quiet")
    assert r.stdout.startswith("shorline: score")


@pytest.mark.parametrize("fmt", ["sarif", "cbom", "markdown", "json"])
def test_scan_formats_to_file(tmp_path, fmt):
    out = tmp_path / f"out.{fmt}"
    r = run("scan", str(FIXTURES / "mixed-repo"), "-f", fmt, "-o", str(out))
    assert r.exit_code == 0 and out.read_text()


def test_fail_on_exit_codes():
    assert run("scan", str(FIXTURES / "mixed-repo"), "--fail-on", "high").exit_code == 1
    assert run("scan", str(FIXTURES / "clean-repo"), "--fail-on", "low").exit_code == 0
    assert run("scan", str(FIXTURES / "mixed-repo"), "--fail-on", "none").exit_code == 0


@pytest.mark.parametrize(
    "args",
    [
        ("scan", "/nonexistent/path"),
        ("scan", ".", "--format", "xml"),
        ("scan", ".", "--fail-on", "sometimes"),
        ("scan", ".", "--apply"),
        ("scan", ".", "--fix", "--apply", "--branch"),
        ("scan", ".", "--jobs", "0"),
        ("probe",),
        ("probe", "10.0.0.0/8"),
        ("probe", "x", "--timeout", "0"),
        ("explain", "SL-NOPE-999"),
        ("rules", "--format", "xml"),
        ("badge", "/nonexistent"),
        ("baseline", "/nonexistent"),
        ("scan", ".", "--bogus-flag"),
    ],
)
def test_usage_errors_exit_2(args):
    assert runner.invoke(app, list(args)).exit_code == 2


def test_fix_patch_and_apply(tmp_path, monkeypatch):
    root = tmp_path / "repo"
    shutil.copytree(FIXTURES / "mixed-repo", root)
    monkeypatch.chdir(tmp_path)
    r = run("scan", str(root), "--fix", "-f", "json", "-o", str(tmp_path / "r.json"))
    assert r.exit_code == 0
    patch = (tmp_path / "shorline-fixes.patch").read_text()
    assert "X25519MLKEM768" in patch and "mlkem768x25519-sha256" in patch
    assert "OpenSSL >= 3.5" in r.stderr
    assert (
        "X25519MLKEM768" not in (root / "deploy/nginx.conf").read_text()
    )  # patch mode doesn't edit
    r = run("scan", str(root), "--fix", "--apply", "-o", str(tmp_path / "r2.json"))
    assert "Applied fixes to 2 file(s)" in r.stderr
    assert "X25519MLKEM768" in (root / "deploy/nginx.conf").read_text()
    r = run("scan", str(root), "--fix", "-o", str(tmp_path / "r3.json"))
    assert "no automatic config fixes" in r.stderr


def test_baseline_command(tmp_path):
    root = tmp_path / "repo"
    shutil.copytree(FIXTURES / "mixed-repo", root)
    r = run("baseline", str(root))
    assert r.exit_code == 0 and (root / ".shorline-baseline.json").exists()
    r = run(
        "scan", str(root), "--baseline", str(root / ".shorline-baseline.json"), "--fail-on", "low"
    )
    assert r.exit_code == 0
    data = json.loads(r.stdout)
    assert [f for f in data["findings"] if f["category"] != "pq-ready"] == []


def test_badge_command(tmp_path):
    ep = tmp_path / "badge.json"
    r = run("badge", str(FIXTURES / "clean-repo"), "--endpoint-json", str(ep))
    assert "img.shields.io/badge/PQ%20readiness-A%20100-brightgreen" in r.stdout
    assert json.loads(ep.read_text())["message"] == "A 100"


def test_explain_and_rules():
    r = run("explain", "sl-tls-001")
    assert r.exit_code == 0 and "X25519MLKEM768" in r.output
    r = run("explain", "SL-PY-RSA-001")
    assert "ML-KEM" in r.output
    rules = json.loads(run("rules", "--format", "json").stdout)
    ids = {x["id"] for x in rules}
    assert {"SL-PY-RSA-001", "SL-TLS-001", "SL-SECRET-001"} <= ids
    assert "SL-PY-RSA-001" in run("rules").output


def test_every_rule_has_a_guide():
    from shorline.cli import all_rules, read_guide

    for r in all_rules():
        assert read_guide(str(r["guide"]))


def test_probe_command_with_fakes(monkeypatch):
    from shorline.catalog import finding

    def fake_tls(host, port, timeout):
        return tls_probe.TlsProbeReport(
            f"{host}:{port}",
            None,
            [finding("SL-TLS-002", "tls-probe", target=f"{host}:{port}")],
            None,
            [],
        )

    def fake_ssh(host, port, timeout):
        return ssh_probe.SshProbeReport(
            f"{host}:{port}",
            None,
            [finding("SL-SSH-001", "ssh-probe", target=f"{host}:{port}")],
            [],
        )

    monkeypatch.setattr(tls_probe, "probe", fake_tls)
    monkeypatch.setattr(ssh_probe, "probe", fake_ssh)
    r = run("probe", "example.com", "ssh://git.example.com", "-f", "json")
    data = json.loads(r.stdout)
    assert {f["rule_id"] for f in data["findings"]} == {"SL-TLS-002", "SL-SSH-001"}
    assert r.exit_code == 0
    assert run("probe", "ssh://h", "--fail-on", "high", "-f", "json").exit_code == 1


def test_probe_targets_file_and_errors(tmp_path, monkeypatch):
    calls = []

    def fake_tls(host, port, timeout):
        calls.append((host, port))
        return tls_probe.TlsProbeReport(f"{host}:{port}", None, [], None, ["could not connect"])

    monkeypatch.setattr(tls_probe, "probe", fake_tls)
    f = tmp_path / "hosts.txt"
    f.write_text("# comment\na.example\n\nb.example:8443  # inline\n")
    r = run("probe", "--targets", str(f), "-f", "json")
    assert sorted(calls) == [("a.example", 443), ("b.example", 8443)]
    assert r.exit_code == 3


def test_probe_concurrency_keeps_input_order(monkeypatch):
    import threading
    import time

    from shorline.catalog import finding

    active, peak, lock = [0], [0], threading.Lock()

    def fake_tls(host, port, timeout):
        with lock:
            active[0] += 1
            peak[0] = max(peak[0], active[0])
        time.sleep(0.05 if host == "a.example" else 0.01)  # first target finishes last
        with lock:
            active[0] -= 1
        return tls_probe.TlsProbeReport(
            f"{host}:{port}", None, [finding("SL-TLS-002", "tls-probe", target=host)], None, []
        )

    monkeypatch.setattr(tls_probe, "probe", fake_tls)
    hosts = ["a.example", "b.example", "c.example", "d.example"]
    r = run("probe", *hosts, "-c", "2", "-f", "json")
    targets = [f["target"] for f in json.loads(r.stdout)["findings"]]
    assert targets == hosts
    assert peak[0] == 2
    assert run("probe", "a.example", "-c", "0").exit_code == 2
    assert run("probe", "a.example", "-c", "17").exit_code == 2


def test_should_fail():
    f = Finding("R", "t", Category.QUANTUM_VULNERABLE, Severity.MEDIUM, "RSA", "key", "d")
    assert (
        should_fail([f], "medium") and not should_fail([f], "high") and not should_fail([f], "none")
    )
    pq = Finding("R", "t", Category.PQ_READY, Severity.HIGH, "ML-KEM", "kem", "d")
    assert not should_fail([pq], "low")


def test_generated_docs_in_sync():
    import subprocess
    import sys

    from tests.conftest import REPO

    r = subprocess.run(
        [sys.executable, str(REPO / "scripts/gen_docs.py"), "--check"],
        capture_output=True,
        text=True,
    )
    assert r.returncode == 0, r.stdout + "\nRun: python scripts/gen_docs.py"


def test_quiet_without_tty_is_one_line():
    r = run("scan", str(FIXTURES / "clean-repo"), "--quiet", "--fail-on", "high")
    assert r.exit_code == 0 and r.stdout.strip().startswith("shorline: score 100/100")
