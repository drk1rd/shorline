from __future__ import annotations

import json
import shutil

import pytest

from shorline.config import Config, ConfigError, load_baseline, load_config, parse_size
from shorline.detectors.base import in_comment, is_test_path
from shorline.engine import scan_path
from shorline.models import Category, Finding, Location, Severity, make_snippet, redact
from shorline.walker import Walker
from tests.conftest import FIXTURES, REPO, rule_ids, scan_text

RSA_PY = "from cryptography.hazmat.primitives.asymmetric import rsa\nk = rsa.generate_private_key(65537, 2048)\n"


def test_mixed_repo_end_to_end(no_network):
    r = scan_path(FIXTURES / "mixed-repo")
    ids = rule_ids(r.findings)
    for rid in (
        "SL-PY-RSA-001",
        "SL-JWT-001",
        "SL-CFG-NGINX-001",
        "SL-CFG-SSHD-001",
        "SL-SSH-KEY-001",
        "SL-CERT-001",
        "SL-GO-TLS-001",
        "SL-JAVA-RSA-001",
        "SL-JWKS-001",
        "SL-DEP-001",
        "SL-AGILE-001",
        "SL-GO-MOD-001",
    ):
        assert rid in ids, rid
    assert 0 <= r.score < 60
    # sorted: quantum-vulnerable first, pq-ready last
    assert r.findings[0].category == Category.QUANTUM_VULNERABLE
    assert r.findings[-1].category == Category.PQ_READY


def test_clean_repo_has_zero_false_positives(no_network):
    r = scan_path(FIXTURES / "clean-repo")
    bad = [f for f in r.findings if f.category not in (Category.PQ_READY, Category.INFO)]
    assert bad == []
    assert r.score == 100 and r.grade == "A"


def test_parallel_matches_serial(tmp_path, monkeypatch):
    from shorline import engine

    for i in range(30):
        (tmp_path / f"m{i}.py").write_text(RSA_PY if i % 3 == 0 else "x = 1\n")
    serial = scan_path(tmp_path, Config(jobs=1))
    monkeypatch.setattr(engine, "PARALLEL_THRESHOLD", 5)
    monkeypatch.setattr(engine, "CHUNK", 4)
    par = scan_path(tmp_path, Config(jobs=2))
    assert [f.fingerprint for f in serial.findings] == [f.fingerprint for f in par.findings]


def test_inline_suppression(tmp_path):
    (tmp_path / "a.py").write_text(
        "from cryptography.hazmat.primitives.asymmetric import rsa\n"
        "# shorline: ignore SL-PY-RSA-001 -- legacy interop, tracked in JIRA-1\n"
        "k = rsa.generate_private_key(65537, 2048)\n"
        "k2 = rsa.generate_private_key(65537, 2048)  # shorline: ignore SL-PY-RSA-001\n"
        "k3 = rsa.generate_private_key(65537, 2048)  # shorline: ignore SL-OTHER-001 -- wrong rule\n"
    )
    r = scan_path(tmp_path)
    rsa = [f for f in r.findings if f.rule_id == "SL-PY-RSA-001"]
    assert [f.location.line for f in rsa] == [5]
    assert r.suppressed == 2
    assert any("without a reason" in w for w in r.warnings)


def test_test_paths_downgraded(tmp_path):
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_x.py").write_text(RSA_PY)
    (tmp_path / "app.py").write_text(RSA_PY)
    r = scan_path(tmp_path)
    by_path = {f.path: f for f in r.findings if f.rule_id == "SL-PY-RSA-001"}
    assert by_path["app.py"].severity == Severity.HIGH
    assert by_path["tests/test_x.py"].severity == Severity.MEDIUM
    assert "test" in by_path["tests/test_x.py"].tags


@pytest.mark.parametrize(
    ("path", "expected"),
    [
        ("tests/a.py", True),
        ("src/__tests__/x.js", True),
        ("pkg/x_test.go", True),
        ("web/a.test.ts", True),
        ("spec/a_spec.rb", True),
        ("src/testing.py", False),
        ("src/contest.py", False),
    ],
)
def test_is_test_path(path, expected):
    assert is_test_path(path) is expected


def test_comment_detection():
    assert in_comment("  # rsa.generate()", 4)
    assert in_comment("x = 1  // rsa.GenerateKey", 10)
    assert not in_comment('url = "http://x"; rsa.GenerateKey()', 20)


def test_walker_respects_ignores(tmp_path):
    (tmp_path / ".gitignore").write_text("ignored/\n*.log\n")
    (tmp_path / ".shorlineignore").write_text("fixtures/**\n")
    for p in (
        "ignored/a.py",
        "fixtures/b.py",
        "node_modules/c.js",
        "keep/d.py",
        "x.log",
        "big.py",
        "bin.dat",
    ):
        f = tmp_path / p
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text("x")
    (tmp_path / "big.py").write_text("x" * 5000)
    (tmp_path / "bin.dat").write_bytes(b"\x00\x01")
    w = Walker(tmp_path, max_file_size=1000, exclude=["keep/excluded*"])
    names = sorted(wf.rel_path for wf in w)
    assert names == [".gitignore", ".shorlineignore", "bin.dat", "keep/d.py"]
    assert w.skipped_large == 1


def test_binary_skipped_but_der_read(tmp_path):
    from shorline.walker import WalkedFile, read_file

    (tmp_path / "a.bin").write_bytes(b"\x00\x01")
    (tmp_path / "a.der").write_bytes(b"\x30\x00\x00")
    assert read_file(WalkedFile(tmp_path / "a.bin", "a.bin")) is None
    assert read_file(WalkedFile(tmp_path / "a.der", "a.der")) is not None


def test_single_file_scan(tmp_path):
    f = tmp_path / "one.py"
    f.write_text(RSA_PY)
    r = scan_path(f)
    assert rule_ids(r.findings) == {"SL-PY-RSA-001", "SL-AGILE-OBS"} - {"SL-AGILE-OBS"}


def test_config_loading(tmp_path):
    (tmp_path / "pyproject.toml").write_text(
        '[tool.shorline]\nfail_on = "medium"\nexclude = ["gen/**"]\nmax_file_size = "1MB"\n'
    )
    cfg = load_config(tmp_path)
    assert cfg.fail_on == "medium" and cfg.exclude == ["gen/**"] and cfg.max_file_size == 1024**2
    (tmp_path / ".shorline.toml").write_text(
        'hygiene = true\ndisable_rules = ["SL-X"]\n[baseline]\nfile = "b.json"\n'
    )
    cfg = load_config(tmp_path)
    assert cfg.hygiene and cfg.disable_rules == ["SL-X"] and cfg.baseline_file == "b.json"
    (tmp_path / ".shorline.toml").write_text("not = [valid")
    with pytest.raises(ConfigError):
        load_config(tmp_path)
    assert (
        parse_size("2MB") == 2 * 1024**2
        and parse_size("512k") == 512 * 1024
        and parse_size(10) == 10
    )
    with pytest.raises(ConfigError):
        parse_size("lots")


def test_baseline_and_disable(tmp_path):
    (tmp_path / "a.py").write_text(RSA_PY)
    first = scan_path(tmp_path)
    fp = next(f.fingerprint for f in first.findings if f.rule_id == "SL-PY-RSA-001")
    (tmp_path / "base.json").write_text(json.dumps({"fingerprints": [{"fingerprint": fp}]}))
    (tmp_path / ".shorline.toml").write_text('[baseline]\nfile = "base.json"\n')
    second = scan_path(tmp_path)
    assert "SL-PY-RSA-001" not in rule_ids(second.findings) and second.suppressed >= 1
    (tmp_path / ".shorline.toml").write_text('disable_rules = ["SL-PY-RSA-001"]\n')
    assert "SL-PY-RSA-001" not in rule_ids(scan_path(tmp_path).findings)
    assert load_baseline(tmp_path / "missing.json") == set()
    (tmp_path / "bad.json").write_text("{")
    with pytest.raises(ConfigError):
        load_baseline(tmp_path / "bad.json")


def test_fingerprint_stable_across_line_shift(tmp_path):
    (tmp_path / "a.py").write_text(RSA_PY)
    fp1 = next(f.fingerprint for f in scan_path(tmp_path).findings if f.rule_id == "SL-PY-RSA-001")
    (tmp_path / "a.py").write_text("\n\n# added\n" + RSA_PY)
    fp2 = next(f.fingerprint for f in scan_path(tmp_path).findings if f.rule_id == "SL-PY-RSA-001")
    assert fp1 == fp2


def test_hygiene_and_all_flags(tmp_path):
    (tmp_path / "a.go").write_text("// rsa.GenerateKey(rand.Reader, 2048)\n")
    assert scan_path(tmp_path).findings == []
    assert scan_path(tmp_path, Config(show_all=True)).findings[0].confidence == "low"


def test_redaction_and_snippet():
    long = "key = '" + "A" * 80 + "'"
    assert "[REDACTED]" in redact(long)
    assert "PRIVATE KEY" not in redact(
        "-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----"
    )
    assert len(make_snippet("ab " * 200)) == 200
    f = Finding(
        "R",
        "t",
        Category.QUANTUM_VULNERABLE,
        Severity.HIGH,
        "RSA",
        "key",
        "d",
        location=Location("a", 1, 1, "-----BEGIN RSA PRIVATE KEY-----"),
    )
    assert "PRIVATE KEY" not in (f.location.snippet or "")


def test_severity_helpers():
    assert Severity.HIGH.bump(1) == Severity.CRITICAL
    assert Severity.CRITICAL.bump(5) == Severity.CRITICAL
    assert Severity.INFO.bump(-1) == Severity.INFO
    assert Severity.parse(" High ") == Severity.HIGH


def test_scan_text_helper_smoke():
    assert "SL-PY-RSA-001" in rule_ids(scan_text("x.py", RSA_PY))


def test_self_scan_is_fast_and_ignores_fixtures(no_network):
    """Acceptance 3: scanning this repo completes quickly and skips test fixtures."""
    if not (REPO / ".shorlineignore").exists():
        pytest.skip("no .shorlineignore")
    r = scan_path(REPO, Config(jobs=1))
    assert not any((f.path or "").startswith("tests/fixtures/") for f in r.findings)
    assert r.duration_s < 3.0


def test_copy_does_not_need_network(tmp_path, no_network):
    shutil.copytree(FIXTURES / "mixed-repo", tmp_path / "r")
    assert scan_path(tmp_path / "r").findings


def test_file_wide_suppression(tmp_path):
    body = 'x = "RS256"  # jwt alg\n'
    for n in ("a", "b", "c"):
        (tmp_path / f"{n}.py").write_text(body)
    assert "SL-AGILE-001" in rule_ids(scan_path(tmp_path).findings)
    (tmp_path / "a.py").write_text(
        "# shorline: ignore-file SL-AGILE-001, SL-JWT-001 -- table\n" + body
    )
    r = scan_path(tmp_path)
    assert "SL-AGILE-001" not in rule_ids(r.findings)
    assert not [f for f in r.findings if f.path == "a.py"]
