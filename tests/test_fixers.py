from __future__ import annotations

import shutil
import subprocess

import pytest

from shorline.engine import scan_path
from shorline.fixers import plan_fixes
from shorline.fixers.base import GitError, apply_fixes, apply_on_branch, write_patch
from shorline.fixers.nginx import NginxFixer
from shorline.fixers.openssl_cnf import HaproxyFixer, OpensslCnfFixer
from shorline.fixers.sshd import SshdFixer
from tests.conftest import FIXTURES

FX = FIXTURES / "fixers"
GOLDEN = [
    ("nginx.before.conf", "nginx.after.conf", NginxFixer()),
    ("sshd_config.before", "sshd_config.after", SshdFixer()),
    ("openssl.before.cnf", "openssl.after.cnf", OpensslCnfFixer()),
    ("openssl_groups.before.cnf", "openssl_groups.after.cnf", OpensslCnfFixer()),
    ("haproxy.before.cfg", "haproxy.after.cfg", HaproxyFixer()),
]


@pytest.mark.parametrize(("before", "after", "fixer"), GOLDEN, ids=[g[0] for g in GOLDEN])
def test_golden_and_idempotent(before, after, fixer):
    src = (FX / before).read_text()
    out = fixer.fix(src)
    assert out == (FX / after).read_text()
    assert fixer.fix(out) == out


def test_preserves_crlf_and_noop():
    src = "server {\r\n  ssl_certificate a;\r\n}\r\n"
    out = NginxFixer().fix(src)
    assert "\r\n" in out and "\n" not in out.replace("\r\n", "")
    assert NginxFixer().fix("events {}\n") == "events {}\n"
    assert SshdFixer().fix("Port 22\n") == "Port 22\n"
    assert OpensslCnfFixer().fix("[x]\na = b\n") == "[x]\na = b\n"


def test_nginx_http_level_curve_not_duplicated():
    src = "http {\n  ssl_ecdh_curve X25519MLKEM768:X25519;\n  server {\n    ssl_certificate a;\n  }\n}\n"
    assert NginxFixer().fix(src) == src


def _copy_repo(tmp_path):
    root = tmp_path / "repo"
    shutil.copytree(FIXTURES / "mixed-repo", root)
    return root


def test_plan_patch_apply(tmp_path, monkeypatch):
    root = _copy_repo(tmp_path)
    result = scan_path(root)
    fixes = plan_fixes(root, result.findings)
    assert {f.path for f in fixes} == {"deploy/nginx.conf", "deploy/sshd_config"}
    patch = write_patch(fixes, tmp_path / "p.patch")
    assert "+++ b/deploy/nginx.conf" in patch and "X25519MLKEM768" in patch
    assert apply_fixes(root, fixes) == ["deploy/nginx.conf", "deploy/sshd_config"]
    again = scan_path(root)
    assert not [f for f in again.findings if f.rule_id in ("SL-CFG-NGINX-001", "SL-CFG-SSHD-001")]
    assert plan_fixes(root, again.findings) == []


@pytest.mark.skipif(shutil.which("git") is None, reason="git not installed")
def test_branch_mode(tmp_path):
    root = _copy_repo(tmp_path)

    def git(*a):
        subprocess.run(["git", "-C", str(root), *a], check=True, capture_output=True)

    git("init", "-q", "-b", "main")
    git("-c", "user.name=t", "-c", "user.email=t@example.invalid", "add", ".")
    git("-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-qm", "init")
    fixes = plan_fixes(root, scan_path(root).findings)
    (root / "dirty.txt").write_text("x")
    with pytest.raises(GitError, match="not clean"):
        apply_on_branch(root, fixes)
    (root / "dirty.txt").unlink()
    subprocess.run(["git", "-C", str(root), "config", "user.name", "t"], check=True)
    subprocess.run(
        ["git", "-C", str(root), "config", "user.email", "t@example.invalid"], check=True
    )
    assert apply_on_branch(root, fixes) == "shorline/pq-fixes"
    log = subprocess.run(
        ["git", "-C", str(root), "log", "-1", "--format=%s"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    assert log.strip() == "shorline: enable hybrid post-quantum key exchange"
