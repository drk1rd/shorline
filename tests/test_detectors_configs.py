from __future__ import annotations

import pytest

from shorline.detectors.configs import ConfigsDetector, kind_of
from tests.conftest import P, rule_ids

DET = ConfigsDetector()


def scan(name: str, text: str):
    p = P(name)
    assert DET.applies_to(p), name
    return list(DET.scan(p, text.encode()))


def test_nginx_classical_pq_auto_and_default():
    assert rule_ids(
        scan("nginx.conf", "server {\n ssl_certificate a;\n ssl_ecdh_curve X25519:prime256v1;\n}\n")
    ) == {"SL-CFG-NGINX-001"}
    assert rule_ids(
        scan("conf.d/site.conf", "ssl_certificate a;\nssl_ecdh_curve X25519MLKEM768:X25519;\n")
    ) == {"SL-CFG-NGINX-003"}
    assert rule_ids(scan("nginx.conf", "ssl_certificate a;\nssl_ecdh_curve auto;\n")) == {
        "SL-CFG-NGINX-002"
    }
    out = scan("sites-enabled/default", "server {\n listen 443 ssl;\n ssl_certificate a;\n}\n")
    assert rule_ids(out) == {"SL-CFG-NGINX-002"} and out[0].location.line == 3
    # commented-out directive is ignored
    assert rule_ids(scan("nginx.conf", "ssl_certificate a;\n# ssl_ecdh_curve X25519;\n")) == {
        "SL-CFG-NGINX-002"
    }


def test_apache_haproxy_caddy_openssl():
    assert rule_ids(
        scan("httpd.conf", "SSLEngine on\nSSLOpenSSLConfCmd Curves X25519:prime256v1\n")
    ) == {"SL-CFG-APACHE-001"}
    assert rule_ids(
        scan("ssl.conf", "SSLEngine on\nSSLOpenSSLConfCmd Groups X25519MLKEM768:X25519\n")
    ) == {"SL-CFG-APACHE-002"}
    assert rule_ids(scan("haproxy.cfg", "global\n  ssl-default-bind-curves X25519:P-256\n")) == {
        "SL-CFG-HAPROXY-001"
    }
    assert rule_ids(
        scan("haproxy.cfg", "global\n  ssl-default-bind-curves X25519MLKEM768:X25519\n")
    ) == {"SL-CFG-HAPROXY-002"}
    assert rule_ids(scan("haproxy.cfg", "frontend f\n  bind :443 ssl crt x curves P-256\n")) == {
        "SL-CFG-HAPROXY-001"
    }
    assert rule_ids(
        scan("Caddyfile", "example.com {\n  tls {\n    curves x25519 secp256r1\n  }\n}\n")
    ) == {"SL-CFG-CADDY-001"}
    assert (
        scan("Caddyfile", "example.com {\n  tls {\n    curves x25519mlkem768 x25519\n  }\n}\n")
        == []
    )
    assert rule_ids(scan("openssl.cnf", "[s]\nGroups = X25519:P-256\n")) == {"SL-CFG-OPENSSL-001"}
    assert rule_ids(scan("openssl.cnf", "[s]\nCurves = X25519MLKEM768:X25519\n")) == {
        "SL-CFG-OPENSSL-002"
    }


def test_k8s_and_envoy():
    assert rule_ids(scan("ingress.yaml", 'data:\n  ssl-ecdh-curve: "X25519:prime256v1"\n')) == {
        "SL-CFG-K8S-001"
    }
    assert scan("ingress.yaml", 'data:\n  ssl-ecdh-curve: "X25519MLKEM768:X25519"\n') == []
    envoy = "tls_params:\n  ecdh_curves:\n  - X25519\n  - P-256\n"
    assert rule_ids(scan("envoy.yaml", envoy)) == {"SL-CFG-K8S-001"}
    assert scan("envoy.yml", "ecdh_curves: [X25519MLKEM768, X25519]\n") == []
    assert scan("values.yaml", "replicas: 3\n") == []


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("KexAlgorithms curve25519-sha256,ecdh-sha2-nistp256\n", {"SL-CFG-SSHD-001"}),
        ("KexAlgorithms mlkem768x25519-sha256,curve25519-sha256\n", {"SL-CFG-SSHD-003"}),
        (
            "KexAlgorithms=curve25519-sha256,sntrup761x25519-sha512@openssh.com\n",
            {"SL-CFG-SSHD-003"},
        ),
        ("KexAlgorithms +diffie-hellman-group16-sha512\n", {"SL-CFG-SSHD-002"}),
        ("KexAlgorithms -mlkem768x25519-sha256\n", {"SL-CFG-SSHD-001"}),
        ("KexAlgorithms -diffie-hellman-group1-sha1\n", set()),
        ("Port 22\n", {"SL-CFG-SSHD-002"}),
        (
            "HostKeyAlgorithms ssh-ed25519\nKexAlgorithms mlkem768x25519-sha256\n",
            {"SL-CFG-SSHD-003", "SL-CFG-SSHD-004"},
        ),
    ],
)
def test_sshd(text, expected):
    assert rule_ids(scan("sshd_config", text)) == expected


def test_pq_not_first_note():
    out = scan("ssh_config", "KexAlgorithms curve25519-sha256,mlkem768x25519-sha256\n")
    assert "not first" in out[0].details["note"]


def test_kind_of_ignores_unrelated_conf():
    assert kind_of(P("app.conf"), "worker_processes 4;\n") is None
    assert not DET.scan(P("supervisor.conf"), b"[program:x]\ncommand=y\n")
    assert not DET.applies_to(P("main.py"))
