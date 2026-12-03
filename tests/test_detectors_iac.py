"""Terraform, Kubernetes and Helm detection, and the Terraform fixer."""

from __future__ import annotations

from pathlib import PurePosixPath

from shorline.config import load_config
from shorline.detectors.iac import IacDetector, elb_pq_twin, hcl_blocks
from shorline.engine import scan_path
from shorline.fixers.terraform import TerraformFixer
from tests.conftest import FIXTURES

REPO = FIXTURES / "iac-repo"


def scan(rel: str):
    p = REPO / rel
    return list(IacDetector().scan(PurePosixPath(rel), p.read_bytes()))


def by_rule(findings):
    out: dict[str, list] = {}
    for f in findings:
        out.setdefault(f.rule_id, []).append(f)
    return out


def test_aws_terraform():
    r = by_rule(scan("terraform/aws.tf"))
    lb1 = {f.details["resource"]: f for f in r["SL-TF-AWS-LB-001"]}
    assert set(lb1) == {"aws_lb_listener.web", "aws_lb_listener.legacy", "aws_lb_listener.from_var"}
    assert lb1["aws_lb_listener.web"].fix_available
    assert (
        lb1["aws_lb_listener.web"].details["suggested"] == "ELBSecurityPolicy-TLS13-1-2-PQ-2025-09"
    )
    assert not lb1["aws_lb_listener.legacy"].fix_available  # no same-version PQ twin
    assert not lb1["aws_lb_listener.from_var"].fix_available  # value comes from a variable
    assert (
        lb1["aws_lb_listener.from_var"].details["policy"]
        == "ELBSecurityPolicy-TLS13-1-2-Res-2021-06"
    )
    assert [f.details["resource"] for f in r["SL-TF-AWS-LB-002"]] == ["aws_lb_listener.api"]
    assert [f.details["resource"] for f in r["SL-TF-AWS-LB-003"]] == ["aws_lb_listener.modern"]
    acm = r["SL-TF-AWS-ACM-001"][0]
    assert acm.title.endswith("RSA_2048 (default)") and acm.severity.value == "low"
    assert r["SL-TF-AWS-KMS-001"][0].details["key_spec"] == "RSA_3072"
    assert r["SL-TF-AWS-KMS-002"][0].algorithm == "ML_DSA_65"
    assert r["SL-TF-AWS-APIGW-001"][0].details["policy"] == "TLS_1_2"
    assert "SL-TF-AWS-CF-001" in r
    assert r["SL-TF-TLS-001"][0].algorithm == "Ed25519"
    assert "plain_http" not in str([f.details for fs in r.values() for f in fs])


def test_gcp_terraform():
    r = by_rule(scan("terraform/gcp.tf"))
    assert r["SL-TF-GCP-SSL-001"][0].details["resource"] == "google_compute_ssl_policy.legacy"
    assert r["SL-TF-GCP-SSL-002"][0].details["resource"] == "google_compute_ssl_policy.modern"
    assert r["SL-TF-GCP-KMS-001"][0].algorithm == "ECDSA"
    assert r["SL-TF-GCP-KMS-002"][0].algorithm == "PQ_SIGN_ML_DSA_65"


def test_kubernetes():
    r = by_rule(scan("k8s/certs.yaml"))
    certs = {f.details["certificate"]: f for f in r["SL-K8S-CERTMGR-001"]}
    assert certs["web-tls"].title == "cert-manager Certificate web-tls: RSA-2048 key (default)"
    assert certs["api-tls"].title == "cert-manager Certificate api-tls: ECDSA P-384 key"
    assert certs["api-tls"].location.line == 16
    t = by_rule(scan("k8s/traefik.yaml"))
    assert t["SL-K8S-TRAEFIK-001"][0].details["curves"] == ["CurveP521", "CurveP384"]
    assert t["SL-K8S-TRAEFIK-002"][0].details["curves"] == ["X25519MLKEM768", "X25519"]
    i = by_rule(scan("k8s/istio.yaml"))
    assert i["SL-K8S-ISTIO-001"][0].details["curves"] == ["P-256", "P-384"]
    assert len(i["SL-K8S-ISTIO-002"]) == 1


def test_helm_template():
    r = by_rule(scan("charts/web/templates/certificate.yaml"))
    f = r["SL-K8S-CERTMGR-001"][0]
    assert f.title.endswith(": RSA-4096 key") and f.location.line == 11


def test_unrelated_yaml_is_skipped():
    d = IacDetector()
    assert list(d.scan(PurePosixPath("a.yaml"), b"key: value\n")) == []
    assert list(d.scan(PurePosixPath("b.yaml"), b"curvePreferences: [\n")) == []  # broken YAML
    assert not d.applies_to(PurePosixPath("main.py"))


def test_hcl_parser_handles_strings_comments_and_nesting():
    text = (
        'resource "aws_lb_listener" "x" {\n'
        "  # a comment with { brace\n"
        '  description = "brace } in string"\n'
        '  default_action {\n    type = "forward"\n  }\n'
        '  ssl_policy = "P"\n'
        "}\n"
        'resource "aws_kms_key" "k" { customer_master_key_spec = "ECC_NIST_P256" }\n'
    )
    blocks = hcl_blocks(text)
    assert [(b.type, b.name) for b in blocks] == [("aws_lb_listener", "x"), ("aws_kms_key", "k")]
    assert blocks[0].attrs["ssl_policy"][0].value == "P"
    assert blocks[0].attrs["ssl_policy"][0].line == 7


def test_elb_twins():
    assert (
        elb_pq_twin("ELBSecurityPolicy-TLS13-1-3-2021-06")
        == "ELBSecurityPolicy-TLS13-1-3-PQ-2025-09"
    )
    assert (
        elb_pq_twin("ELBSecurityPolicy-TLS13-1-2-Ext2-2021-06")
        == "ELBSecurityPolicy-TLS13-1-2-Ext2-PQ-2025-09"
    )
    assert (
        elb_pq_twin("ELBSecurityPolicy-TLS13-1-0-2021-06")
        == "ELBSecurityPolicy-TLS13-1-0-PQ-2025-09"
    )
    assert elb_pq_twin("ELBSecurityPolicy-TLS13-1-1-2021-06") is None
    assert elb_pq_twin("ELBSecurityPolicy-2016-08") is None
    assert elb_pq_twin("ELBSecurityPolicy-TLS13-1-2-FIPS-2023-04") is None


def test_terraform_fixer_golden_and_idempotent():
    before = (FIXTURES / "fixers" / "terraform_before.tf").read_text()
    expected = (FIXTURES / "fixers" / "terraform_after.tf").read_text()
    fx = TerraformFixer()
    assert fx.fix(before) == expected
    assert fx.fix(expected) == expected
    assert fx.fix('variable "x" {}\n') == 'variable "x" {}\n'


def test_iac_repo_end_to_end():
    res = scan_path(REPO, load_config(REPO))
    rules = {f.rule_id for f in res.findings}
    assert {"SL-TF-AWS-LB-001", "SL-K8S-CERTMGR-001", "SL-K8S-ISTIO-001"} <= rules
