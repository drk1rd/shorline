# Infrastructure as code: cloud load balancers, KMS and Kubernetes

## What shorline found

A Terraform resource or Kubernetes/Helm manifest that sets a TLS policy, curve list or key type
without post-quantum protection, or that already has it (PQ-ready findings). Checked resources:

| Where | Resource / setting | Rule |
|---|---|---|
| AWS ALB/NLB | `aws_lb_listener.ssl_policy` | SL-TF-AWS-LB-001/002/003 |
| AWS API Gateway | `aws_api_gateway_domain_name.security_policy`, `aws_apigatewayv2_domain_name` | SL-TF-AWS-APIGW-001/002 |
| AWS CloudFront | `aws_cloudfront_distribution` | SL-TF-AWS-CF-001 (PQ-ready) |
| AWS ACM | `aws_acm_certificate.key_algorithm` | SL-TF-AWS-ACM-001 |
| AWS KMS | `aws_kms_key.customer_master_key_spec` / `key_spec` | SL-TF-AWS-KMS-001/002 |
| Google Cloud LB | `google_compute_ssl_policy.post_quantum_key_exchange` | SL-TF-GCP-SSL-001/002 |
| Google Cloud KMS | `google_kms_crypto_key.version_template.algorithm` | SL-TF-GCP-KMS-001/002 |
| Terraform tls provider | `tls_private_key.algorithm` | SL-TF-TLS-001 |
| cert-manager | `Certificate.spec.privateKey.algorithm` | SL-K8S-CERTMGR-001 |
| Traefik | `TLSOption.spec.curvePreferences` (and static config) | SL-K8S-TRAEFIK-001/002 |
| Istio | `meshConfig.tlsDefaults.ecdhCurves`, `COMPLIANCE_POLICY=pqc` | SL-K8S-ISTIO-001/002 |

ingress-nginx `ssl-ecdh-curve` and Envoy `ecdh_curves` are covered by SL-CFG-K8S-001
(see the TLS server guide). Helm templates are read after `{{ … }}` actions are neutralised;
values that come from a template are skipped, not guessed.

## Why it matters

Load balancers terminate most TLS on the internet, so their policy decides whether recorded
traffic is protected against "harvest now, decrypt later". Signing keys in KMS and
certificates are lower urgency: a signature only has to hold when it is verified.

## What to change

### AWS Elastic Load Balancing

Use a policy whose name contains `-PQ-`. AWS recommends
`ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09` (or its FIPS twin). The PQ policies negotiate
X25519MLKEM768, SecP256r1MLKEM768 and SecP384r1MLKEM1024 over TLS 1.3.

```hcl
resource "aws_lb_listener" "web" {
  protocol   = "HTTPS"
  ssl_policy = "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09"
}
```

The console picks that policy for new listeners, but the API, CLI and CloudFormation default
to `ELBSecurityPolicy-2016-08` (no TLS 1.3, no hybrid key exchange). shorline flags HTTPS/TLS
listeners without `ssl_policy` for that reason.

`shorline scan . --fix` switches `ELBSecurityPolicy-TLS13-1-{3,2,0}[-Res|-Ext1|-Ext2]-2021-06`
to the matching `…-PQ-2025-09` policy: same minimum TLS version, plus hybrid key exchange. For
older policies (2016-08, TLS-1-x, FIPS) it gives advice only, because the nearest PQ policy
changes which clients can connect. Review with `terraform plan`.

Sources: [ALB policies](https://docs.aws.amazon.com/elasticloadbalancing/latest/application/describe-ssl-policies.html),
[NLB policies](https://docs.aws.amazon.com/elasticloadbalancing/latest/network/describe-ssl-policies.html).

### AWS API Gateway, CloudFront, ACM, KMS

- **API Gateway** (Regional and private): `SecurityPolicy_TLS13_1_2_PQ_2025_09`, or the PFS
  and FIPS PQ variants. Edge-optimized endpoints have no PQ-named policy.
  ([source](https://docs.aws.amazon.com/apigateway/latest/developerguide/apigateway-security-policies-list.html))
- **CloudFront** negotiates X25519MLKEM768 and SecP256r1MLKEM768 with TLS 1.3 viewers on every
  security policy, automatically.
  ([source](https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/secure-connections-supported-viewer-protocols-ciphers.html))
- **ACM** issues RSA_2048 (default), EC_prime256v1 and EC_secp384r1 certificates; no ML-DSA
  yet. Nothing to change today. ([source](https://docs.aws.amazon.com/acm/latest/userguide/acm-certificate-characteristics.html))
- **KMS** supports `ML_DSA_44`, `ML_DSA_65` and `ML_DSA_87` signing keys. Consider ML-DSA for
  new long-lived signing keys (firmware, artifacts).
  ([source](https://docs.aws.amazon.com/kms/latest/developerguide/symm-asymm-choose-key-spec.html))

### Google Cloud

Application Load Balancers and proxy Network Load Balancers negotiate X25519MLKEM768 by default
since October 2026. `post_quantum_key_exchange = "DEFERRED"` turns that off until October 2027;
remove it or set `ENABLED`.
([source](https://docs.cloud.google.com/load-balancing/docs/post-quantum-tls))

Cloud KMS offers `PQ_SIGN_ML_DSA_44/65/87` and SLH-DSA signing, and `ML_KEM_768`,
`ML_KEM_1024` and `KEM_XWING` key encapsulation.
([source](https://docs.cloud.google.com/kms/docs/algorithms))

### Terraform `tls_private_key`

The `hashicorp/tls` provider supports RSA, ECDSA and ED25519 only, and the private key is
stored in Terraform state. Prefer a managed key service for anything long-lived.
([source](https://registry.terraform.io/providers/hashicorp/tls/latest/docs/resources/private_key))

### Kubernetes

- **cert-manager**: `spec.privateKey.algorithm` defaults to RSA (2048-bit); ECDSA and Ed25519 are
  the alternatives. ML-DSA is not in a cert-manager release yet. Certificates rotate on renewal,
  so this is low urgency.
  ([source](https://cert-manager.io/docs/reference/api-docs/))
- **Traefik** accepts `X25519MLKEM768` in `curvePreferences` from v3.5.0. An explicit list
  replaces the default, so either put `X25519MLKEM768` first or remove the list.
  ([source](https://github.com/traefik/traefik/blob/v3.5.0/CHANGELOG.md))
- **Istio**: `meshConfig.tlsDefaults.ecdhCurves` accepts `X25519MLKEM768` from 1.26 (gateways;
  it does not apply to `ISTIO_MUTUAL`). From 1.27, `COMPLIANCE_POLICY=pqc` requires TLS 1.3 with
  X25519MLKEM768 on mTLS, gateways and xDS (in ambient mode, set it on istiod and ztunnel).
  ([source](https://istio.io/latest/news/releases/1.27.x/announcing-1.27/change-notes/))

```yaml
meshConfig:
  tlsDefaults:
    ecdhCurves: [X25519MLKEM768, X25519, P-256]
```

## Urgency

Key exchange settings (load balancers, Traefik, Istio, Google `DEFERRED`) first. KMS signing
keys for long-lived artifacts next. Certificates last: they are replaced on renewal, and the
ML-DSA certificate ecosystem is still forming.
