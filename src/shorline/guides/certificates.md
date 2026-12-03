# Certificates

## What shorline found

An X.509 certificate with an RSA or EC public key, or one signed with RSA or ECDSA. shorline
recognises ML-DSA, SLH-DSA and ML-KEM OIDs. Any other algorithm it doesn't know is reported as
"unknown algorithm (OID ...)".

## Why it matters

A certificate signature only has to hold while the certificate is checked, so most certificates
are **lower urgency** than key exchange. Two things raise it:

- **Long validity.** Certificates that expire after 2030 are bumped one severity level, because
  they will still be in use past the US federal PQC deadline (EO 14412: PQC key establishment
  by 31 Dec 2030 for federal civilian agencies and contractors).
- **Roots and code signing.** Anything that anchors trust for years.

## What to do

- Fix key exchange first (see `tls-server`). That protects confidentiality today, whatever the
  certificate type.
- Shorten certificate lifetimes and automate renewal (ACME), so you can switch algorithms
  quickly when your CA and clients support ML-DSA certificates.
- Keep an inventory: `shorline scan . --format cbom` produces a CycloneDX 1.6 CBOM.

## Recognised post-quantum OIDs (NIST CSOR)

| OID | Algorithm |
|---|---|
| 2.16.840.1.101.3.4.3.17 / .18 / .19 | ML-DSA-44 / 65 / 87 |
| 2.16.840.1.101.3.4.3.20 – .31 | SLH-DSA parameter sets |
| 2.16.840.1.101.3.4.3.32 – .34 | HashML-DSA |
| 2.16.840.1.101.3.4.3.35 – .46 | HashSLH-DSA |
| 2.16.840.1.101.3.4.4.1 / .2 / .3 | ML-KEM-512 / 768 / 1024 |

## References

- NIST CSOR algorithm registrations:
  https://csrc.nist.gov/projects/computer-security-objects-register/algorithm-registration
- FIPS 204: https://csrc.nist.gov/pubs/fips/204/final
