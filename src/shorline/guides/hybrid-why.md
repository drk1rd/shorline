# Why hybrid, and why now

## What shorline found

A use of public-key cryptography (RSA, elliptic curves, Diffie-Hellman), or a post-quantum (PQ)
algorithm that is already in place.

## Why it matters

A large enough quantum computer running Shor's algorithm would break RSA, finite-field
Diffie-Hellman and elliptic-curve cryptography (ECDH, ECDSA, EdDSA, X25519). **No public break
has been demonstrated**, and US agencies say there is no immediate, widespread threat. Even so,
NIST has published the replacement standards, and governments and major vendors are asking
everyone to start migrating:

- **ML-KEM** (FIPS 203): key encapsulation, which replaces ECDH and RSA key transport.
- **ML-DSA** (FIPS 204): signatures, which replace RSA and ECDSA signatures.
- **SLH-DSA** (FIPS 205): hash-based signatures with very conservative assumptions.

## Urgency order

1. **Key exchange / encryption.** An attacker can record traffic today and decrypt it later
   ("harvest now, decrypt later"). Fix this first.
2. **Long-lived signatures**, such as firmware, code-signing roots and documents that must stay
   verifiable for years.
3. **Short-lived signatures**, such as TLS certificates and JWTs. These only have to hold at the
   moment they are checked.

## Why hybrid

Use the new algorithms **alongside** the classical ones, for example X25519MLKEM768, which is
X25519 combined with ML-KEM-768. If a flaw is ever found in the newer mathematics, the
classical half still protects you. Hybrid is what browsers and major TLS libraries deploy today.

Equally important is **crypto-agility**: make algorithm choices configurable in one place, so
you can swap again later without a rewrite.

## Do not

- Implement ML-KEM or ML-DSA yourself. Use a well-reviewed library: OpenSSL >= 3.5, BoringSSL,
  AWS-LC, the Go standard library, liboqs, or Bouncy Castle.

## References

- FIPS 203: https://csrc.nist.gov/pubs/fips/203/final
- FIPS 204: https://csrc.nist.gov/pubs/fips/204/final
- FIPS 205: https://csrc.nist.gov/pubs/fips/205/final
- NIST IR 8547 (transition timeline): https://csrc.nist.gov/pubs/ir/8547/ipd
- RFC 10024 (hybrid ECDHE-MLKEM for TLS 1.3): https://datatracker.ietf.org/doc/rfc10024/
