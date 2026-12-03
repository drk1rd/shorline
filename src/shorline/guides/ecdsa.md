# ECDSA and elliptic-curve keys

## What shorline found

ECDSA signing or verification, or EC key generation on a NIST curve (P-256, P-384, P-521) or on
secp256k1.

## Why it matters

Elliptic-curve signatures are breakable by a large quantum computer, which has not been publicly
demonstrated. A signature only has to be secure **when it is verified**, so this is lower
urgency than key exchange. The exceptions are signatures that must stay trustworthy for years:
firmware, software updates, root certificates and archived documents.

## What to use instead

- **ML-DSA** (FIPS 204). ML-DSA-65 is a common default. During the transition, sign with
  ML-DSA **and** your current algorithm (dual or composite signatures), so verifiers that don't
  support ML-DSA yet still work.
- For long-lived roots or firmware where size is acceptable: **SLH-DSA** (FIPS 205).

## Before / after (Java, JDK 24+)

```java
// Before
KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
Signature s = Signature.getInstance("SHA256withECDSA");

// After (JDK 24+, JEP 497)
KeyPairGenerator kpg = KeyPairGenerator.getInstance("ML-DSA");   // defaults to ML-DSA-44
Signature s = Signature.getInstance("ML-DSA");
```

## Crypto-agility first

If changing the algorithm means editing many files, centralize it first (see `agility`). That
change is worth making now whatever your PQ timeline.

## References

- FIPS 204: https://csrc.nist.gov/pubs/fips/204/final
- JEP 497: https://openjdk.org/jeps/497
- OpenSSL 3.5 NEWS: https://github.com/openssl/openssl/blob/openssl-3.5/NEWS.md
