# Finite-field Diffie-Hellman and DSA

## What shorline found

Classic Diffie-Hellman (DH, MODP/FFDHE groups) or DSA keys and signatures.

## Why it matters

Both rest on discrete logarithms, which Shor's algorithm also solves. DH is key exchange, so it
falls under harvest-now-decrypt-later and is **urgent**. DSA is also legacy classically: it was
removed from FIPS 186-5 for signature generation, and OpenSSH disabled `ssh-dss` by default
years ago.

## What to use instead

- DH -> hybrid **X25519MLKEM768** (TLS 1.3), or ML-KEM combined with X25519 at application
  level. See `ecdh-x25519`.
- DSA -> **ML-DSA** (FIPS 204), possibly alongside Ed25519 or ECDSA during migration.

## References

- FIPS 203: https://csrc.nist.gov/pubs/fips/203/final
- FIPS 204: https://csrc.nist.gov/pubs/fips/204/final
- FIPS 186-5: https://csrc.nist.gov/pubs/fips/186-5/final
