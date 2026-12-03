# EdDSA (Ed25519 / Ed448)

## What shorline found

Ed25519 or Ed448 signatures, through libsodium/NaCl, `cryptography`, Node/WebCrypto, Go
`crypto/ed25519`, or similar.

## Why it matters

Ed25519 is an excellent classical signature, but it rests on elliptic-curve discrete logarithms,
which a large quantum computer would break. As with all signatures, the urgency is moderate:
what matters is the lifetime of what you sign.

## What to use instead

- **ML-DSA** (FIPS 204), ideally alongside Ed25519 during migration (sign with both).
- **SLH-DSA** (FIPS 205) for very long-lived signatures.

Choose a library that implements them for you: Go code can use
Cloudflare's `github.com/cloudflare/circl`; Node and browser code can use
`@noble/post-quantum`. Python code can use liboqs bindings (`oqs`).

## SSH note

Ed25519 SSH keys are covered in `ssh`. OpenSSH has post-quantum *key exchange* but no standard
PQ *key type* yet, so there is nothing to switch to today. Monitor, don't panic.

## References

- FIPS 204: https://csrc.nist.gov/pubs/fips/204/final
- FIPS 205: https://csrc.nist.gov/pubs/fips/205/final
