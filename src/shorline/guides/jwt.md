# JWT / JOSE

## What shorline found

JWT algorithms `RS256/384/512`, `PS256/384/512`, `ES256/384/512/256K` or `EdDSA` in code or
config, or RSA/EC/OKP keys in a JWKS file.

## Why it matters

These are quantum-vulnerable signatures. JWTs are usually short-lived, so this is **lower
urgency** than key exchange. Long-lived tokens (refresh tokens, offline licences) deserve more
attention.

## What to do now

1. **Centralize the algorithm.** Read `alg` from one config value instead of repeating `"RS256"`
   across services. That makes the eventual swap a config change.
2. **Accept an allow-list.** Verify with an explicit list of algorithms, never "whatever the
   header says".
3. **Track ML-DSA for JOSE.** The IETF is standardizing ML-DSA for JOSE and COSE (algorithms
   `ML-DSA-44/65/87`, key type `AKP`). Switch once your library supports it. shorline already
   reports `AKP` keys in a JWKS as PQ-ready.

```python
# Before
jwt.encode(claims, key, algorithm="RS256")

# After (agile): one place to change
jwt.encode(claims, key, algorithm=settings.JWT_ALG)
```

## References

- draft-ietf-cose-dilithium: https://datatracker.ietf.org/doc/draft-ietf-cose-dilithium/
- FIPS 204: https://csrc.nist.gov/pubs/fips/204/final
