# RSA

## What shorline found

RSA key generation, RSA encryption or padding (OAEP, PKCS#1 v1.5), or RSA signatures (PSS,
PKCS#1 v1.5) in code, or RSA keys and certificates in the repository.

## Why it matters

RSA is breakable by a large quantum computer. No such computer has been publicly demonstrated.
RSA **encryption** and key transport are the urgent part, because ciphertext recorded today
could be decrypted later. RSA **signatures** are lower urgency, unless they protect long-lived
artifacts.

## What to use instead

| Use | Replace with |
|---|---|
| Key transport / encryption | Hybrid ML-KEM-768 + X25519 (e.g. HPKE, or TLS 1.3 with X25519MLKEM768) |
| Signatures | ML-DSA-65 (FIPS 204), alongside RSA during the transition |
| Long-lived roots / firmware | SLH-DSA (FIPS 205) is a conservative option |

## Before / after (Python, key establishment)

Before:

```python
from cryptography.hazmat.primitives.asymmetric import rsa, padding

key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
ct = key.public_key().encrypt(secret, padding.OAEP(...))
```

After: don't hand-roll a replacement. Let TLS 1.3 do key establishment with a hybrid group, or
use a reviewed KEM library:

```python
import oqs  # liboqs-python, Open Quantum Safe

with oqs.KeyEncapsulation("ML-KEM-768") as kem:
    pk = kem.generate_keypair()
    ct, shared_secret = kem.encap_secret(pk)  # combine with X25519 via a KDF (hybrid)
```

## Runtime notes

- OpenSSL 3.5.0 added ML-KEM, ML-DSA and SLH-DSA:
  https://github.com/openssl/openssl/blob/openssl-3.5/NEWS.md
- Go 1.24 added `crypto/mlkem` (ML-KEM-768 and -1024): https://go.dev/doc/go1.24
- JDK 24 added ML-KEM (JEP 496) and ML-DSA (JEP 497): https://openjdk.org/jeps/496,
  https://openjdk.org/jeps/497
- .NET 10 adds `MLKem`, `MLDsa`, `SlhDsa`. Check `IsSupported`; some APIs are marked
  experimental:
  https://learn.microsoft.com/en-us/dotnet/core/whats-new/dotnet-10/libraries#post-quantum-cryptography-pqc
- Bouncy Castle Java 1.79 added ML-KEM, ML-DSA and SLH-DSA:
  https://github.com/bcgit/bc-java/blob/main/docs/releasenotes.md
- RSA keys shorter than 2048 bits are weak even classically (`--hygiene`).
