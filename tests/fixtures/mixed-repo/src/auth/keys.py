"""Auth key handling (fixture: quantum-vulnerable RSA usage)."""

import jwt
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

KEY_SIZE = 2048


def new_signing_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=KEY_SIZE)


def wrap(pub, secret: bytes) -> bytes:
    return pub.encrypt(
        secret,
        padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None),
    )


def issue(claims, key):
    return jwt.encode(claims, key, algorithm="RS256")
