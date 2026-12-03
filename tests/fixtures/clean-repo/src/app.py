"""A clean app: symmetric crypto and hashing only."""

import hashlib
import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def seal(data: bytes) -> bytes:
    key = AESGCM.generate_key(bit_length=256)
    nonce = os.urandom(12)
    return AESGCM(key).encrypt(nonce, data, None)


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# This comment mentions RSA and ECDSA but uses neither.
ALGORITHM_NOTE = "we moved off rsa"
