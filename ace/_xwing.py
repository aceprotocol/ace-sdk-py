"""X-Wing hybrid KEM (draft-connolly-cfrg-xwing-kem-11): ML-KEM-768 + X25519, confidential while
either component holds.

The combiner binds ``pk_X`` and ``ct_X`` into the shared secret, so no X25519 small-order point
checks are needed (Section 7 of the draft).
"""

from __future__ import annotations

import hashlib

from cryptography.hazmat.primitives.asymmetric.mlkem import (
    MLKEM768PrivateKey,
    MLKEM768PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)

from .errors import ACEError
from .limits import (
    KEM_CIPHERTEXT_SIZE as CIPHERTEXT_SIZE,
    KEM_PUBLIC_KEY_SIZE as PUBLIC_KEY_SIZE,
    KEM_SEED_SIZE as SEED_SIZE,
)

# ASCII "\.//^\"
XWING_LABEL = bytes.fromhex("5c2e2f2f5e5c")

_MLKEM_PK_SIZE = 1184
_MLKEM_CT_SIZE = 1088
_MLKEM_SEED_SIZE = 64  # d || z
_X_SIZE = 32
_EXPANDED_SIZE = _MLKEM_SEED_SIZE + _X_SIZE


def _check_length(value: bytes, expected: int, what: str) -> None:
    if not isinstance(value, (bytes, bytearray)):
        raise ACEError(
            "invalid_argument", f"X-Wing {what} must be bytes, got {type(value).__name__}"
        )
    if len(value) != expected:
        raise ACEError(
            "invalid_argument", f"X-Wing {what} must be exactly {expected} bytes, got {len(value)}"
        )


def _x25519(sk: X25519PrivateKey, pk: bytes) -> bytes:
    """``cryptography`` raises ``ValueError`` only for an all-zero result (a small-order point),
    which X-Wing uses as is: that result is 32 zero bytes."""
    try:
        return sk.exchange(X25519PublicKey.from_public_bytes(pk))
    except ValueError:
        return bytes(_X_SIZE)


def _combiner(ss_m: bytes, ss_x: bytes, ct_x: bytes, pk_x: bytes) -> bytes:
    return hashlib.sha3_256(ss_m + ss_x + ct_x + pk_x + XWING_LABEL).digest()


class DecapsulationKey:
    """Expands its 32-byte seed once: the costly step."""

    __slots__ = ("_sk_m", "_sk_x", "_pk_x", "public_key")

    def __init__(self, seed: bytes) -> None:
        _check_length(seed, SEED_SIZE, "seed")
        expanded = hashlib.shake_256(bytes(seed)).digest(_EXPANDED_SIZE)
        self._sk_m = MLKEM768PrivateKey.from_seed_bytes(expanded[:_MLKEM_SEED_SIZE])
        self._sk_x = X25519PrivateKey.from_private_bytes(expanded[_MLKEM_SEED_SIZE:_EXPANDED_SIZE])
        self._pk_x = self._sk_x.public_key().public_bytes_raw()
        self.public_key: bytes = self._sk_m.public_key().public_bytes_raw() + self._pk_x

    def decapsulate(self, ciphertext: bytes) -> bytes:
        """ML-KEM-768 rejects implicitly: a malformed or foreign ciphertext yields a pseudorandom
        secret, not an error, so callers must rely on the AEAD tag to detect one."""
        _check_length(ciphertext, CIPHERTEXT_SIZE, "ciphertext")
        ct_m = bytes(ciphertext[:_MLKEM_CT_SIZE])
        ct_x = bytes(ciphertext[_MLKEM_CT_SIZE:])
        ss_m = self._sk_m.decapsulate(ct_m)
        ss_x = _x25519(self._sk_x, ct_x)
        return _combiner(ss_m, ss_x, ct_x, self._pk_x)


def encapsulate(public_key: bytes) -> tuple[bytes, bytes]:
    """``(shared_secret, ciphertext)``. A key whose ML-KEM half fails the modulus check is
    ``invalid_argument``."""
    _check_length(public_key, PUBLIC_KEY_SIZE, "public key")
    pk_m = bytes(public_key[:_MLKEM_PK_SIZE])
    pk_x = bytes(public_key[_MLKEM_PK_SIZE:])

    ek_x = X25519PrivateKey.generate()
    ct_x = ek_x.public_key().public_bytes_raw()
    ss_x = _x25519(ek_x, pk_x)

    try:
        ss_m, ct_m = MLKEM768PublicKey.from_public_bytes(pk_m).encapsulate()
    except ValueError:
        raise ACEError("invalid_argument", "X-Wing encapsulation failed") from None

    ss = _combiner(ss_m, ss_x, ct_x, pk_x)
    return ss, ct_m + ct_x
