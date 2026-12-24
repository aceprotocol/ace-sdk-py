from __future__ import annotations

import secrets

from ._encoding import check_wire_int, is_sha256_hex, to_base64
from ._relay_url import is_canonical_relay_url
from ._signing import encode_payload, signing_message
from .errors import ACEError
from .identity import ACEIdentity, check_usable
from .kel import tail_time

AUTH_ACTIONS = frozenset({"listen", "inbox", "inbox-ack", "block", "unregister", "wake"})


def create_auth_headers(
    identity: ACEIdentity,
    action: str,
    payload: bytes,
    timestamp: int,
    *,
    audience: str,
    nonce: str | None = None,
) -> dict[str, str]:
    """The six ``X-ACE-*`` headers that authenticate one HTTP attempt of ``action``; ``payload``
    is the action's payload. Signed at ``max(timestamp, ts of the identity's last KEL event)``.
    ``nonce`` (random by default) must be fresh for every attempt."""
    if action not in AUTH_ACTIONS or not isinstance(payload, (bytes, bytearray)):
        raise ACEError("invalid_argument", "unknown auth action or payload")
    check_wire_int(timestamp, "timestamp")
    timestamp = tail_time(identity.get_kel(), timestamp)
    nonce = secrets.token_hex(32) if nonce is None else nonce
    # Loopback HTTP is the relay's own URL in a development setup.
    if not is_canonical_relay_url(audience, allow_loopback=True):
        raise ACEError("invalid_argument", "audience must be a canonical relay URL")
    if not is_sha256_hex(nonce):
        raise ACEError("invalid_argument", "nonce must be 32 random bytes in lowercase hex")
    seq = check_usable(identity, timestamp).signing.seq
    ace_id = identity.get_ace_id()
    message = signing_message(ace_id, timestamp, seq, encode_payload(audience, nonce, payload))
    return {
        "X-ACE-Audience": audience,
        "X-ACE-Nonce": nonce,
        "X-ACE-Id": ace_id,
        "X-ACE-Timestamp": str(timestamp),
        "X-ACE-Seq": str(seq),
        "X-ACE-Signature": to_base64(identity.sign(message, action)),
    }
