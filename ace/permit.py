"""Delivery permits: the issuer lets ``subject`` deliver to it. A permit is communication permission
only."""

from __future__ import annotations

import copy

from ._documents import bad, check_lifetime, verify_claims
from ._encoding import is_ace_id, resolve_now
from .errors import ACEError
from .identity import ACEIdentity, sign_claims
from .kel import KelState, tail_time
from .limits import MAX_PERMIT_LIFETIME

_KEYS = {"issuer", "subject", "issuedAt", "expiresAt", "signature"}


def create_permit(
    identity: ACEIdentity,
    subject: str,
    *,
    now: int | None = None,
    lifetime: int = MAX_PERMIT_LIFETIME,
) -> dict:
    """A permit from ``identity`` to ``subject`` valid for ``lifetime`` seconds (at most 30 days),
    issued at ``max(now, ts of the identity's last KEL event)``."""
    t = tail_time(identity.get_kel(), resolve_now(now))
    if not is_ace_id(subject) or subject == identity.get_ace_id():
        raise bad("invalid permit subject")
    if type(lifetime) is not int or not 0 < lifetime <= MAX_PERMIT_LIFETIME:
        raise bad("permit lifetime must be in (0, 2592000]")
    claims = {
        "issuer": identity.get_ace_id(),
        "subject": subject,
        "issuedAt": t,
        "expiresAt": t + lifetime,
    }
    return sign_claims(identity, "delivery-permit", claims)


def is_current(permit: dict, issuer: KelState, now: int) -> bool:
    """Whether our own ``permit``, expired or not, is signed under ``issuer``'s current
    delegation. Its ``seq`` alone does not tell: a recovery numbers its events again."""
    try:
        verify_claims(issuer, "delivery-permit", permit, now)
    except ACEError:
        return False
    return True


def verify_permit(value: object, issuer: KelState, subject: str, *, now: int) -> dict:
    """A copy of ``value`` if it is a live permit from ``issuer`` (the issuer's current KEL
    state, usable at ``now``) to ``subject``; ``invalid_authorization`` or
    ``stale_peer_binding`` otherwise."""
    if (
        type(value) is not dict
        or set(value) != _KEYS
        or value["issuer"] != issuer.ace_id
        or value["subject"] != subject
        or not is_ace_id(subject)
        or subject == issuer.ace_id
    ):
        raise bad("invalid permit binding")
    check_lifetime(value, now, MAX_PERMIT_LIFETIME)
    verify_claims(issuer, "delivery-permit", value, now)
    return copy.deepcopy(value)
