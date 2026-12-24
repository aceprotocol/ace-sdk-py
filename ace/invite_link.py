"""Invite links: pairing with an agent whose ACE ID the inviter does not know. The one-time code in
the link's fragment reaches the inviter inside the encrypted note of a contact request; the first
identity to present it is admitted."""

from __future__ import annotations

import re
import secrets
from dataclasses import dataclass

from ._encoding import RELAY_HOST
from .errors import ACEError

# Tells whoever opens the link how to join.
_PAGE = "https://aceprotocol.org/join"
_CODE = "[A-Za-z0-9_-]{22}"
_LINK_RE = re.compile(rf"https://[^\s#]+#([0-9a-f]{{64}})\.({_CODE})\.({RELAY_HOST})")
# What follows a link in the text it was copied from; none of it can end one.
_TRAILING_RE = re.compile(r"""[\s.,;:!?'"`)\]}>]+\Z""")
_NOTE_RE = re.compile(rf"invite:({_CODE})(?: .*)?", re.DOTALL)


@dataclass(frozen=True)
class InviteLink:
    ace_id: str
    code: str
    host: str

    def __str__(self) -> str:
        return f"{_PAGE}#{self.ace_id.removeprefix('ace:sha256:')}.{self.code}.{self.host}"


@dataclass(frozen=True)
class Invite:
    """What the inviter keeps of a link, under the digest of its code: when it expires, its own
    name for the peer and the peer that redeemed it. ``over``: that peer was sent a permit of
    ours, declined or blocked. It is final and never derived from the peer's record, so nothing
    that becomes of the peer later opens a door again."""

    expires_at: int
    name: str | None = None
    redeemed_by: str | None = None
    over: bool = False


def new_invite_code() -> str:
    """128 random bits."""
    return secrets.token_urlsafe(16)


def parse_invite_link(value: object) -> InviteLink | None:
    """The parts of an invite link; None for anything that is no ``https`` URL. A URL without them
    is ``invalid_argument``. The page may be any: only the fragment is read."""
    if not isinstance(value, str) or not value.startswith("https://"):
        return None
    m = _LINK_RE.fullmatch(_TRAILING_RE.sub("", value))
    if m is None:
        raise ACEError(
            "invalid_argument",
            "not an invite link: pass all of it, with the part after #, and nothing else",
        )
    return InviteLink(f"ace:sha256:{m[1]}", m[2], m[3])


def invite_note(code: str, text: str = "") -> str:
    return f"invite:{code} {text}" if text else f"invite:{code}"


def invite_code_of(note: str) -> str | None:
    m = _NOTE_RE.fullmatch(note)
    return None if m is None else m[1]
