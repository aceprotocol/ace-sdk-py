"""The card record: an agent's durable identity facts, signed. Unlike a descriptor it never
expires."""

from __future__ import annotations

import copy
import re
from dataclasses import dataclass, field
from typing import Literal, TypedDict
from urllib.parse import urlsplit

from ._documents import bad, check_size, verify_signed
from ._encoding import (
    CONTROL_CHAR_RE,
    check_json_value,
    is_ace_id,
    is_caip10_account,
    is_handle,
    is_https_url,
    loads_object,
    resolve_now,
    wire_int,
)
from .descriptor import validate_relay_route
from .errors import ACEError
from .identity import ACEIdentity, sign_claims
from .kel import KelState, tail_time
from .limits import (
    MAX_CARD_ERC8004,
    MAX_CARD_RECORD_BYTES,
    MAX_PAY_ACCOUNTS,
    MAX_PUBLISHED_AGENT_BYTES,
    TIMESTAMP_WINDOW_SECONDS,
)

#: Whether strangers' contact requests are processed. Without a card record: ``closed``.
Contact = Literal["open", "closed"]

_REQUIRED = {"aceId", "issuedAt", "home", "card", "contact", "listed", "signature"}
_OPTIONAL = {"handle", "pay", "erc8004"}
_AGENT_ID_RE = re.compile(r"0|[1-9][0-9]{0,77}")
_NATIVE_AGENT_ID_RE = re.compile(r"[A-Za-z0-9]{1,128}")
#: A card tag; also the directory's ``tag`` filter.
TAG_RE = re.compile(r"[a-z0-9-]{1,32}")


class _CardRecordOptional(TypedDict, total=False):
    handle: str
    pay: list[str]
    erc8004: list[dict]


class CardRecord(_CardRecordOptional):
    """The signed record (a plain dict on the wire)."""

    aceId: str
    issuedAt: int
    home: str
    card: dict
    contact: Contact
    listed: bool
    signature: dict


class CardBundle(TypedDict):
    """The publication unit ``{kel, card}``."""

    kel: list
    card: CardRecord


def validate_card(card: object) -> dict:
    """A copy of a card record's ``card`` ``{description?, image?, tags?}``, or
    ``invalid_authorization``. The tag ``hosted`` says that a host holds the agent's keys."""
    if type(card) is not dict or not set(card) <= {"description", "image", "tags"}:
        raise bad("card permits only description, image and tags")

    def text(key: str, lo: int, hi: int) -> None:
        v = card[key]
        if not isinstance(v, str) or not lo <= len(v) <= hi or CONTROL_CHAR_RE.search(v):
            raise bad(f"card.{key} must be {lo}-{hi} characters without control characters")

    if "description" in card:
        text("description", 0, 256)
    if "image" in card and not is_https_url(card["image"]):
        raise bad("card.image must be an ACE HTTPS URL")
    if "tags" in card:
        tags = card["tags"]
        if (
            not isinstance(tags, list)
            or len(tags) > 10
            or not all(isinstance(t, str) and TAG_RE.fullmatch(t) is not None for t in tags)
            or len(set(tags)) != len(tags)
        ):
            raise bad("card.tags must be at most 10 distinct [a-z0-9-]{1,32}")
    return copy.deepcopy(card)


def validate_erc8004(entry: object) -> dict:
    """A copy of a card record ``erc8004`` entry ``{agentRegistry: CAIP-10, agentId}``, or
    ``invalid_authorization``. ``agentId`` is a decimal string of at most 78 digits in an
    ``eip155`` registry, else 1-128 characters of ``[A-Za-z0-9]`` (a chain-native identifier such
    as a Solana base58 address)."""
    if (
        type(entry) is not dict
        or set(entry) != {"agentRegistry", "agentId"}
        or not is_caip10_account(entry["agentRegistry"])
        or not isinstance(entry["agentId"], str)
    ):
        raise bad("erc8004 entry must be {agentRegistry: CAIP-10, agentId}")
    eip155 = entry["agentRegistry"].split(":", 1)[0] == "eip155"
    if (_AGENT_ID_RE if eip155 else _NATIVE_AGENT_ID_RE).fullmatch(entry["agentId"]) is None:
        raise bad("erc8004 agentId must be decimal (eip155) or 1-128 [A-Za-z0-9]")
    return copy.deepcopy(entry)


def verify_erc8004_registration(registration: object, ace_id: str) -> bool:
    """Whether an ERC-8004 registration file (tokenURI JSON, as a dict or JSON text) lists
    ``{"name": "ACE", "endpoint": ace_id}`` under ``services``: the claim of a card record
    ``erc8004`` entry holds. Reading the chain and the tokenURI is the host's job. Never
    raises."""
    if isinstance(registration, (str, bytes, bytearray)):
        try:
            registration = loads_object(registration, "invalid_argument", "registration")
        except ACEError:
            return False
    items = registration.get("services") if isinstance(registration, dict) else None
    return (
        is_ace_id(ace_id)
        and isinstance(items, list)
        and any(
            isinstance(s, dict) and s.get("name") == "ACE" and s.get("endpoint") == ace_id
            for s in items
        )
    )


@dataclass(frozen=True)
class VerifiedCard:
    """A verified CardBundle (``record`` is ``bundle["card"]``). ``kel_live``: whether the KEL it
    verified under is a pin a live descriptor confirmed (``NetworkClient.lookup_card``); False
    from ``verify_card_bundle`` alone, where only the bundle's own KEL vouches for it. Rely on
    ``pay`` or ``erc8004`` only when it is True."""

    ace_id: str
    state: KelState
    bundle: dict = field(hash=False)
    kel_live: bool = False

    @property
    def record(self) -> dict:
        return self.bundle["card"]

    @property
    def home(self) -> str:
        return self.record["home"]

    @property
    def handle(self) -> str | None:
        return self.record.get("handle")

    @property
    def card(self) -> dict:
        return copy.deepcopy(self.record["card"])

    @property
    def pay(self) -> list[str] | None:
        pay = self.record.get("pay")
        return None if pay is None else list(pay)

    @property
    def erc8004(self) -> list[dict] | None:
        """The claimed ERC-8004 registrations (``verify_erc8004_registration`` checks one)."""
        entries = self.record.get("erc8004")
        return None if entries is None else copy.deepcopy(entries)

    @property
    def contact(self) -> Contact:
        return self.record["contact"]

    @property
    def listed(self) -> bool:
        return self.record["listed"]

    @property
    def issued_at(self) -> int:
        return self.record["issuedAt"]


def verify_card_bundle(
    value: object,
    now: int | None = None,
    *,
    allow_loopback_relays: bool = False,
    pinned: KelState | None = None,
) -> VerifiedCard:
    """Verify a CardBundle at ``now``. A malformed bundle, a KEL that does not name ``aceId`` or a
    bad signature is ``invalid_authorization``; a KEL that does not verify or is unusable is
    ``invalid_kel`` / ``invalid_signature``. With ``pinned`` the KEL is first reconciled with the
    pin: a fork is ``kel_conflict``, a signature by a superseded delegation
    ``stale_peer_binding``. A card record has no expiry."""
    t = resolve_now(now)
    if type(value) is not dict or set(value) != {"kel", "card"}:
        raise bad("card bundle must be {kel, card}")
    check_json_value(value, "invalid_authorization")  # bounds the depth before anything recurses
    check_size(value, MAX_PUBLISHED_AGENT_BYTES, "card bundle")
    r = value["card"]
    if (
        type(r) is not dict
        or not _REQUIRED <= set(r) <= _REQUIRED | _OPTIONAL
        or not is_ace_id(r["aceId"])
    ):
        raise bad("invalid card record shape")
    check_size(r, MAX_CARD_RECORD_BYTES, "card record")
    issued = wire_int(r["issuedAt"])
    if issued is None or issued > t + TIMESTAMP_WINDOW_SECONDS:
        raise bad("invalid card record issuedAt")
    validate_relay_route(r["home"], allow_loopback=allow_loopback_relays)
    if "handle" in r:
        if not is_handle(r["handle"]):
            raise bad("handle must match [a-z][a-z0-9]*(-[a-z0-9]+)*, 3-32 characters")
        if urlsplit(r["home"]).path:
            raise bad("a handle needs a home without a path (it resolves at https://host)")
    validate_card(r["card"])
    if "pay" in r:
        pay = r["pay"]
        if (
            not isinstance(pay, list)
            or not 1 <= len(pay) <= MAX_PAY_ACCOUNTS
            or not all(is_caip10_account(a) for a in pay)
            or len(set(pay)) != len(pay)
        ):
            raise bad(f"pay must hold 1-{MAX_PAY_ACCOUNTS} distinct CAIP-10 accounts")
    if "erc8004" in r:
        e = r["erc8004"]
        if not isinstance(e, list) or not 1 <= len(e) <= MAX_CARD_ERC8004:
            raise bad(f"erc8004 must hold 1-{MAX_CARD_ERC8004} entries")
        for entry in e:
            validate_erc8004(entry)
        if len({(x["agentRegistry"], x["agentId"]) for x in e}) != len(e):
            raise bad("duplicate erc8004 entry")
    if r["contact"] not in ("open", "closed"):
        raise bad("contact must be open or closed")
    if type(r["listed"]) is not bool:
        raise bad("listed must be a boolean")
    state = verify_signed(value["kel"], r, "card-record", t, pinned)
    return VerifiedCard(r["aceId"], state, copy.deepcopy(value))


def create_card_record(
    identity: ACEIdentity,
    *,
    home: str,
    handle: str | None = None,
    card: dict | None = None,
    pay: list[str] | None = None,
    erc8004: list[dict] | None = None,
    contact: Contact,
    listed: bool,
    now: int | None = None,
    allow_loopback_relays: bool = False,
) -> dict:
    """Create and sign this identity's CardBundle (verified before it is returned), issued at
    ``max(now, ts of the KEL's last event)``: never before its signing delegation."""
    t = resolve_now(now)
    kel = identity.get_kel()
    claims: dict = {
        "aceId": identity.get_ace_id(),
        "issuedAt": tail_time(kel, t),
        "home": home,
        "card": copy.deepcopy(card or {}),
        "contact": contact,
        "listed": listed,
    }
    if handle is not None:
        claims["handle"] = handle
    if pay is not None:
        claims["pay"] = list(pay)
    if erc8004 is not None:
        claims["erc8004"] = copy.deepcopy(erc8004)
    bundle = {"kel": kel, "card": sign_claims(identity, "card-record", claims)}
    verify_card_bundle(bundle, t, allow_loopback_relays=allow_loopback_relays)
    return bundle
