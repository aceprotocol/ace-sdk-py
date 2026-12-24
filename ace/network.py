"""``NetworkClient``: identity, stores, outbox and inbox wired together over relays.

Remote content (contacts, descriptors, messages) never changes local admission: only ``connect``,
``accept``, ``reject``, ``block``, ``unblock``, ``create_invitation``, an invite link we made or a
matching local ``accept_profiles`` rule do.
"""

from __future__ import annotations

import copy
import re
import threading
from dataclasses import dataclass, replace
from typing import Any, Callable, Iterable, Iterator
from urllib.parse import urlsplit

from ._documents import claims
from ._encoding import (
    HANDLE_RE,
    RELAY_HOST,
    canonical_state_bytes,
    is_ace_id,
    is_handle,
    is_message_id,
    is_plain_text,
    is_sha256_hex,
    sha256_hex,
    unix_now,
    wire_int,
)
from ._relay_url import is_canonical_relay_url
from .card_record import Contact, VerifiedCard, create_card_record, verify_card_bundle
from .delegation import (
    DELEGATION_PROFILE_ID,
    DELEGATION_TYPE,
    check_credential,
    delegation_rules,
    verify_delegation_credential,
)
from .descriptor import VerifiedAgent, create_published_agent, verify_published_agent
from .errors import ACEError
from .identity import ACEIdentity, check_usable
from .inbox import Inbox, ReceiveOutcome, Reply, _Drop
from .invitation import verify_invitation
from .invite_link import (
    Invite,
    InviteLink,
    invite_code_of,
    invite_note,
    new_invite_code,
    parse_invite_link,
)
from .kel import event_bytes, tail_time
from .limits import (
    CONTACT_REQUEST_TTL_SECONDS,
    MAX_INBOX_PAGE,
    MAX_NOTE_BYTES,
    MAX_PENDING_CONTACT_REQUESTS,
    MAX_STRANGER_KEL_EVENTS,
    OFFLINE_WINDOW_SECONDS,
    PREKEY_ROTATION_SECONDS,
    TIMESTAMP_WINDOW_SECONDS,
)
from .outbox import Admission, Attempt, Outbox, OutboxEntry
from .packet import PrivateMessage, create_packet, encode_content
from .peers import PeerRecord, PeerStore
from .permit import create_permit, is_current, verify_permit
from .prekeys import PrekeyVault
from .profiles import CONTACT_TYPE, CORE, Profiles
from .relay import RelayClient, RelayEntry
from .rules import ProfileRules
from .store import ACEStore, load_record, write_record

_SELF_KEY = "network/descriptor.json"
_CARD_KEY = "network/card.json"
_HANDLE_RE = re.compile("@?(" + HANDLE_RE.pattern + f")@({RELAY_HOST})")
_ASCII_LOWER = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz")


def _incoming_key(ace_id: str) -> str:
    return f"network/incoming/{sha256_hex(ace_id)}.json"


def _invite_key(code: str) -> str:
    return f"network/invites/{sha256_hex(code)}.json"


def _block_key(ace_id: str) -> str:
    return f"network/blocks/{sha256_hex(ace_id)}.json"


def _handle_pin_key(ace_id: str) -> str:
    """A peer's card pin ``{issuedAt, digest, handles}``: the newest verified record's
    ``issuedAt`` and claims digest (no rollback) and its permanent handle per home."""
    return f"network/handles/{sha256_hex(ace_id)}.json"


def _handle_owner_key(home: str, handle: str) -> str:
    """The reverse handle pin: the ACE ID ``@handle@home`` first resolved to. A binding is
    permanent, so a later other one is misbehavior."""
    return f"network/handle-owners/{sha256_hex(f'{home} {handle}')}.json"


def _valid_card_pin(p: dict) -> bool:
    handles = p.get("handles")
    return (
        set(p) == {"version", "issuedAt", "digest", "handles"}
        and wire_int(p.get("issuedAt")) is not None
        and is_sha256_hex(p.get("digest"))
        and isinstance(handles, dict)
        and all(
            is_canonical_relay_url(home, allow_loopback=True)
            and not urlsplit(home).path
            and is_handle(handle)
            for home, handle in handles.items()
        )
    )


def _valid_owner_pin(p: dict) -> bool:
    return all(isinstance(p.get(k), str) for k in ("aceId", "home", "handle"))


def _load_pin(store: ACEStore, key: str, valid: Callable[[dict], bool]) -> dict | None:
    """A stored pin, None when absent; one that is not a record or lacks a required member is
    ``storage_failed``, never no pin."""
    pin = load_record(store, key)
    if pin is not None and not valid(pin):
        raise ACEError("storage_failed", f"{key} is invalid")
    return pin


def _first_served(urls: list[str], get: Callable[[str], Any]) -> Any:
    """``get`` at the first of ``urls`` that serves it. ``unknown_peer`` only when every route
    answered it; otherwise the first other failure (a transient one included), so an unreachable
    route never reads as "not there"."""
    unknown = ACEError("unknown_peer", "no route to the peer")
    other: ACEError | None = None
    for url in urls:
        try:
            return get(url)
        except ACEError as exc:
            if exc.code == "unknown_peer":
                unknown = exc
            elif other is None:
                other = exc
    raise other or unknown


def _blocked_peer() -> ACEError:
    return ACEError("not_permitted", "the peer is blocked; unblock it first")


def _no_valid_permit() -> ACEError:
    """The one refusal of a message, whether no permit verifies here or the relay answers
    ``not_permitted``."""
    return ACEError("not_permitted", "no valid permit from this peer")


def _check_name(name: str | None) -> None:
    if name is not None and not is_plain_text(name, 1, 64):
        raise ACEError("invalid_argument", "a name is 1-64 characters without control characters")


def _for_all(items: Iterable, step: Callable[[Any], Any]) -> None:
    """Run ``step`` for every item, also when an earlier one fails; then raise the first
    failure."""
    failure: Exception | None = None
    for item in items:
        try:
            step(item)
        except Exception as exc:
            failure = failure or exc
    if failure is not None:
        raise failure


def _request_refused(note: str = "") -> ACEError:
    """The one refusal of a contact request with ``note``, whether the card record is closed or the
    relay answers ``not_permitted``. It names no cause: a closed peer and a blocking one must read
    the same. An inviter's card record is open while its link awaits its peer, so with a code in
    the note the link is spent."""
    if invite_code_of(note) is not None:
        return ACEError(
            "not_permitted",
            "this invite link no longer works: it was used, withdrawn or has expired. If you used "
            "it, receive first, its answer may be waiting; otherwise ask for a new one",
        )
    return ACEError("not_permitted", "the peer does not accept contact requests from this identity")


@dataclass(frozen=True)
class ContactRequest:
    """A held incoming contact request."""

    from_id: str
    message_id: str
    profile: str
    note: str
    source: dict
    permit: dict
    received_at: int


class NetworkClient:
    """Create with ``NetworkClient.open(...)``; ``__init__`` only assigns and does no I/O."""

    def __init__(
        self,
        identity: ACEIdentity,
        store: ACEStore,
        relay: RelayClient,
        vault: PrekeyVault,
        *,
        profiles: Profiles | None = None,
        rules: list[ProfileRules] | tuple[ProfileRules, ...] = (),
        handle: str | None = None,
        card: dict | None = None,
        pay: list[str] | None = None,
        contact: Contact = "closed",
        listed: bool = False,
        ext: dict | None = None,
        erc8004: list[dict] | None = None,
        accept_profiles: tuple[str, ...] | list[str] = (),
        relay_factory: Callable[[str], RelayClient] | None = None,
        on_message: Callable[[PrivateMessage], None] | None = None,
        on_receipt: Callable[[str, dict, Any], None] | None = None,
        clock: Callable[[], int] | None = None,
    ) -> None:
        self.identity, self.store, self.relay, self.vault = identity, store, relay, vault
        self.profiles = profiles or Profiles()
        if any(self.profiles.get(p) is None for p in accept_profiles):
            raise ACEError("invalid_argument", "accept_profiles must name installed profiles")
        self.accept_profiles = tuple(accept_profiles)
        # A handle is set once per home: it can never change or be dropped there.
        self.handle, self.card, self.pay, self.erc8004 = handle, card or {}, pay, erc8004
        self.contact, self.listed, self.ext = contact, listed, ext
        # Foreign relays come from untrusted descriptors: same loopback policy as the home relay.
        self._factory = relay_factory or (
            lambda url: RelayClient(url, allow_loopback=relay.allow_loopback, clock=clock)
        )
        self._clock = clock
        self._user_on_message = on_message
        self._user_on_receipt = on_receipt
        self.peers = PeerStore(store, clock=clock, allow_loopback_relays=relay.allow_loopback)
        if self.profiles.get(DELEGATION_PROFILE_ID) is not None and not any(
            DELEGATION_TYPE in r.types for r in rules
        ):
            rules = (*rules, delegation_rules(self.peers))
        self._rules = rules
        self.outbox = Outbox(
            identity,
            store,
            self.profiles,
            rules=rules,
            vault=vault,
            resolve_peer=self._known,
            admission=self._admission,
            clock=clock,
        )
        self.inbox: Inbox | None = None

    @classmethod
    def open(
        cls,
        identity: ACEIdentity,
        store: ACEStore,
        relay: RelayClient,
        vault: PrekeyVault,
        *,
        receive: bool = True,
        **options: Any,
    ) -> "NetworkClient":
        """A client over ``relay`` (the home relay). With ``receive`` (the default) it opens the
        Inbox, taking the store's exclusive ``receive`` lock. ``receive=False`` gives a send-only
        client that can run beside a receiving process on the same store; ``pull``/``follow``
        are then unavailable. The identity is registered on demand by ``publish``. A store from
        which another identity published is ``invalid_argument``: a program that generates its
        identity on every run would go on with the lost one's peers and permanent handle."""
        cls._import_self(store)
        own = load_record(store, _SELF_KEY)
        owner = identity.get_ace_id() if own is None else own["doc"]["descriptor"]["aceId"]
        if owner != identity.get_ace_id():
            raise ACEError(
                "invalid_argument",
                f"this store belongs to {owner}: open it with that identity "
                "(SoftwareIdentity.open), or use another store",
            )
        c = cls(identity, store, relay, vault, **options)
        if receive:
            c.inbox = Inbox.open(
                identity,
                store,
                vault,
                c.peers,
                c.profiles,
                on_message=c._on_message,
                on_receipt=c._user_on_receipt,
                rules=c._rules,
                outbox=c.outbox,
                contact=c._own_contact,
                refresh=lambda ace_id: c.agent(ace_id, refresh=True),
                resolve=lambda ace_id: c.agent(ace_id),
                clock=c._clock,
            )
        return c

    @staticmethod
    def _import_self(store: ACEStore) -> None:
        """A release before 1.2 kept both published documents in ``network/self.json``. Until they
        are published again, its ``contact`` is what strangers meet and its dates are what new ones
        must follow. It is only read: such a release may still run on this store, or be gone back
        to. Remove with 2.0, whose upgrade path starts at 1.2."""
        if store.read(_SELF_KEY) is not None:
            return
        old = load_record(store, "network/self.json")
        if old is None:
            return
        with store.lock("network-self"):
            if store.read(_SELF_KEY) is not None:
                return
            if old.get("card") is not None:
                write_record(store, _CARD_KEY, {"doc": old["card"], "params": ""})
            write_record(store, _SELF_KEY, {"doc": old["source"], "params": ""})

    def close(self) -> None:
        if self.inbox is not None:
            self.inbox.close()

    def _now(self) -> int:
        return unix_now(self._clock)

    def _wanted_contact(self) -> Contact:
        """``open`` when configured so, or while an invite link awaits its peer."""
        return "open" if self.invites() or self.contact == "open" else "closed"

    def _own_contact(self) -> str:
        """Strangers are received only while the card record should be ``open`` and the published
        one is; no record is ``closed``."""
        if self._wanted_contact() != "open":
            return "closed"
        rec = load_record(self.store, _CARD_KEY)
        return "open" if rec is not None and rec["doc"]["card"]["contact"] == "open" else "closed"

    def _relay_for(self, url: str) -> RelayClient:
        return self.relay if url == self.relay.base_url else self._factory(url)

    def publish(self, *, force: bool = False) -> dict:
        """Publish our card record, then our PublishedAgent (rotating the prekey every 24 h), and
        return the PublishedAgent. The card record goes first because it is the one a relay may
        refuse (handle rules): a refused card leaves the published descriptor unchanged. A document
        whose content, key log and life still hold is reused and posted again only with ``force``.
        When the home relay holds no registration of ours, or an older log, the current log is
        registered and the post repeated once."""
        with self.store.lock("network-self"):
            self._publish_card(force)
            agent = self._publish_descriptor(force)
            # Changes nothing, unless the relay turned out to have lost the card record too.
            self._publish_card(False)
            return agent

    def _source(self) -> dict:
        """The descriptor half of ``publish``: all a contact packet needs. It never waits for a
        card record, which a relay may refuse for now: an answer would be late by as long as the
        relay limits publications."""
        with self.store.lock("network-self"):
            return self._publish_descriptor(False)

    def _registered(self, post: Callable[[], None]) -> None:
        """``post``; when the relay does not know our KEL, register it and post again."""
        try:
            return post()
        except ACEError as exc:
            if exc.code == "not_registered":
                self._note_loss()
            elif exc.relay_code != "kel_conflict":
                raise
        self.relay.register(self.identity)
        post()

    def _note_loss(self) -> None:
        """The home relay has no registration of ours, and so none of our documents and blocks.
        Noted before registering again: from then on it no longer says so, and whatever interrupts
        the rest is still sent at the next upkeep."""
        for key in (_SELF_KEY, _CARD_KEY):
            own = load_record(self.store, key)
            if own is not None:
                write_record(self.store, key, {**own, "params": ""})
        self._unsync_blocks()

    def _keep(
        self,
        key: str,
        claims: dict,
        force: bool,
        *,
        make: Callable[[dict | None], dict],
        post: Callable[[dict], None],
        usable: Callable[[dict], bool] = lambda doc: True,
    ) -> dict:
        """Keep one of our two published documents at the home relay: the saved one while the relay
        has it, it is made from ``claims`` under our current log and is still ``usable`` (posted
        again with ``force``), else one that ``make`` signs, dated after it. ``params`` is the
        digest of what it was made from, once the relay took it; it is empty until then, and after
        the relay lost it. So whatever interrupts or refuses a post, the next one is dated after it
        and says what is wanted by then."""
        last = sha256_hex(event_bytes(self.identity.get_kel()[-1]))
        params = sha256_hex(canonical_state_bytes({"claims": claims, "lastHash": last}))
        own = load_record(self.store, key) or {}
        current = own.get("params") == params and usable(own["doc"])
        if current and not force:
            return copy.deepcopy(own["doc"])
        doc = own["doc"] if current else make(own.get("doc"))
        write_record(self.store, key, {"doc": doc, "params": ""})
        self._registered(lambda: post(doc))
        write_record(self.store, key, {"doc": doc, "params": params})
        return copy.deepcopy(doc)

    def _date_after(self, last: int | None) -> int:
        """The date of a document that follows one of ``last``: later, unless a clock that ran ahead
        gave that date; no relay took it then."""
        now = self._now()
        if last is None or last > now + TIMESTAMP_WINDOW_SECONDS:
            return now
        return max(now, last + 1)

    def _publish_card(self, force: bool) -> None:
        claims = {
            "home": self.relay.base_url,
            "card": self.card,
            "contact": self._wanted_contact(),
            "listed": self.listed,
            **({"handle": self.handle} if self.handle is not None else {}),
            **({"pay": self.pay} if self.pay is not None else {}),
            **({"erc8004": self.erc8004} if self.erc8004 is not None else {}),
        }

        def make(old: dict | None) -> dict:
            return create_card_record(
                self.identity,
                **claims,
                now=self._date_after(None if old is None else old["card"]["issuedAt"]),
                allow_loopback_relays=self.peers.allow_loopback_relays,
            )

        self._keep(_CARD_KEY, claims, force, make=make, post=self.relay.publish_card)

    def _publish_descriptor(self, force: bool) -> dict:
        now = self._now()
        self.vault.prune(now)
        prekey = self.vault.current(now)
        created = self.vault.current_created_at
        # Too old, or dated that far ahead by a clock that ran fast.
        if created is not None and abs(now - created) >= PREKEY_ROTATION_SECONDS:
            prekey = self.vault.rotate(now)
        claims = {
            "relays": [self.relay.base_url],
            "prekey": prekey.to_dict(),
            "profiles": self.profiles.entries(),
            **({"ext": self.ext} if self.ext else {}),
        }

        def make(old: dict | None) -> dict:
            return create_published_agent(
                self.identity,
                relays=[self.relay.base_url],
                prekey=prekey,
                profiles=self.profiles.entries(),
                ext=self.ext,
                now=self._date_after(None if old is None else old["descriptor"]["issuedAt"]),
                allow_loopback_relays=self.peers.allow_loopback_relays,
            )

        return self._keep(
            _SELF_KEY,
            claims,
            force,
            make=make,
            post=self.relay.publish,
            usable=lambda agent: agent["descriptor"]["expiresAt"] > now + 3600,
        )

    def discover(
        self,
        *,
        tag: str | None = None,
        profile: str | None = None,
        cursor: str | None = None,
        limit: int = MAX_INBOX_PAGE,
    ) -> tuple[list[VerifiedCard], str | None]:
        """The public directory of our relay: listed card records (verified, not pinned).
        ``lookup`` an entry's ACE ID to obtain its descriptor before connecting."""
        return self.relay.directory(tag=tag, profile=profile, cursor=cursor, limit=limit)

    def import_agent(self, source: dict | VerifiedAgent) -> VerifiedAgent:
        """Verify and pin a PublishedAgent (e.g. shared out of band). Does not admit it."""
        return self.peers.adopt(source, self._now())

    def lookup(self, target: str) -> VerifiedAgent:
        """An ACE ID (``agent(target)``), ``@name@relay-host`` (through its card record, checked
        against the handle pin) or an invite link: the verified, pinned descriptor of that
        identity, fetched from the relay that holds the handle or that the link names."""
        return self._resolve_target(target)[0]

    def lookup_with_card(self, target: str) -> tuple[VerifiedAgent, VerifiedCard | None]:
        """``lookup`` plus the peer's verified card record (None: it has none, ``unknown_peer`` at
        every route). By handle, the card record the handle resolved through; by ACE ID,
        ``lookup_card``."""
        agent, card = self._resolve_target(target)
        return agent, (card if card is not None else self._card_or_none(agent.ace_id))

    def _resolve_target(self, target: str) -> tuple[VerifiedAgent, VerifiedCard | None]:
        """``lookup``, with the card record verified on the way when ``target`` is a handle."""
        if is_ace_id(target):
            return self.agent(target), None
        link = parse_invite_link(target)
        if link is not None:
            relay = self._relay_at(link.host)
            agent = self._fetch(link.ace_id, [relay.base_url])
            try:
                served = relay.card(link.ace_id)
            except ACEError as exc:
                if exc.code != "unknown_peer":
                    raise
                return agent, None
            kel_live = self.peers.kel_live(link.ace_id)
            return agent, self._check_card(served.bundle, None, kel_live=kel_live)
        card, relay, handle = self._card_by_handle(target)
        # The descriptor first: it pins or advances the KEL (live), so the card verifies under
        # the current KEL.
        agent = self._handle_agent(target, card.ace_id, relay.base_url)
        # The pin's own flag: a served descriptor that did not move the pin to its KEL confirms
        # nothing.
        kel_live = self.peers.kel_live(card.ace_id)
        return agent, self._check_card(card.bundle, (relay.base_url, handle), kel_live=kel_live)

    def lookup_card(self, target: str) -> VerifiedCard:
        """The verified card record of ``target`` (an ACE ID or ``@name@relay-host``). The
        identity's descriptor is fetched from a relay first and its KEL pinned, so the card
        verifies under a KEL a live descriptor confirmed, never one a relay chose. A descriptor
        failure (``unknown_peer`` included: no live descriptor) is the lookup's failure and pins
        nothing. ``kel_live`` is False only when the pin had moved past the served descriptor's KEL
        by another path.

        A handle resolves only to a record whose ``home`` is the queried relay and whose ``handle``
        is the queried one (``unknown_peer``). Bindings are permanent both ways: a later record of
        an identity naming a home seen before with another or no handle, and a handle resolving to
        another ACE ID than before, are ``invalid_authorization``."""
        if is_ace_id(target):
            self.agent(target, refresh=True)
            card = self._fetch_card(target)
            return self._check_card(card.bundle, kel_live=self.peers.kel_live(target))
        card, relay, handle = self._card_by_handle(target)
        self._handle_agent(target, card.ace_id, relay.base_url)
        kel_live = self.peers.kel_live(card.ace_id)
        return self._check_card(card.bundle, (relay.base_url, handle), kel_live=kel_live)

    def _check_card(
        self, bundle: dict, resolved: tuple[str, str] | None = None, *, kel_live: bool = True
    ) -> VerifiedCard:
        """Verify a fetched card record against the identity's KEL pin and its stored card pin: an
        older ``issuedAt``, or an equal one with other claims, is ``stale_descriptor``; a broken
        handle binding is ``invalid_authorization``. ``resolved``: the ``(home, handle)`` it was
        found through."""
        ace_id = bundle["card"]["aceId"]
        v = verify_card_bundle(
            bundle,
            self._now(),
            allow_loopback_relays=self.peers.allow_loopback_relays,
            pinned=self.peers.state(ace_id),
        )
        digest = sha256_hex(canonical_state_bytes(claims(v.record)))
        with self.store.lock("network-handles"):
            if resolved is None:
                self._advance_card_pin(v, digest)
            else:
                owner_key = _handle_owner_key(*resolved)
                owner = _load_pin(self.store, owner_key, _valid_owner_pin)
                if owner is not None and owner["aceId"] != ace_id:
                    raise ACEError(
                        "invalid_authorization",
                        "the handle resolved to another identity than before",
                    )
                self._advance_card_pin(v, digest)
                if owner is None:
                    home, handle = resolved
                    write_record(
                        self.store, owner_key, {"home": home, "handle": handle, "aceId": ace_id}
                    )
        return replace(v, kel_live=kel_live)

    def _advance_card_pin(self, v: VerifiedCard, digest: str) -> None:
        """Caller holds the ``network-handles`` lock."""
        key = _handle_pin_key(v.ace_id)
        pin = _load_pin(self.store, key, _valid_card_pin)
        handles = {} if pin is None else dict(pin["handles"])
        if pin is not None:
            if v.issued_at < pin["issuedAt"]:
                raise ACEError("stale_descriptor", "an older card record than one already verified")
            if v.issued_at == pin["issuedAt"]:
                if digest != pin["digest"]:
                    raise ACEError("stale_descriptor", "another card record with the same issuedAt")
                return
        if v.home in handles and handles[v.home] != v.handle:
            raise ACEError(
                "invalid_authorization",
                "the card record does not carry the handle this identity set",
            )
        if v.handle is not None:
            handles[v.home] = v.handle
        write_record(
            self.store, key, {"issuedAt": v.issued_at, "digest": digest, "handles": handles}
        )

    def _card_by_handle(self, target: object) -> tuple[VerifiedCard, RelayClient, str]:
        # A typed address: the leading @ is optional, ASCII case does not matter.
        m = (
            _HANDLE_RE.fullmatch(target.translate(_ASCII_LOWER))
            if isinstance(target, str)
            else None
        )
        if m is None:
            raise ACEError("invalid_argument", "use an ACE ID, @name@relay-host or an invite link")
        relay = self._relay_at(m[2])
        return relay.handle(m[1]), relay, m[1]

    def _relay_at(self, host: str) -> RelayClient:
        """The relay an address or invite link names by its host."""
        home = urlsplit(self.relay.base_url)
        return self._relay_for(self.relay.base_url if host == home.netloc else "https://" + host)

    def _fetch_card(self, ace_id: str) -> VerifiedCard:
        """The peer's card record from the first route that serves it: its cached descriptor's
        relays, then our relay."""
        cached = self.peers.cached(ace_id)
        urls = [] if cached is None else cached.relays
        if self.relay.base_url not in urls:
            urls.append(self.relay.base_url)
        return _first_served(urls, lambda url: self._relay_for(url).card(ace_id))

    def agent(self, ace_id: str, *, refresh: bool = False) -> VerifiedAgent:
        """The peer's current descriptor: the pinned one while unexpired and bound to our current
        pins (unless ``refresh``), else fetched from its relays and pinned. A failed refresh
        raises: a stale descriptor is never used."""
        if not is_ace_id(ace_id):
            raise ACEError("invalid_argument", "invalid ACE ID")
        current, cached, bound = self.peers.lookup_state(ace_id, self._now())
        if current is not None and not refresh:
            return current
        # A descriptor no longer bound to the subject's current pin (its KEL moved on) may name
        # relays chosen by a superseded, possibly compromised key: our relay is asked too, as
        # when nothing is cached.
        urls = [self.relay.base_url] if cached is None else cached.relays
        if cached is not None and not bound and self.relay.base_url not in urls:
            urls.append(self.relay.base_url)
        return self._fetch(ace_id, urls)

    def _handle_agent(self, target: str, ace_id: str, home: str) -> VerifiedAgent:
        """The descriptor of ``ace_id``, whose card record ``target`` resolved to at ``home``. Its
        absence is still ``unknown_peer``, saying the identity exists: a card record outlives the
        descriptor of an endpoint offline past its lifetime."""
        try:
            return self._fetch(ace_id, [home])
        except ACEError as e:
            if e.code != "unknown_peer":
                raise
            raise ACEError(
                "unknown_peer",
                f"{target} exists (card record at {home}) but serves no live descriptor: its"
                " endpoint has not been online since its descriptor expired; retry once it is",
                status=e.status,
                relay_code=e.relay_code,
            ) from e

    def _fetch(self, ace_id: str, urls: list[str]) -> VerifiedAgent:
        """Fetch and pin the peer's descriptor from the first of ``urls`` that serves it."""
        return _first_served(
            urls,
            lambda url: self.peers.adopt(
                self._relay_for(url).descriptor(ace_id), self._now(), live=True
            ),
        )

    def verify_delegation(self, value: object) -> dict:
        """A copy of the ``ace:delegation:1`` credential ``value`` once it verifies, live, under our
        pin of its issuer, whose descriptor is looked up and pinned unless a usable one is cached. A
        lookup or pin failure propagates as itself, never as "not delegated"."""
        now = self._now()
        issuer = check_credential(value, now)["issuer"]
        return verify_delegation_credential(value, self.agent(issuer).state, now)

    def _target(self, target: str | dict | VerifiedAgent) -> VerifiedAgent:
        if isinstance(target, (VerifiedAgent, dict)):
            return self.import_agent(target)
        return self.lookup(target)

    def create_invitation(
        self,
        peer: str | dict | VerifiedAgent,
        *,
        profile: str | None = None,
        name: str | None = None,
    ) -> dict:
        """Invite one peer (ACE ID, ``@handle@host``, or its PublishedAgent shared out of band)
        to contact us: import it, record it ``admitted`` (an explicit local decision; clears a
        block) and return ``{agent, permit}``: our PublishedAgent and a permit issued to the
        peer, which reaches us even while our contact is ``closed``. Share it privately: the
        permit is a bearer credential. ``name``: our own name for the peer."""
        _check_name(name)
        if profile is not None and self.profiles.get(profile) is None:
            raise ACEError("invalid_argument", f"{profile} is not installed")
        agent = self._target(peer)
        if agent.ace_id == self.identity.get_ace_id():
            raise ACEError("invalid_argument", "cannot invite this identity")
        permit = create_permit(self.identity, agent.ace_id, now=self._now())
        self._decide(agent.ace_id, "admitted", profile, name=name)
        invitation = {"agent": self.publish(), "permit": permit}
        self._note_issued(agent.ace_id, permit)
        return invitation

    def import_invitation(self, value: object) -> VerifiedAgent:
        """Import an invitation ``{agent, permit}`` addressed to us: verify and pin the agent and
        hold its permit (so ``connect`` reaches a ``closed`` inviter). Never admits the inviter."""
        agent, permit = verify_invitation(
            value,
            self.identity.get_ace_id(),
            now=self._now(),
            allow_loopback_relays=self.peers.allow_loopback_relays,
        )
        pinned = self.import_agent(agent)
        self._hold_permit(pinned.ace_id, permit)
        return pinned

    def create_invite_link(self, *, name: str | None = None) -> tuple[str, int]:
        """A one-time link for an agent whose ACE ID is not known, and when it expires: the first
        identity that connects with it within ``OFFLINE_WINDOW_SECONDS`` is admitted, as ``name``
        here when given. Until then our card record is ``contact: open``, and unless we are open
        anyway, strangers without a live code are dropped. The link is a bearer credential."""
        _check_name(name)
        home = urlsplit(self.relay.base_url)
        if home.path or home.netloc.startswith("["):
            raise ACEError(
                "invalid_argument",
                "an invite link names its relay by host: the home relay URL must have no path",
            )
        code, invite = new_invite_code(), Invite(self._now() + OFFLINE_WINDOW_SECONDS, name)
        self._save_invite(_invite_key(code), invite)
        try:
            self.publish()
        except ACEError:
            self.store.delete(_invite_key(code))
            raise
        link = InviteLink(self.identity.get_ace_id(), code, home.netloc)
        return str(link), invite.expires_at

    def revoke_invite_link(self, link: str) -> Invite | None:
        """Withdraw an invite link of ours; None when it is unknown or expired. A peer that had
        already used it (``redeemed_by``) stays admitted: ``block`` it if it should not be."""
        parsed = parse_invite_link(link)
        if parsed is None or parsed.ace_id != self.identity.get_ace_id():
            raise ACEError("invalid_argument", "not an invite link of this identity")
        key = _invite_key(parsed.code)
        with self.store.lock("network-invites"):
            invite = self._invite(key)
            self.store.delete(key)
        self._link_done()
        return None if invite is None or self._now() >= invite.expires_at else invite

    def _link_done(self) -> None:
        """Close the card record again unless another link is out. A relay that refuses it for now
        gets it at the next upkeep."""
        try:
            self.publish()
        except ACEError as exc:
            if exc.category == "local":
                raise

    def _invite(self, key: str) -> Invite | None:
        d = load_record(self.store, key)
        if d is None:
            return None
        invite = Invite(d.get("expiresAt"), d.get("name"), d.get("redeemedBy"), d.get("over"))
        if (
            wire_int(invite.expires_at) is None
            or not isinstance(invite.name, (str, type(None)))
            or not (invite.redeemed_by is None or is_ace_id(invite.redeemed_by))
            or not isinstance(invite.over, bool)
        ):
            raise ACEError("storage_failed", f"{key} is not a valid invite")
        return invite

    def _save_invite(self, key: str, i: Invite) -> None:
        record = {"expiresAt": i.expires_at, "name": i.name, "redeemedBy": i.redeemed_by}
        write_record(self.store, key, {**record, "over": i.over})

    def invites(self) -> list[Invite]:
        """The invite links that still await their peer, next to expire first. Expired ones are
        deleted on the way."""
        out = []
        for key in self.store.list("network/invites/"):
            invite = self._invite(key)
            if invite is None:
                continue
            if self._now() >= invite.expires_at:
                self.store.delete(key)
            elif not invite.over:
                out.append(invite)
        return sorted(out, key=lambda i: i.expires_at)

    def _redeem(self, code: str, ace_id: str) -> Invite | None:
        """Bind the invite of ``code`` to the first identity that presents it, and again only to
        that one while it awaits it. None when it is not live, or ``ace_id`` blocked."""
        key = _invite_key(code)
        with self.store.lock("network-invites"):
            invite = self._invite(key)
            if invite is None or invite.over or self._now() >= invite.expires_at:
                return None
            if self.peers.is_blocked(ace_id):
                return None
            if invite.redeemed_by is None:
                invite = replace(invite, redeemed_by=ace_id)
                self._save_invite(key, invite)
            return invite if invite.redeemed_by == ace_id else None

    def _end_invites(self, ace_id: str) -> None:
        """The invites ``ace_id`` redeemed admit nobody any more. Written before what ends them:
        interrupted in between, no link stays open for good."""
        with self.store.lock("network-invites"):
            for key in self.store.list("network/invites/"):
                invite = self._invite(key)
                if invite is not None and invite.redeemed_by == ace_id and not invite.over:
                    self._save_invite(key, replace(invite, over=True))

    def _note_issued(self, ace_id: str, permit: dict) -> None:
        """Record ``permit`` as the newest one ``ace_id`` holds from us, once the packet (or
        invitation) carrying it was sent."""
        self._end_invites(ace_id)
        self.peers.note_issued(ace_id, permit)

    def permit_from(self, ace_id: str) -> dict | None:
        """The permit ``ace_id`` issued to us, only while it verifies under its current pin: the
        one ``send`` requires and presents. Local only (None without a pin). It does not promise
        delivery: the peer's relay may still refuse."""
        return self.peers.presentable_permit(ace_id, self.identity.get_ace_id(), self._now())

    def _hold_permit(self, issuer: str, permit: object, when=None) -> None:
        self.peers.hold_permit(issuer, permit, self.identity.get_ace_id(), self._now(), when=when)

    def _post(
        self,
        packet: dict,
        agent: VerifiedAgent,
        permit: dict | None = None,
        home: str | None = None,
    ) -> None:
        """Post to the peer's relays in order until one queues it, with ``permit`` (default the
        newest one the peer issued us); to ``home`` alone when given. When none does, a transient
        failure is raised over a permanent one: a refusal by one relay says nothing about another
        that did not answer."""
        if permit is None:
            permit = self.permit_from(agent.ace_id)
        failures = []
        for url in [home] if home is not None else agent.relays:
            try:
                return self._relay_for(url).send(packet, permit)
            except ACEError as exc:
                failures.append(exc)
        raise next((e for e in failures if e.is_transient), failures[0])

    def _attempt(
        self, packet: dict, agent: VerifiedAgent, *, admission: Admission | None = None
    ) -> None:
        """The Outbox transport: every attempt carries the newest permit the peer issued us that
        is valid under its current pin (the ``admission`` proof, when the packet carries one),
        else ``not_permitted`` (retried on the schedule while a renewal or refresh arrives);
        never the stranger path. A fresh reply permit in ``admission`` counts as issued once the
        packet was sent."""
        permit = self.permit_from(agent.ace_id) if admission is None else admission.content["proof"]
        if permit is None:
            raise _no_valid_permit()
        try:
            self._post(packet, agent, permit)
        except ACEError as exc:
            # The relay's refusal (a block among others) reads exactly like a missing permit.
            if exc.code == "not_permitted":
                raise _no_valid_permit() from None
            raise
        if admission is not None and admission.fresh:
            try:
                self._note_issued(agent.ace_id, admission.content["permit"])
            except ACEError:
                pass  # not recorded: the next packet to the peer carries a fresh permit

    def _send_contact(
        self,
        agent: VerifiedAgent,
        body: dict,
        permit: dict | None = None,
        home: str | None = None,
    ) -> str:
        """A contact packet: one attempt, never queued. A permit it carries counts as issued
        only once the packet was sent (a failed send leaves the peer due for a fresh one)."""
        # The packet's timestamp, so the offered seed's window starts with the packet's.
        t = tail_time(self.identity.get_kel(), self._now())
        plaintext = encode_content(
            CONTACT_TYPE,
            CORE.messages[CONTACT_TYPE].digest,
            body,
            prekey=self.vault.offer(agent.ace_id, t).public_key,
        )
        # To the published prekey, never a held peer prekey: a contact is never retried.
        packet = create_packet(self.identity, agent.ace_id, agent.prekey, plaintext, timestamp=t)
        self._post(packet, agent, permit, home)
        if "permit" in body:
            self._note_issued(agent.ace_id, body["permit"])
        return packet["messageId"]

    def _contact(self, kind: str, profile: str, note: str = "", to: str | None = None) -> dict:
        """A contact body carrying our descriptor and, for ``to``, a fresh permit."""
        body = {"kind": kind, "profile": profile, "note": note, "source": self._source()}
        if to is not None:
            body["permit"] = create_permit(self.identity, to, now=self._now())
        return body

    def send(self, to: str, type_: str, body: dict, *, thread_id: str | None = None) -> str:
        """Queue a message and attempt it now; returns the messageId. The peer must have issued us
        a permit valid under its current pin and not be blocked here, else ``not_permitted`` and
        nothing is stored. Delivery is confirmed only by the receipt (``outbox.get(id).status``,
        ``on_receipt``)."""
        if self.peers.is_blocked(to):
            raise _blocked_peer()  # its receipt would be dropped: the message could never settle
        if self.permit_from(to) is None:
            raise _no_valid_permit()
        mid = self.outbox.enqueue(to, type_, body, thread_id=thread_id)
        self.outbox.deliver(mid, self._attempt, self._resolve)
        return mid

    def flush(self) -> list[Attempt]:
        """Attempt every due Outbox entry."""
        return self.outbox.flush(self._attempt, self._resolve)

    def attempt(self, message_id: str) -> OutboxEntry | None:
        """One attempt of ``message_id`` now, due or not: ``None`` for an unknown message, a final
        entry as is, a pending one after the attempt."""
        if not is_message_id(message_id) or self.outbox.get(message_id) is None:
            return None
        self.outbox.deliver(message_id, self._attempt, self._resolve, force=True)
        return self.outbox.get(message_id)

    def _admission(self, to: str, now: int) -> Admission | None:
        """What a retry to a peer we hold as ``admitted`` carries, so a peer that lost its
        admission table recovers us without any lookup: ``proof``, the permit the attempt presents
        to the relay; ``permit``, the newest one we issued the peer, or a fresh one when renewal is
        due; and our current PublishedAgent. None when any is missing: the attempt goes without."""
        if self.peers.status(to) != "admitted":
            return None
        proof, source = self.permit_from(to), self._own_source(now)
        if proof is None or source is None:
            return None
        permit = self.peers.reply_permit(to, check_usable(self.identity, now), now)
        fresh = permit is None
        if fresh:
            permit = create_permit(self.identity, to, now=now)
        return Admission({"proof": proof, "permit": permit, "source": source}, fresh)

    def _own_source(self, now: int) -> dict | None:
        """Our last published PublishedAgent while unexpired at ``now`` (upkeep keeps it fresh),
        else None. A corrupt record is ``storage_failed``."""
        rec = load_record(self.store, _SELF_KEY)
        src = None if rec is None else rec.get("doc")
        return copy.deepcopy(src) if src and src["descriptor"]["expiresAt"] > now else None

    def _known(self, ace_id: str) -> None:
        """A cached descriptor (even expired or stale: attempts refresh it) suffices; otherwise
        one must resolve now."""
        if self.peers.cached(ace_id) is None:
            self.agent(ace_id)

    def _resolve(self, ace_id: str, refresh: bool = False) -> VerifiedAgent:
        return self.agent(ace_id, refresh=refresh)

    def _decide(
        self,
        ace_id: str,
        status: str | None,
        profile: str | None = None,
        *,
        name: str | None = None,
        lift: bool = False,
    ) -> None:
        """Apply a local admission decision; the local state is what enforces it. Setting or
        lifting a block allocates the next relay revision (``max(previous + 1, now)``, so a decision
        made after the block records were lost still outranks every earlier one) in the same step
        under the ``network-blocks`` lock, and keeps it as ``unsynced`` until the home relay
        registers it. A block also discards the peer's held request and invites in that step.
        ``lift`` changes the status only of a blocked peer, but always tells the relay: a block
        outlives the loss of its local record there."""
        key = _block_key(ace_id)
        with self.store.lock("network-blocks"):
            was_blocked = self.peers.is_blocked(ace_id)
            blocked = status == "blocked"
            if blocked:
                self._end_invites(ace_id)
            tell = blocked or was_blocked or lift
            if tell:  # before the status: after a crash in between, upkeep still tells the relay
                rec = load_record(self.store, key)
                revision = max(0 if rec is None else rec["revision"] + 1, self._now())
                record = {"peer": ace_id, "blocked": blocked, "revision": revision}
                write_record(self.store, key, {**record, "unsynced": revision})
            if was_blocked or not lift:
                self.peers.set_status(ace_id, status, profile, name=name)
            if blocked:
                self.store.delete(_incoming_key(ace_id))
        if tell:
            self._sync_block(ace_id, blocked, revision)

    def _sync_block(self, ace_id: str, blocked: bool, revision: int) -> None:
        """Register a block decision at the home relay with its allocated ``revision``.
        Confirmed, or refused ``stale_revision`` (the relay holds a later decision), it is
        settled; any other failure leaves it for ``maintain``."""
        try:
            self.relay.set_block(self.identity, ace_id, blocked, revision)
        except ACEError as exc:
            if exc.relay_code != "stale_revision":
                return
        key = _block_key(ace_id)
        with self.store.lock("network-blocks"):
            cur = load_record(self.store, key)
            if cur is not None and cur["unsynced"] == revision:
                write_record(self.store, key, {**cur, "unsynced": None})

    def _unsync_blocks(self) -> None:
        """Have upkeep register every block again: a relay that does not know us holds none."""
        with self.store.lock("network-blocks"):
            for key in self.store.list("network/blocks/"):
                rec = load_record(self.store, key)
                if rec is not None and rec["blocked"]:
                    write_record(self.store, key, {**rec, "unsynced": rec["revision"]})

    def _resync_blocks(self) -> None:
        for key in self.store.list("network/blocks/"):
            rec = load_record(self.store, key)
            if rec is not None and rec["unsynced"] is not None:
                self._sync_block(rec["peer"], rec["blocked"], rec["unsynced"])

    def connect(
        self,
        target: str | dict | VerifiedAgent,
        *,
        profile: str,
        note: str = "",
        name: str | None = None,
    ) -> str:
        """Send a contact request for ``profile`` to an ACE ID, ``@name@relay-host``, an invite link
        or a PublishedAgent; the peer becomes ``pending`` (a local decision), as ``name`` here.
        Without a permit it issued us, the target's card record must be ``contact: open`` (no
        record is ``closed``) and, unless we admitted the peer, our own log short enough for a
        stranger's request (``limit_exceeded``); our own ``contact`` does not matter. A blocked
        peer is ``not_permitted``: only ``unblock`` (or an invitation) lifts a block."""
        _check_name(name)
        if isinstance(target, (VerifiedAgent, dict)):
            agent, card = self.import_agent(target), None
        else:
            agent, card = self._resolve_target(target)
            link = parse_invite_link(target)
            if link is not None:
                note = invite_note(link.code, note)
        ace_id = agent.ace_id
        asked = self.peers.get(ace_id)
        if asked is not None and asked.invited is not None and invite_code_of(note) is None:
            # A code this peer has not answered yet is presented again: without it the request would
            # not get in, nor be repeated.
            note = invite_note(invite_code_of(asked.invited["note"]), note)
        if ace_id == self.identity.get_ace_id():
            raise ACEError("invalid_argument", "cannot connect to this identity")
        if len(note.encode("utf-8", "surrogatepass")) > MAX_NOTE_BYTES:
            raise ACEError(
                "invalid_argument",
                f"the note is too long: at most {MAX_NOTE_BYTES} bytes, 30 fewer with a link",
            )
        installed = self.profiles.get(profile)
        if installed is None or installed.descriptor() not in agent.profiles:
            raise ACEError("invalid_argument", "no common profile with an equal digest")
        if self.peers.is_blocked(ace_id):
            raise _blocked_peer()
        home = self._request_home(ace_id, note, card)
        # Before the peer is recorded: a relay that refuses to publish us leaves no request that was
        # never sent.
        self._source()
        # Resolution/card lookup may have raced a block in another client sharing the store.
        # Every network-driven admission mutation uses the same lock as block/unblock.
        with self.store.lock("network-blocks"):
            status = self.peers.status(ace_id)
            if status == "blocked":
                raise _blocked_peer()
            coded = invite_code_of(note) is not None
            sent = {"note": note, "sentAt": self._now()} if coded else None
            held = "admitted" if status == "admitted" else "pending"
            self.peers.set_status(ace_id, held, profile, name=name, invited=sent)
        return self._send_request(agent, profile, note, home)

    def _request_home(self, ace_id: str, note: str, card: VerifiedCard | None = None) -> str | None:
        """Where a contact request to ``ace_id`` goes without a permit: the ``home`` of its card
        record, which must be ``open``; None with a permit."""
        if self.permit_from(ace_id) is not None:
            return None
        events = len(self.identity.get_kel())
        # A stranger's longer log is dropped without a word; a peer that admitted us takes any.
        if events > MAX_STRANGER_KEL_EVENTS and self.peers.status(ace_id) != "admitted":
            raise ACEError(
                "limit_exceeded",
                f"our log has {events} events and a stranger's request may carry "
                f"{MAX_STRANGER_KEL_EVENTS}: ask the peer for an invitation",
            )
        return self._open_home(ace_id, card, note)

    def _send_request(self, agent: VerifiedAgent, profile: str, note: str, home: str | None) -> str:
        try:
            body = self._contact("request", profile, note, agent.ace_id)
            return self._send_contact(agent, body, home=home)
        except ACEError as exc:
            # The relay's refusal (a block among others) reads exactly like a closed peer's.
            if exc.code == "not_permitted":
                raise _request_refused(note) from None
            raise

    def _repeat_invited(self) -> None:
        """A relay drops a request sent without a permit after ``CONTACT_REQUEST_TTL_SECONDS``. One
        that presents an invite code was asked for, so it is sent again until it is answered: the
        inviter may have been offline that long."""

        def repeat(rec: PeerRecord) -> None:
            # Dated before it is sent, so that no other process sends it too; an answer that came
            # meanwhile stands.
            due = self.peers.repeat_invited(rec.ace_id, CONTACT_REQUEST_TTL_SECONDS)
            if due is None:
                return
            note = due.invited["note"]
            try:
                home = self._request_home(rec.ace_id, note)
                self._send_request(self.agent(rec.ace_id), due.profile, note, home)
            except ACEError as exc:
                # Failed for now (a computer that just woke up has no network yet): due again at the
                # next upkeep, not in a day.
                if exc.is_transient:
                    self.peers.unsent_invited(due, rec.invited["sentAt"])
                raise

        _for_all([r for r in self.peers.list() if r.invited is not None], repeat)

    def _open_home(self, ace_id: str, card: VerifiedCard | None = None, note: str = "") -> str:
        card = card if card is not None else self._card_or_none(ace_id)
        if card is None or card.contact != "open":
            raise _request_refused(note)
        return card.home

    def _card_or_none(self, ace_id: str) -> VerifiedCard | None:
        """None when the peer has no card record: it is then closed and unlisted."""
        try:
            return self.lookup_card(ace_id)
        except ACEError as exc:
            if exc.code == "unknown_peer":
                return None
            raise

    def _held_requests(self) -> list[tuple[str, dict]]:
        """The held requests ``(key, record)`` that still need an answer, oldest first. Expired
        ones are deleted, and those of an admitted peer that has a permit from us: it has its
        answer, however it got it (accept, upkeep, an invitation, our own request)."""
        now, out = self._now(), []
        for key in self.store.list("network/incoming/"):
            d = load_record(self.store, key)
            if d is None:
                continue
            sender = d["message"]["from"]
            if now >= d["receivedAt"] + CONTACT_REQUEST_TTL_SECONDS or (
                self.peers.status(sender) == "admitted" and self.peers.issued(sender) is not None
            ):
                self.store.delete(key)
                continue
            out.append((key, d))
        out.sort(key=lambda kd: (kd[1]["receivedAt"], kd[0]))
        return out

    @staticmethod
    def _request_of(d: dict) -> ContactRequest:
        m = d["message"]
        b = m["body"]
        return ContactRequest(
            m["from"],
            m["messageId"],
            b["profile"],
            b["note"],
            b["source"],
            b["permit"],
            d["receivedAt"],
        )

    def requests(self) -> list[ContactRequest]:
        """The contact requests that wait for the owner's decision, oldest first: at most
        ``MAX_PENDING_CONTACT_REQUESTS``, one per sender, each expiring
        ``CONTACT_REQUEST_TTL_SECONDS`` after receipt. One that a local decision covers
        (``accept_profiles``, an admission, our own request) is accepted on arrival."""
        return [self._request_of(d) for _, d in self._held_requests()]

    def _request(self, ace_id: str) -> ContactRequest:
        key = _incoming_key(ace_id)
        d = next((d for k, d in self._held_requests() if k == key), None)
        if d is None:
            raise ACEError("invalid_argument", "no pending contact request from this peer")
        return self._request_of(d)

    def accept(self, ace_id: str, *, name: str | None = None) -> None:
        """Explicitly accept a pending request: pin, keep its permit, admit (as ``name`` here),
        reply ``accepted``. The request stays held until the peer got our permit, so a failed
        accept can be repeated. A blocked peer is ``not_permitted``, also when blocked meanwhile:
        accept never clears a block."""
        _check_name(name)
        req = self._request(ace_id)
        self._answer(self._admit(req, name), req.profile)

    def _admit(self, req: ContactRequest, name: str | None = None) -> VerifiedAgent:
        ace_id = req.from_id
        if self.peers.is_blocked(ace_id):
            raise _blocked_peer()
        if req.source["descriptor"]["expiresAt"] > self._now():
            agent = self.import_agent(req.source)
        else:
            agent = self._refresh_source(ace_id, req.source)
        with self.store.lock("network-blocks"):
            if self.peers.is_blocked(ace_id):
                raise _blocked_peer()
            self._hold_permit(ace_id, req.permit)
            # The peer may have lost an earlier permit of ours: until the reply carries a new one,
            # upkeep must see it as due.
            self.peers.note_issued(ace_id, None)
            self.peers.set_status(ace_id, "admitted", req.profile, name=name)
        return agent

    def _answer(self, agent: VerifiedAgent, profile: str) -> None:
        self._send_contact(agent, self._contact("accepted", profile, to=agent.ace_id))

    def _refresh_source(self, ace_id: str, source: dict) -> VerifiedAgent:
        """A held request can outlive its source descriptor: pin the source's KEL and refresh the
        descriptor, from the source's routes while the source is bound to the pin, else by a normal
        lookup."""
        # A fork (kel_conflict) fails the accept; a lookup must not pass over it.
        state, _ = self.peers.pin(source["kel"], self._now())
        relays = list(source["descriptor"]["relays"])
        # Bound: the source's KEL ends at the pin, which did not move past it.
        bound = state.ace_id == ace_id and state.last_hash == sha256_hex(
            event_bytes(source["kel"][-1])
        )
        return self._fetch(ace_id, relays) if bound else self.agent(ace_id, refresh=True)

    def reject(self, ace_id: str, note: str = "") -> None:
        """Decline a pending request (a ``rejected`` reply, best effort). An ``accept`` whose reply
        was not sent is undone: without a permit from us, nothing else admitted the peer. The
        invites it redeemed are over."""
        req = self._request(ace_id)
        with self.store.lock("network-blocks"):
            self._end_invites(ace_id)
            self.store.delete(_incoming_key(ace_id))
            if self.peers.status(ace_id) == "admitted" and self.peers.issued(ace_id) is None:
                self.peers.set_status(ace_id, None)
        try:
            now = self._now()
            agent = verify_published_agent(
                req.source,
                now=now,
                allow_loopback_relays=self.peers.allow_loopback_relays,
                pinned=self.peers.state(ace_id),
            )
            permit = verify_permit(req.permit, agent.state, self.identity.get_ace_id(), now=now)
            self._send_contact(agent, self._contact("rejected", req.profile, note), permit)
        except ACEError:
            pass

    def block(self, ace_id: str) -> None:
        """Block locally (in force at once, surviving restart), drop its held request and the peer
        prekey held for it, and register the block at the home relay; a relay failure is retried by
        ``maintain``."""
        if ace_id == self.identity.get_ace_id():
            raise ACEError("invalid_argument", "cannot block this identity")
        self._decide(ace_id, "blocked")
        self.vault.drop_held(ace_id)

    def unblock(self, ace_id: str) -> None:
        """Remove a block. The peer is a stranger until it presents a permit it still holds from
        us, which re-admits it, or contact is established again."""
        self._decide(ace_id, None, lift=True)

    def set_wake(self, gateway: str, token: str) -> None:
        """Ask the home relay to wake ``gateway`` with ``token`` when entries are queued for us. A
        hint only: delivery still comes from ``pull`` / ``follow``."""
        self.relay.set_wake(self.identity, gateway, token)

    def clear_wake(self) -> None:
        """Remove the home relay's wake registration."""
        self.relay.clear_wake(self.identity)

    def _on_message(self, m: PrivateMessage) -> None:
        if m.type == CONTACT_TYPE:
            try:
                self._on_contact(m)
            except ACEError as exc:
                if exc.is_transient:
                    raise
                raise _Drop(exc) from None  # a contact is never answered with a receipt
        if self._user_on_message is not None:
            self._user_on_message(m)

    def _asked(self, ace_id: str, profile: str) -> bool:
        """Whether our own unexpired request to the peer is for ``profile``."""
        return self.peers.status(ace_id) == "pending" and self.peers.get(ace_id).profile == profile

    def _on_contact(self, m: PrivateMessage) -> None:
        kind, sender, profile = m.body["kind"], m.from_id, m.body["profile"]
        if kind == "request":
            record = {"message": m.to_dict(), "receivedAt": self._now()}
            # Accepted when a local decision covers it, else held for the owner's.
            code = invite_code_of(m.body["note"])
            invite = None if code is None else self._redeem(code, sender)
            if invite is None and self.contact != "open" and self.peers.status(sender) is None:
                # While only an invite link holds the door open, a stranger without a live code
                # meets a closed identity: no accept rule, no pending slot, no word to the host.
                raise ACEError("not_permitted", "sender is not invited")
            if (
                invite is not None
                or profile in self.accept_profiles
                or self.peers.status(sender) == "admitted"
                or self._asked(sender, profile)
            ):
                # A link gives a name to a peer that has none; one we know keeps its own.
                known = self.peers.get(sender)
                named = invite is not None and (known is None or known.name is None)
                agent = self._admit(self._request_of(record), invite.name if named else None)
                try:
                    self._answer(agent, profile)
                except ACEError:
                    # Not repeated: it goes to relays the requester chose, and every later packet
                    # would wait behind it. Upkeep sends the peer our permit.
                    pass
                if invite is not None:
                    self._link_done()
                return
            # One slot per sender (replaced), TTL, and the oldest evicted when full.
            key = _incoming_key(sender)
            with self.store.lock("network-blocks"):
                if self.peers.is_blocked(sender):
                    return
                with self.store.lock("network-incoming"):
                    held = [k for k, _ in self._held_requests() if k != key]
                    while len(held) >= MAX_PENDING_CONTACT_REQUESTS:
                        self.store.delete(held.pop(0))
                    write_record(self.store, key, record)
            return
        if self.peers.status(sender) == "admitted":
            self.peers.answered(sender)  # one we asked again, with an invite code
        refresh = kind == "accepted" and self.peers.status(sender) == "admitted"
        if not refresh and not self._asked(sender, profile):
            return  # replies count only for our own unexpired pending request
        if kind == "accepted":
            self.import_agent(m.body["source"])
        with self.store.lock("network-blocks"):
            # The source verification above may overlap a local block or a different pending
            # request. Re-read under the decision lock before retaining permits or changing state.
            refresh = kind == "accepted" and self.peers.status(sender) == "admitted"
            if not refresh and not self._asked(sender, profile):
                return
            if kind != "accepted":
                self.peers.set_status(sender, None)
                return
            self._hold_permit(sender, m.body["permit"])
            if not refresh:
                self.peers.set_status(sender, "admitted", profile)

    def _reply(self, reply: Reply) -> None:
        self._post(reply.packet, self.agent(reply.to))
        if reply.permit is not None:
            self._note_issued(reply.to, reply.permit)

    def _inbox(self) -> Inbox:
        if self.inbox is None:
            raise ACEError("invalid_argument", "this client was opened without the receive role")
        return self.inbox

    def pull(self, *, limit: int = MAX_INBOX_PAGE) -> list[ReceiveOutcome]:
        """Fetch one inbox page: process entries in stream order, send each receipt, then ack
        once through the last entry with a final disposition. Stops at the first entry without
        one (it stays on the relay)."""
        inbox = self._inbox()
        outcomes: list[ReceiveOutcome] = []
        try:
            page = self.relay.inbox(self.identity, limit=limit)
        except ACEError as exc:
            self._reregister(exc)
            page = self.relay.inbox(self.identity, limit=limit)
        through = None
        try:
            for entry in page.entries:
                out = inbox.receive(entry.packet, send_receipt=self._reply)
                outcomes.append(out)
                if not out.ack:
                    break
                through = entry.stream_id
        finally:
            if through is not None:
                self.relay.ack(self.identity, through)
        return outcomes

    def follow(self, *, stop: threading.Event | None = None) -> Iterator[ReceiveOutcome]:
        """Follow the home relay's listen stream: each entry is processed, its receipt sent and
        the entry acknowledged before its outcome is yielded. Ends at an entry without a final
        disposition (pull again later), when ``stop`` is set, or with ``relay_unavailable``."""
        inbox = self._inbox()
        for entry in self._listen(stop):
            out = inbox.receive(entry.packet, send_receipt=self._reply)
            if not out.ack:
                yield out
                return
            self.relay.ack(self.identity, entry.stream_id)
            yield out

    def _listen(self, stop: threading.Event | None) -> Iterator[RelayEntry]:
        try:
            yield from self.relay.listen(self.identity, stop=stop)
        except ACEError as exc:
            self._reregister(exc)
            yield from self.relay.listen(self.identity, stop=stop)

    def _reregister(self, exc: ACEError) -> None:
        """Publish everything again when ``exc`` says that the home relay lost our registration or
        holds an older log; any other failure is raised."""
        if exc.code != "not_registered" and exc.relay_code != "future_seq":
            raise exc
        self.publish(force=True)

    def _refresh_permits(self) -> list[str]:
        """After a signing-key change, re-send a contact request carrying a fresh permit to every
        admitted peer whose newest permit from us predates the current delegation; the peer accepts
        it automatically. Best effort per peer: a failed send is retried at the next upkeep. Returns
        the peers sent to."""
        now, sent = self._now(), []
        own = check_usable(self.identity, now)
        for rec in self.peers.list():
            issued = rec.issued_permit
            if self.peers.status(rec.ace_id) != "admitted" or (
                issued is not None and is_current(issued, own, now)
            ):
                continue
            try:
                agent = self.agent(rec.ace_id)
                # A profile both sides still list: the recorded one, else the first shared one.
                shared = [p["id"] for p in agent.profiles if self.profiles.supports(p)]
                if not shared:
                    continue
                profile = rec.profile if rec.profile in shared else shared[0]
                home = None if self.permit_from(rec.ace_id) else self._open_home(rec.ace_id)
                body = self._contact("request", profile, to=rec.ace_id)
                self._send_contact(agent, body, home=home)
                sent.append(rec.ace_id)
            except ACEError:
                continue
        return sent

    def maintain(self) -> None:
        """Periodic upkeep: publish (renewing descriptor and prekey, registering when needed),
        push fresh permits after a signing-key change, repeat an invited contact request the relay
        no longer holds, re-register blocks whose relay call failed, retry due Outbox entries and
        prune settled ones. Every step runs even when an earlier one fails (an unreachable home
        relay must not stop Outbox retries to peers' relays); the first failure is raised at the
        end."""
        steps = (
            self.publish,
            self._source,  # again on its own: a refused card record must not keep it from renewal
            self._refresh_permits,
            self._repeat_invited,
            self._resync_blocks,
            self.flush,
            self.outbox.prune,
        )
        _for_all(steps, lambda step: step())
