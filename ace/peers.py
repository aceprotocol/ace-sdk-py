"""Local knowledge about peers: one record per peer, under lock ``peers``."""

from __future__ import annotations

import copy
import dataclasses
import warnings
from dataclasses import dataclass
from typing import Any, Callable

from ._encoding import (
    canonical_state_bytes,
    from_base64,
    is_ace_id,
    sha256_hex,
    unix_now,
    wire_int,
)
from .descriptor import VerifiedAgent, verify_published_agent
from .errors import ACEError
from .kel import KelState, event_bytes, is_usable, reconcile_kel, tail_time, verify_kel
from .limits import OFFLINE_WINDOW_SECONDS, PERMIT_RENEWAL_SECONDS
from .permit import is_current, verify_permit
from .prekeys import Prekey, check_prekey
from .store import ACEStore, load_record, write_record

_CACHE = 256


def _key(ace_id: str) -> str:
    return f"peers/{sha256_hex(ace_id)}.json"


@dataclass(frozen=True)
class PeerRecord:
    ace_id: str
    kel: list | None
    agent: dict | None
    status: str | None  # None (stranger), "pending", "admitted", "blocked"
    held_permit: dict | None
    issued_permit: dict | None  # the newest permit we sent the peer
    profile: str | None
    updated_at: int | None = None  # when ``status`` was last set (a pending entry's TTL)
    # Whether a live descriptor served by a relay vouched for the pinned KEL: False once anything
    # else (a card bundle's KEL, an imported or contact source, which a holder of a superseded key
    # can sign) pinned or advanced it, until a relay's descriptor confirms it.
    kel_live: bool = True
    # Our own name for the peer: never sent, and nothing the peer says changes it.
    name: str | None = None
    # Until the peer answers it: the ``note`` of our request that presents an invite code, and when
    # it was last sent (``sentAt``).
    invited: dict | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "aceId": self.ace_id,
            "kel": self.kel,
            "agent": self.agent,
            "status": self.status,
            "heldPermit": self.held_permit,
            "issuedPermit": self.issued_permit,
            "profile": self.profile,
            "updatedAt": self.updated_at,
            "kelLive": self.kel_live,
            "name": self.name,
            "invited": self.invited,
        }


def _record(d: dict, key: str) -> PeerRecord:
    try:
        r = PeerRecord(
            d["aceId"],
            d["kel"],
            d["agent"],
            d["status"],
            d["heldPermit"],
            d["issuedPermit"],
            d["profile"],
            d["updatedAt"],
            d["kelLive"],
            d.get("name"),
            d.get("invited"),
        )
        if (
            not is_ace_id(r.ace_id)
            or key != _key(r.ace_id)
            or r.status not in (None, "pending", "admitted", "blocked")
            or (r.kel is not None and not isinstance(r.kel, list))
            or (r.agent is not None and not isinstance(r.agent, dict))
            or (r.profile is not None and not isinstance(r.profile, str))
            or (r.updated_at is not None and wire_int(r.updated_at) is None)
            or type(r.kel_live) is not bool
            or (r.name is not None and not isinstance(r.name, str))
            or (
                r.invited is not None
                and (
                    not isinstance(r.invited, dict)
                    or not isinstance(r.invited.get("note"), str)
                    or wire_int(r.invited.get("sentAt")) is None
                )
            )
            or (
                r.held_permit is not None
                and (
                    not isinstance(r.held_permit, dict)
                    or r.held_permit.get("issuer") != r.ace_id
                    or wire_int(r.held_permit.get("issuedAt")) is None
                    or wire_int(r.held_permit.get("expiresAt")) is None
                )
            )
            or (
                r.issued_permit is not None
                and (
                    not isinstance(r.issued_permit, dict)
                    or r.issued_permit.get("subject") != r.ace_id
                    or wire_int(r.issued_permit.get("issuedAt")) is None
                    or wire_int(r.issued_permit.get("expiresAt")) is None
                    or not isinstance(r.issued_permit.get("signature"), dict)
                    or wire_int(r.issued_permit["signature"].get("seq")) is None
                )
            )
        ):
            raise ValueError("fields")
    except (KeyError, TypeError, ValueError) as exc:
        raise ACEError("storage_failed", f"{key}: invalid peer record ({exc})") from None
    return r


class PeerStore:
    """Pinned KELs, cached descriptors, admission states (``pending``, ``admitted``, ``blocked``;
    absent: a stranger) and the permits exchanged with each peer. Performs no network I/O."""

    def __init__(
        self,
        store: ACEStore,
        *,
        clock: Callable[[], int] | None = None,
        allow_loopback_relays: bool = False,
    ) -> None:
        self._store = store
        self.allow_loopback_relays = allow_loopback_relays
        self._clock = clock
        self._states: dict[bytes, KelState] = {}

    def now(self) -> int:
        """The current Unix time by this store's clock."""
        return unix_now(self._clock)

    def get(self, ace_id: str) -> PeerRecord | None:
        if not is_ace_id(ace_id):
            raise ACEError("invalid_argument", "ace_id must be an ACE ID")
        d = load_record(self._store, _key(ace_id))
        return None if d is None else _record(d, _key(ace_id))

    def _update(self, ace_id: str, **changes: Any) -> PeerRecord:
        """Caller holds the ``peers`` lock."""
        old = self.get(ace_id) or PeerRecord(ace_id, None, None, None, None, None, None)
        new = dataclasses.replace(old, **changes)
        write_record(self._store, _key(ace_id), new.to_dict())
        return new

    def list(self) -> list[PeerRecord]:
        out = []
        for key in self._store.list("peers/"):
            d = load_record(self._store, key)
            if d is not None:
                out.append(_record(d, key))
        return out

    def state(self, ace_id: str) -> KelState | None:
        """The pinned log state (verified at the time of its last event)."""
        rec = self.get(ace_id)
        if rec is None or rec.kel is None:
            return None
        state = self._verify(rec.kel)
        if state.ace_id != ace_id:
            raise ACEError("storage_failed", "pinned kel names another identity")
        return state

    def _verify(self, kel: list) -> KelState:
        raw = canonical_state_bytes(kel)
        cached = self._states.get(raw)
        if cached is None:
            try:
                cached = verify_kel(kel, tail_time(kel, 0))
            except ACEError as exc:
                raise ACEError("storage_failed", f"pinned kel is invalid: {exc.message}") from None
            if len(self._states) >= _CACHE:
                self._states.clear()
            self._states[raw] = cached
        return cached

    def pin(self, kel: list, now: int | None = None) -> tuple[KelState, str]:
        """Adopt or extend the pinned log (fork rules); ``kel_conflict`` on a fork. A KEL alone
        vouches for no live descriptor: a pin it moves is not ``kel_live``."""
        t = self.now() if now is None else now
        with self._store.lock("peers"):
            cand = verify_kel(kel, t)
            pinned = self.state(cand.ace_id)
            state, outcome = reconcile_kel(pinned, cand)
            if outcome != "unchanged":
                self._update(state.ace_id, kel=list(state.events), kel_live=False)
            return state, outcome

    def kel_live(self, ace_id: str) -> bool:
        """Whether a live descriptor vouched for the pinned KEL (``PeerRecord.kel_live``)."""
        rec = self.get(ace_id)
        return rec is not None and rec.kel is not None and rec.kel_live

    def adopt(
        self,
        agent: VerifiedAgent | dict,
        now: int | None = None,
        *,
        live: bool = False,
        checked: bool = False,
    ) -> VerifiedAgent:
        """Pin the agent's KEL (fork rules) and its descriptor, which must verify under the KEL
        state that ends up pinned (signed by a superseded delegation: ``stale_peer_binding``). It
        replaces the cached one only when its ``issuedAt`` is newer (or equal with identical
        claims); an older one is ignored and the cached agent returned. Once the subject's KEL
        moved on since the cached one was verified, it is replaced unconditionally: a descriptor
        signed by a superseded key must not outlive the key change.

        ``live``: a relay served it (``kel_live`` when the pin is its own KEL); otherwise a pin it
        moves is not ``kel_live``. ``checked``: the caller verified ``agent`` (a VerifiedAgent)
        under our pins at ``now``; it is not verified again while the pin has not moved past its
        KEL."""
        t = self.now() if now is None else now
        source = agent.source if isinstance(agent, VerifiedAgent) else agent
        with self._store.lock("peers"):
            ace_id = (
                source["descriptor"]["aceId"]
                if isinstance(source, dict)
                and isinstance(source.get("descriptor"), dict)
                and is_ace_id(source["descriptor"].get("aceId"))
                else None
            )
            rec = None if ace_id is None else self.get(ace_id)
            pinned = None if rec is None or rec.kel is None else self._verify(rec.kel)
            if (
                checked
                and isinstance(agent, VerifiedAgent)
                and reconcile_kel(pinned, agent.state)[0].last_hash == agent.state.last_hash
            ):
                verified = agent
            else:
                verified = verify_published_agent(
                    source,
                    now=t,
                    allow_loopback_relays=self.allow_loopback_relays,
                    pinned=pinned,
                )
            state = verified.state
            kel = list(state.events)
            # A relay's descriptor vouches only for its own KEL, not for a pin that has moved past
            # it; an unchanged pin keeps its flag.
            own = state.last_hash == sha256_hex(event_bytes(source["kel"][-1]))
            unchanged = pinned is not None and pinned.last_hash == state.last_hash
            kel_live = (live and own) or (unchanged and rec.kel_live)
            old = None if rec is None else rec.agent
            if (
                old is not None
                and self._verify(old["kel"]).last_hash == state.last_hash
                and (
                    old["descriptor"]["issuedAt"] > verified.issued_at
                    or (
                        old["descriptor"]["issuedAt"] == verified.issued_at
                        and old["descriptor"] != verified.descriptor
                    )
                )
            ):
                self._update(verified.ace_id, kel=kel, kel_live=kel_live)
                kept = self.current(verified.ace_id, t)
                if kept is None:
                    # An older revision never stands in for the newer cached one,
                    # and a stale one is never returned.
                    raise ACEError(
                        "stale_peer_binding",
                        "an older descriptor revision cannot replace the cached one",
                    )
                return kept
            stored = {"kel": kel, "descriptor": copy.deepcopy(verified.descriptor)}
            self._update(verified.ace_id, kel=kel, agent=stored, kel_live=kel_live)
        return VerifiedAgent(verified.ace_id, state, stored, verified.prekey)

    def cached(self, ace_id: str) -> VerifiedAgent | None:
        """The cached descriptor as stored, even expired or stale: use only its ``relays``
        (where to refresh it); ``agent`` is the descriptor to encrypt to or expose.

        Only its KEL is verified again. ``adopt`` verified the descriptor at a time that is not
        kept, and some of its rules depend on that time: judged at any other, a descriptor its
        signer dated for the purpose would fail here for good, and with it every refresh."""
        rec = self.get(ace_id)
        if rec is None or rec.agent is None:
            return None
        try:
            state = self._verify(rec.agent["kel"])
            prekey = rec.agent["descriptor"]["prekey"]
            key = check_prekey(Prekey(prekey["id"], from_base64(prekey["publicKey"])))
            return VerifiedAgent(ace_id, state, rec.agent, key)
        except (ACEError, KeyError, TypeError) as exc:
            raise ACEError("storage_failed", f"cached descriptor is invalid: {exc}") from None

    def binding(self, ace_id: str) -> tuple[VerifiedAgent | None, bool]:
        """``cached(ace_id)`` and whether it was verified under our current pin of the
        subject's KEL (its relays may then be trusted with the subject's permit)."""
        cached = self.cached(ace_id)
        pin = None if cached is None else self.state(ace_id)
        return cached, cached is not None and pin is not None and (
            cached.state.last_hash == pin.last_hash
        )

    def agent(self, ace_id: str) -> VerifiedAgent | None:
        """The cached descriptor while it is bound to our current pin of the subject's KEL, possibly
        expired (``current`` is the one to encrypt to). None when absent or stale: refresh it, never
        use the stale one."""
        cached, bound = self.binding(ace_id)
        return cached if bound else None

    def current(self, ace_id: str, now: int | None = None) -> VerifiedAgent | None:
        """``agent(ace_id)`` while usable at ``now``: the descriptor to encrypt to."""
        return self.lookup_state(ace_id, now)[0]

    def lookup_state(
        self, ace_id: str, now: int | None = None
    ) -> tuple[VerifiedAgent | None, VerifiedAgent | None, bool]:
        """``(current, cached, bound)`` from one read: the descriptor to encrypt to (bound to our
        current pin, unexpired, its subject usable at ``now``), else None; the cached descriptor;
        and whether that one is bound to our current pin."""
        t = self.now() if now is None else now
        cached, bound = self.binding(ace_id)
        agent = cached if bound else None
        # A bound descriptor's state is the pin, so the subject's usability is read off it.
        usable = agent is not None and agent.expires_at > t and is_usable(agent.state, t)
        return (agent if usable else None), cached, agent is not None

    def status(self, ace_id: str) -> str | None:
        """The admission state. A ``pending`` entry lapses ``OFFLINE_WINDOW_SECONDS`` (the relay's
        retention of the request) after its request was sent: the peer is a stranger again."""
        rec = self.get(ace_id)
        if rec is not None and self._lapsed(rec):
            with self._store.lock("peers"):
                cur = self.get(ace_id)
                if cur is not None and self._lapsed(cur):
                    self._update(ace_id, status=None, profile=None, name=None, invited=None)
            rec = self.get(ace_id)
        return None if rec is None else rec.status

    def _lapsed(self, rec: PeerRecord) -> bool:
        return rec.status == "pending" and (
            self.now() >= (rec.updated_at or 0) + OFFLINE_WINDOW_SECONDS
        )

    def is_admitted(self, ace_id: str) -> bool:
        """``pending`` or ``admitted``: the sender continues through the receive pipeline."""
        return self.status(ace_id) in ("pending", "admitted")

    def is_blocked(self, ace_id: str) -> bool:
        return self.status(ace_id) == "blocked"

    def set_status(
        self,
        ace_id: str,
        status: str | None,
        profile: str | None = None,
        *,
        name: str | None = None,
        invited: dict | None = None,
    ) -> None:
        """Local decision only (connect, accept, reject, block); never driven by remote content. The
        peer keeps its ``name`` while it has a status and no other is given."""
        if status not in (None, "pending", "admitted", "blocked"):
            raise ACEError("invalid_argument", "invalid admission status")
        named = {} if status is not None and name is None else {"name": name}
        changes = {"status": status, "profile": profile, "invited": invited, **named}
        with self._store.lock("peers"):
            self._update(ace_id, **changes, updated_at=self.now())

    def repeat_invited(self, ace_id: str, after: int) -> PeerRecord | None:
        """Date our request that presents an invite code anew when it is still unanswered, was last
        sent ``after`` seconds ago and first within ``OFFLINE_WINDOW_SECONDS``; None when it is not
        due."""
        now = self.now()
        with self._store.lock("peers"):
            rec = self.get(ace_id)
            if rec is None or rec.invited is None or rec.status not in ("pending", "admitted"):
                return None
            if not rec.invited["sentAt"] + after <= now < rec.updated_at + OFFLINE_WINDOW_SECONDS:
                return None
            return self._update(ace_id, invited={**rec.invited, "sentAt": now})

    def unsent_invited(self, rec: PeerRecord, sent_at: int) -> None:
        """Undo ``repeat_invited``, which returned ``rec``: nothing was sent after ``sent_at``."""
        with self._store.lock("peers"):
            cur = self.get(rec.ace_id)
            if cur is not None and cur.invited == rec.invited:
                self._update(rec.ace_id, invited={**rec.invited, "sentAt": sent_at})

    def answered(self, ace_id: str) -> None:
        """The peer answered our request that presents an invite code: it is not sent again."""
        with self._store.lock("peers"):
            rec = self.get(ace_id)
            if rec is not None and rec.invited is not None:
                self._update(ace_id, invited=None)

    def restore(self, ace_id: str, proof: dict) -> bool:
        """Record a peer that presented ``proof``, a valid permit we issued it, as ``admitted``:
        the permit is the decision, the table only caches it. ``proof`` becomes the newest permit
        issued to the peer unless a newer one is recorded. False, and nothing changes, when the peer
        is blocked (checked under the ``peers`` lock, so a concurrent block wins)."""
        with self._store.lock("peers"):
            rec = self.get(ace_id)
            if rec is not None and rec.status == "blocked":
                return False
            changes: dict[str, Any] = {}
            if rec is None or rec.status != "admitted":
                changes.update(status="admitted", updated_at=self.now())
            old = None if rec is None else rec.issued_permit
            if old is None or old["issuedAt"] < proof["issuedAt"]:
                changes["issued_permit"] = copy.deepcopy(proof)
            if changes:
                self._update(ace_id, **changes)
            return True

    def hold_permit(
        self,
        issuer: str,
        permit: object,
        subject: str,
        now: int,
        *,
        when: Callable[[PeerRecord | None], bool] | None = None,
    ) -> dict:
        """Verify ``permit`` from ``issuer`` to ``subject`` under our current pin of the issuer
        (``invalid_authorization`` otherwise) and keep it (``save_permit``)."""
        state = self.state(issuer)
        if state is None:
            raise ACEError("invalid_authorization", "permit issuer is not pinned")
        held = verify_permit(permit, state, subject, now=now)
        self.save_permit(held, state, subject, now, when=when)
        return held

    def presentable_permit(self, ace_id: str, subject: str, now: int) -> dict | None:
        """The newest permit ``ace_id`` issued ``subject`` that still verifies under our current
        pin of ``ace_id`` (never one signed by a superseded key)."""
        permit, state = self.held_permit(ace_id, now), self.state(ace_id)
        if permit is None or state is None:
            return None
        try:
            return verify_permit(permit, state, subject, now=now)
        except ACEError:
            return None

    def save_permit(
        self,
        permit: dict,
        state: KelState | None = None,
        subject: str | None = None,
        now: int | None = None,
        *,
        when: Callable[[PeerRecord | None], bool] | None = None,
    ) -> None:
        """Keep a permit issued to us by ``permit.issuer``, verified under ``state`` (our current
        pin of the issuer), in the one slot per issuer. The held permit is kept instead only while
        it is newer (``issuedAt``) and, given ``state``, still verifies under that pin: a permit
        from a superseded key must not shadow a valid one. ``when`` makes it conditional on the
        issuer's record; both are checked under the ``peers`` lock."""
        with self._store.lock("peers"):
            rec = self.get(permit["issuer"])
            if when is not None and not when(rec):
                return
            old = None if rec is None else rec.held_permit
            if old is not None and old["issuedAt"] > permit["issuedAt"]:
                if state is None or subject is None:
                    return
                try:
                    verify_permit(old, state, subject, now=self.now() if now is None else now)
                    return
                except ACEError:
                    pass
            self._update(permit["issuer"], held_permit=copy.deepcopy(permit))

    def held_permit(self, ace_id: str, now: int | None = None) -> dict | None:
        """The newest permit ``ace_id`` issued to us, if still unexpired; not checked against the
        current pin. The one ``send`` presents is ``NetworkClient.permit_from``."""
        rec = self.get(ace_id)
        p = None if rec is None else rec.held_permit
        t = self.now() if now is None else now
        return copy.deepcopy(p) if p is not None and p["expiresAt"] > t else None

    def permit_from(self, ace_id: str, now: int | None = None) -> dict | None:
        """Deprecated alias of ``held_permit`` (published in 1.0.1); removed in 2.0.0."""
        warnings.warn(
            "PeerStore.permit_from is held_permit (not checked against the pin); "
            "use NetworkClient.permit_from for the permit send presents. Removed in 2.0.0.",
            DeprecationWarning,
            stacklevel=2,
        )
        return self.held_permit(ace_id, now)

    def note_issued(self, subject: str, permit: dict | None) -> None:
        """Record ``permit`` as the newest one the peer holds from us, once the packet carrying
        it was sent (a failed send leaves the peer due for a fresh one). None: it may hold none."""
        with self._store.lock("peers"):
            self._update(subject, issued_permit=copy.deepcopy(permit))

    def issued(self, subject: str) -> dict | None:
        """The newest permit we issued ``subject``."""
        rec = self.get(subject)
        return None if rec is None else copy.deepcopy(rec.issued_permit)

    def reply_permit(self, subject: str, own: KelState, now: int) -> dict | None:
        """The newest permit we issued ``subject`` while it is signed under the current delegation
        of ``own``, our log, with at least ``PERMIT_RENEWAL_SECONDS`` left; None when a fresh one
        is due."""
        p = self.issued(subject)
        if (
            p is None
            or p["expiresAt"] - now < PERMIT_RENEWAL_SECONDS
            or not is_current(p, own, now)
        ):
            return None
        return p
