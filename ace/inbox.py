"""The receive pipeline, independent of the transport.

``Inbox.receive(raw)`` returns a ``ReceiveOutcome``: the caller sends ``outcome.receipt`` (if
any) first and acknowledges the relay entry only when ``outcome.ack`` is true.

Capacity backpressure leaves the packet on the relay. Any other failure is retried; a packet
fetched ``MAX_FETCH_ATTEMPTS`` times without a final disposition is quarantined and acked. A
packet already delivered whose receipt exhausts that budget is acked without a quarantine record
(the sender's retry is a duplicate and gets a receipt); a rejected packet's is quarantined.
"""

from __future__ import annotations

import threading
from dataclasses import dataclass, replace
from typing import Any, Callable, Literal

from ._encoding import is_message_id, is_sha256_hex, loads_json, sha256_hex, unix_now, wire_int
from .card_record import Contact
from .descriptor import VerifiedAgent, check_stranger_source, verify_published_agent
from .errors import ACEError, is_outcome_code
from .identity import ACEIdentity, check_usable
from .kel import KelState, tail_time
from .limits import (
    DEFAULT_REPLAY_CAPACITY,
    MAX_FETCH_ATTEMPTS,
    MAX_NOTE_BYTES,
    OFFLINE_WINDOW_SECONDS,
    PIN_REFRESH_INTERVAL_SECONDS,
)
from .packet import (
    Packet,
    PrivateMessage,
    check_window,
    create_packet,
    decode_content,
    decrypt_packet,
    encode_content,
    parse_packet,
    verify_packet,
)
from .peers import PeerStore
from .permit import create_permit, verify_permit
from .prekeys import Prekey, PrekeyVault, prekey_id
from .profiles import CONTACT_TYPE, CORE, RECEIPT_TYPE, Profiles
from .replay import ReplayDetector
from .rules import MessageEvent, ProfileRules, check_rules, governed, run_check, run_commit
from .store import ACEStore, load_record, write_record

QUARANTINE_CAP = 1000
QUARANTINE_KEEP = 900
_SNAPSHOT_EVERY = 256
_REPLAY_KEY = "inbox/replay.json"


def check_receipt_body(body: dict) -> None:
    """Receipt rules beyond the schema (``invalid_body``): ``code`` exactly when rejected,
    ``prekey`` exactly when ``code`` is ``unknown_prekey``."""
    if not isinstance(body, dict) or not is_message_id(body.get("messageId")):
        raise ACEError("invalid_body", "receipt messageId must be a UUIDv4")
    if (body.get("outcome") == "rejected") != ("code" in body) or (
        "code" in body and not is_outcome_code(body["code"])
    ):
        raise ACEError("invalid_body", "receipt code must be present exactly when rejected")
    if (body.get("code") == "unknown_prekey") != ("prekey" in body) or (
        "prekey" in body and not is_sha256_hex(body["prekey"])
    ):
        raise ACEError("invalid_body", "receipt prekey must be present exactly with unknown_prekey")
    if "permit" in body and not isinstance(body["permit"], dict):
        raise ACEError("invalid_body", "receipt permit must be an object")


@dataclass(frozen=True)
class Reply:
    """A packet the caller must send to ``to`` (a receipt) before acknowledging the relay.
    ``permit`` is the renewal it carries: once the packet was sent, record it with
    ``PeerStore.note_issued(to, permit)``."""

    to: str
    packet: dict
    permit: dict | None = None


@dataclass(frozen=True)
class ReceiveOutcome:
    """``delivered`` / ``duplicate`` (message accepted; ``message`` set), ``rejected`` (a
    ``rejected:<code>`` receipt), ``dropped`` (silently discarded), ``retry`` (leave it on the
    relay) or ``quarantined`` (failed too often)."""

    kind: Literal["delivered", "duplicate", "rejected", "dropped", "retry", "quarantined"]
    ack: bool
    message: PrivateMessage | None = None
    receipt: Reply | None = None
    error: ACEError | None = None


def _delivery_key(from_id: str, message_id: str) -> str:
    return f"inbox/deliveries/{sha256_hex(from_id, message_id)}.json"


def _packet_header(packet: object) -> dict | None:
    """The scalar header fields of a possibly malformed packet, bounded in size."""
    if not isinstance(packet, dict):
        return None
    enc = packet.get("encryption")
    fields = {**packet, "prekey": enc.get("prekey") if isinstance(enc, dict) else None}
    out: dict = {}
    for k in ("ace", "from", "to", "messageId", "timestamp", "prekey"):
        v = fields.get(k)
        if isinstance(v, str):
            out[k] = v[:256]
        elif wire_int(v) is not None:
            out[k] = v
    return out


def _attempts_key(fp: str) -> str:
    return f"inbox/attempts/{fp}.json"


def _names_core_type(plaintext: bytes) -> bool:
    """Whether content that failed to decode names a receipt or contact type (e.g. one carrying
    ``admission``): such packets are never receipted, only dropped."""
    try:
        content = loads_json(plaintext)
    except ValueError:
        return False
    return isinstance(content, dict) and content.get("type") in (RECEIPT_TYPE, CONTACT_TYPE)


class _Drop(Exception):
    """Internal: silently discard (and ack) the packet."""

    def __init__(self, error: ACEError) -> None:
        self.error = error


class _Retry(_Drop):
    """Internal: leave the packet on the relay; the fetch counts toward ``MAX_FETCH_ATTEMPTS``.
    ``out``: the outcome of a packet that lacks only its receipt."""

    def __init__(self, error: ACEError, out: ReceiveOutcome | None = None) -> None:
        super().__init__(error)
        self.out = out


class Inbox:
    """Durable receive engine, created with ``Inbox.open(...)``, which takes the store's
    ``receive`` lock (held until ``close()``) and loads the seen store. ``on_message(message)``
    must persist the host effect idempotently keyed by ``(from_id, message_id)``; raising means
    "retry later". Receipts are applied to ``outbox`` (``Outbox.settle``), a renewed permit inside
    one is kept in the PeerStore, and ``on_receipt(from_id, body, entry)`` is told (``entry``: the
    Outbox entry it settled, or None)."""

    @classmethod
    def open(
        cls,
        identity: ACEIdentity,
        store: ACEStore,
        vault: PrekeyVault,
        peers: PeerStore,
        profiles: Profiles,
        *,
        on_message: Callable[[PrivateMessage], None],
        on_receipt: Callable[[str, dict, Any], None] | None = None,
        rules: list[ProfileRules] | tuple[ProfileRules, ...] = (),
        outbox: Any = None,
        contact: Contact | Callable[[], Contact] = "closed",
        refresh: Callable[[str], Any] | None = None,
        resolve: Callable[[str], Any] | None = None,
        check_capacity: Callable[[PrivateMessage], None] | None = None,
        capacity: int = DEFAULT_REPLAY_CAPACITY,
        clock: Callable[[], int] | None = None,
    ) -> "Inbox":
        if not callable(on_message):
            raise ACEError("invalid_argument", "on_message must be callable")
        if not isinstance(peers, PeerStore) or not isinstance(profiles, Profiles):
            raise ACEError("invalid_argument", "peers must be a PeerStore and profiles a Profiles")
        self = object.__new__(cls)
        self._identity = identity
        self._me = identity.get_ace_id()
        self._store = store
        self._vault = vault
        self._peers = peers
        self._profiles = profiles
        self._on_message = on_message
        self._on_receipt = on_receipt
        self._rules = check_rules(list(rules))
        self._outbox = outbox
        self._contact = contact if callable(contact) else (lambda: contact)
        self._refresh = refresh
        self._resolve = resolve
        self._check_capacity = check_capacity
        self._capacity = capacity
        self._clock = clock
        self._mutex = threading.RLock()
        self._refreshed: dict[str, int] = {}
        self._since_snapshot: set[str] = set()
        self._closed = False
        lock = store.lock("receive", 0)
        lock.__enter__()
        self._lock = lock
        try:
            self._replay = self._load_replay()
            self._recover()
        except BaseException:
            self._closed = True
            lock.__exit__(None, None, None)
            raise
        return self

    def _now(self) -> int:
        return unix_now(self._clock)

    def _load_replay(self) -> ReplayDetector:
        state = load_record(self._store, _REPLAY_KEY)
        if state is None:
            # Missing state beside delivery history is a storage failure, not a new store: a new
            # one would deliver those messages again.
            if self._store.list("inbox/deliveries/"):
                raise ACEError(
                    "storage_failed", f"{_REPLAY_KEY} is missing beside delivery records"
                )
            replay = ReplayDetector(capacity=self._capacity, clock=self._clock)
            write_record(self._store, _REPLAY_KEY, replay.export_state())
            return replay
        try:
            return ReplayDetector.from_state(state, capacity=self._capacity, clock=self._clock)
        except ACEError as exc:
            raise ACEError("storage_failed", f"replay state is invalid: {exc.message}") from None

    def _snapshot(self) -> None:
        """Write the seen store, then drop the acknowledged delivery records it now covers and
        stale fetch-attempt counters."""
        write_record(self._store, _REPLAY_KEY, self._replay.export_state())
        for key in list(self._since_snapshot):  # only acked records are ever added
            self._store.delete(key)
            self._since_snapshot.discard(key)
        self._prune_attempts()

    def _prune_attempts(self) -> None:
        """The relay no longer holds a packet first fetched ``OFFLINE_WINDOW_SECONDS`` ago, so it
        will not be fetched again."""
        now = self._now()
        for key in self._store.list("inbox/attempts/"):
            rec = load_record(self._store, key)
            at = None if rec is None else wire_int(rec.get("at"))
            if at is None or now - at >= OFFLINE_WINDOW_SECONDS:
                self._store.delete(key)

    def _recover(self) -> None:
        changed = False
        for key in self._store.list("inbox/deliveries/"):
            d = load_record(self._store, key)
            if d is None:
                continue
            if d.get("status") == "pending":
                try:
                    m = PrivateMessage.from_dict(d["message"])
                except (KeyError, TypeError) as exc:
                    raise ACEError("storage_failed", f"{key}: invalid delivery record") from exc
                # Seen only once the hand-over completes; an aborted entry is gone and its
                # re-sent packet is processed anew.
                try:
                    changed = self._hand_over(key, m) is None or changed
                except Exception:
                    continue  # stays pending: retried on the next open or re-sent packet
                continue
            from_id, message_id = d.get("from"), d.get("messageId")
            ts = wire_int(d.get("timestamp"))
            if (
                d.get("status") != "acked"
                or "message" in d
                or not isinstance(from_id, str)
                or not isinstance(message_id, str)
                or ts is None
                or _delivery_key(from_id, message_id) != key
            ):
                raise ACEError("storage_failed", f"{key}: invalid delivery record")
            changed = self._see(message_id, from_id, ts) or changed
            self._since_snapshot.add(key)
        if changed or self._since_snapshot:
            self._snapshot()
        else:
            self._prune_attempts()

    def close(self) -> None:
        with self._mutex:
            if self._closed:
                return
            if self._since_snapshot:
                try:
                    self._snapshot()
                except ACEError:
                    pass
            self._closed = True
            self._lock.__exit__(None, None, None)

    def __enter__(self) -> "Inbox":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def receive(
        self, raw: bytes, *, send_receipt: Callable[[Reply], None] | None = None
    ) -> ReceiveOutcome:
        """Process one packet given as its raw JSON bytes. ``send_receipt``, when given, sends the
        receipt before the disposition is decided, so its transient failures count toward the
        durable fetch-attempt limit. Without it the caller sends ``outcome.receipt``."""
        if not isinstance(raw, (bytes, bytearray, memoryview)):
            raise ACEError("invalid_argument", "raw must be the packet bytes")
        if send_receipt is not None and not callable(send_receipt):
            raise ACEError("invalid_argument", "send_receipt must be callable")
        raw = bytes(raw)
        with self._mutex:
            if self._closed:
                raise ACEError("invalid_argument", "the inbox is closed")
            fp = sha256_hex(raw)
            try:
                out = self._receive(raw)
                if out.receipt is not None and send_receipt is not None:
                    try:
                        send_receipt(out.receipt)
                    except ACEError as exc:
                        if exc.is_transient:  # else no route takes it: none is sent
                            raise _Retry(exc, out) from None
            except _Retry as r:
                out = self._failed(fp, raw, r.error, r.out)
            except _Drop as d:
                out = ReceiveOutcome("dropped", True, error=d.error)
            except ACEError as exc:
                if exc.code == "receiver_capacity":
                    return ReceiveOutcome("retry", False, error=exc)
                out = self._failed(fp, raw, exc)
            except Exception as exc:  # a host hook or bug: never retry a poison packet forever
                out = self._failed(
                    fp, raw, ACEError("storage_failed", f"{type(exc).__name__}: {exc}")
                )
            if out.ack:
                self._store.delete(_attempts_key(fp))
            return out

    def quarantined(self) -> list[dict]:
        return [
            d for k in self._store.list("inbox/quarantine/") if (d := load_record(self._store, k))
        ]

    def _failed(
        self, fp: str, raw: bytes, err: ACEError, out: ReceiveOutcome | None = None
    ) -> ReceiveOutcome:
        """Count a fetch without a final disposition (persisted, so a restart does not reset
        it); the ``MAX_FETCH_ATTEMPTS``-th quarantines the packet and acks it, unless it was
        delivered and lacks only its receipt (``out``): that is its outcome."""
        try:
            rec = load_record(self._store, _attempts_key(fp))
            n = (wire_int(rec.get("attempts")) or 0 if rec else 0) + 1
            at = (wire_int(rec.get("at")) if rec else None) or self._now()
            if n < MAX_FETCH_ATTEMPTS:
                write_record(self._store, _attempts_key(fp), {"attempts": n, "at": at})
                return ReceiveOutcome("retry", False, error=err)
            if out is not None and out.kind != "rejected":
                return out
            self._quarantine(fp, raw, err)
            self._store.delete(_attempts_key(fp))
        except ACEError as store_exc:
            return ReceiveOutcome("retry", False, error=store_exc)
        return ReceiveOutcome("quarantined", True, error=err)

    def _quarantine(self, fp: str, raw: bytes, err: ACEError) -> None:
        """Record the packet's fingerprint, header and failure, never its ciphertext: a record is
        a few hundred bytes, so ``QUARANTINE_CAP`` records bound the quarantine's disk use."""
        try:
            packet = loads_json(raw)
        except ValueError:
            packet = None
        write_record(
            self._store,
            f"inbox/quarantine/{fp}.json",
            {
                "fingerprint": fp,
                "code": err.code,
                "reason": err.message[:1000],
                "quarantinedAt": self._now(),
                "packet": _packet_header(packet),
            },
        )
        keys = self._store.list("inbox/quarantine/")
        if len(keys) > QUARANTINE_CAP:
            aged = []
            for k in keys:
                d = load_record(self._store, k) or {}
                aged.append((wire_int(d.get("quarantinedAt")) or 0, k))
            for _, k in sorted(aged)[: len(keys) - QUARANTINE_KEEP]:
                self._store.delete(k)

    def _event(self, m: PrivateMessage) -> MessageEvent:
        return MessageEvent(
            "receive", m.message_id, m.from_id, m.to_id, m.timestamp, m.type, m.thread_id
        )

    def _receive(self, raw: bytes) -> ReceiveOutcome:
        now = self._now()
        try:
            p = parse_packet(raw)
        except ACEError as exc:
            raise _Drop(exc) from None
        if p.to_id != self._me:
            raise _Drop(ACEError("wrong_recipient", "packet is not addressed to this identity"))
        # Admission is decided locally: no network lookup, no pin for a stranger.
        if self._peers.is_blocked(p.from_id):
            raise _Drop(ACEError("not_permitted", "sender is blocked"))
        stranger = not self._peers.is_admitted(p.from_id)
        # Opened before the sender is authenticated, to learn the type: a contact authenticates
        # itself. A failure is only answered once the signature verified.
        plaintext = c = failure = None
        try:
            check_window(p, now)
            plaintext = decrypt_packet(p, self._vault, now)
            c = decode_content(plaintext)
        except ACEError as exc:
            if exc.is_transient:  # the vault's storage
                raise
            failure = exc
        if c is not None and c["type"] == CONTACT_TYPE:
            return self._receive_contact(p, c, now, stranger)
        pinned = None if stranger else self._peers.state(p.from_id)
        if pinned is None:
            if failure is not None:
                raise _Drop(failure)
            return self._restore(p, c, now)
        state = self._sender_state(p, pinned, now)
        try:
            self._authenticate(p, state, now, opened=plaintext is not None)
        except ACEError as exc:
            if exc.is_transient:
                raise
            raise _Drop(exc) from None
        if failure is not None:
            unanswered = plaintext is None or _names_core_type(plaintext)
            if unanswered and failure.code != "unknown_prekey":
                raise _Drop(failure)
            return self._reject(p, failure, now)
        self._record(p, c["prekey"], state)
        try:
            self._profiles.validate(c["type"], c["schemaDigest"], c["body"])
        except ACEError as exc:
            if c["type"] == RECEIPT_TYPE:
                raise _Drop(exc) from None
            return self._reject(p, exc, now)
        if "admission" in c:
            # An authenticated sender's proof is ignored; its reply permit is held like a receipt
            # renewal, an invalid one ignored.
            try:
                permit = verify_permit(c["admission"]["permit"], state, self._me, now=now)
            except ACEError:
                pass
            else:
                self._hold(permit, state, now)
        m = PrivateMessage.of(p, c)
        if m.type == RECEIPT_TYPE:
            return self._apply_receipt(m, state, now)
        return self._commit(m, now, receipt=True)

    def _receive_contact(self, p: Packet, c: dict, now: int, stranger: bool) -> ReceiveOutcome:
        """A contact's ``source`` authenticates it, whoever sent it. Neither the pin nor a lookup
        may decide on it: whoever stole the sender's key can have written both, and either would
        keep the log that revokes that key from us. A stranger may only send a ``request``, while
        our card record is ``open``."""
        try:
            if stranger and self._contact() != "open":
                raise ACEError("not_permitted", "sender is not admitted")
            self._profiles.validate(c["type"], c["schemaDigest"], c["body"])
            m = PrivateMessage.of(p, c)
            if stranger:
                if m.body["kind"] != "request":
                    raise ACEError("not_permitted", "a stranger may only send a contact request")
                check_stranger_source(m.body["source"])
            self._check_contact(p, m, now)
        except ACEError as exc:
            if exc.is_transient:
                raise
            raise _Drop(exc) from None
        pin = None if stranger else m.body["source"]["kel"]
        return self._commit(m, now, receipt=False, pin=pin)

    def _sender_state(self, p: Packet, state: KelState, now: int) -> KelState:
        """The sender's pin, refreshed when the packet names a newer delegation: once per sender
        per ``PIN_REFRESH_INTERVAL_SECONDS``, whatever the result (a transient failure does not
        open the next refresh early: a forged packet must not drive one per fetch). A suppressed
        or transient refresh is a retry; a pin still behind the packet fails its signature."""
        if self._refresh is None or (
            state.signing is not None and p.signature["seq"] <= state.signing.seq
        ):
            return state
        for sender, at in list(self._refreshed.items()):
            if now - at >= PIN_REFRESH_INTERVAL_SECONDS:
                del self._refreshed[sender]
        if p.from_id in self._refreshed:
            raise _Retry(ACEError("relay_unavailable", "sender refresh suppressed; retry later"))
        self._refreshed[p.from_id] = now
        try:
            self._refresh(p.from_id)
        except ACEError as exc:
            if exc.is_transient:
                raise _Retry(exc) from None
        return self._peers.state(p.from_id) or state

    def _valid_proof(self, admission: dict | None, sender: str, now: int) -> bool:
        """Whether ``proof`` is a live permit we issued to ``sender``, checked locally."""
        if admission is None:
            return False
        try:
            verify_permit(admission["proof"], check_usable(self._identity, now), sender, now=now)
        except ACEError:
            return False
        return True

    def _restore(self, p: Packet, c: dict, now: int) -> ReceiveOutcome:
        """A packet from a sender we have no pin for is dropped unless it proves an earlier
        admission: its ``proof`` is a valid permit we issued, which alone justifies the cost of
        verifying its ``source``. No network lookup: relays do not federate. Any failure before
        the sender is recorded is a drop and pins nothing; from then on failures are answered like
        an admitted sender's."""
        admission = c.get("admission")
        if not self._valid_proof(admission, p.from_id, now):
            raise _Drop(ACEError("not_permitted", "sender is not admitted"))
        invalid = None
        try:
            self._profiles.validate(c["type"], c["schemaDigest"], c["body"])
        except ACEError as exc:
            if exc.code != "invalid_body":
                raise _Drop(exc) from None
            invalid = exc  # answered once the sender is recorded
        permit = admission["permit"]
        try:
            agent = self._verify_source(p, admission["source"], permit, now)
            # Recorded under lock `peers`, where a block decided meanwhile wins; only then is the
            # source pinned, so a blocked sender changes no pin.
            if not self._peers.restore(p.from_id, admission["proof"]):
                raise ACEError("not_permitted", "sender is blocked")
            state = self._peers.adopt(agent, now, checked=True).state
        except ACEError as exc:
            if exc.is_transient:
                raise
            raise _Drop(exc) from None
        self._hold(permit, state, now)
        self._record(p, c["prekey"], state)
        if invalid is not None:
            return self._reject(p, invalid, now)
        return self._commit(PrivateMessage.of(p, c), now, receipt=True)

    def _record(self, p: Packet, offered: bytes, state: KelState) -> None:
        """Hold the peer prekey an authenticated packet offers, if the packet is newer than the
        one that carried the held key."""
        self._vault.hold(
            p.from_id, Prekey(prekey_id(offered), offered), p.timestamp, state.last_hash
        )

    def _authenticate(self, p: Packet, state: KelState, now: int, *, opened: bool = True) -> None:
        """The packet signature verifies under ``state``. Only then does a packet that ``opened``
        under the key we offered the peer make that key the in-use one: a forged packet must not.
        The only caller of ``used``."""
        verify_packet(p, state, now)
        if opened:
            self._vault.used(p.from_id, p.prekey_id)

    def _verify_source(
        self, p: Packet, source: object, permit: object | None, now: int
    ) -> VerifiedAgent:
        """A sender's PublishedAgent carried in its packet: it verifies under our pin rules (never
        an older log than the one pinned) and names ``from``; the packet and ``permit`` (when
        given, from the sender to us) verify under its KEL. Nothing is pinned here."""
        agent = verify_published_agent(
            source,
            now=now,
            allow_loopback_relays=self._peers.allow_loopback_relays,
            pinned=self._peers.state(p.from_id),
        )
        if agent.ace_id != p.from_id:
            raise ACEError("invalid_authorization", "source does not match the sender")
        self._authenticate(p, agent.state, now)
        if permit is not None:
            verify_permit(permit, agent.state, self._me, now=now)
        return agent

    def _hold(self, permit: dict, state: KelState, now: int) -> None:
        """Keep a verified permit from the sender (newest wins) unless it is blocked meanwhile."""
        self._peers.save_permit(
            permit, state, self._me, now, when=lambda r: r is not None and r.status != "blocked"
        )

    def _check_contact(self, p: Packet, m: PrivateMessage, now: int) -> None:
        """The note is bounded first, as that costs nothing. Nothing is pinned here: ``_commit``
        pins a known peer's source KEL after dedupe and the rules."""
        if len(m.body["note"].encode("utf-8")) > MAX_NOTE_BYTES:
            raise ACEError("invalid_body", "contact note exceeds 512 bytes")
        kind = m.body["kind"]
        if (kind == "rejected") == ("permit" in m.body):
            raise ACEError(
                "invalid_authorization", "request/accepted carry a reply permit, rejected none"
            )
        agent = self._verify_source(p, m.body["source"], m.body.get("permit"), now)
        if kind != "rejected" and not any(
            e["id"] == m.body["profile"] and self._profiles.supports(e) for e in agent.profiles
        ):
            raise ACEError(
                "unsupported_schema", "contact profile is not shared with an equal digest"
            )

    def _apply_receipt(self, m: PrivateMessage, state: KelState, now: int) -> ReceiveOutcome:
        """A replayed receipt is a duplicate, applied once. A failure is a drop: a receipt is never
        receipted."""
        if self._replay.seen(m.message_id, m.from_id):
            return ReceiveOutcome("duplicate", True, message=m)
        if self._replay.covered(m.from_id, m.timestamp):
            raise _Drop(ACEError("replay_horizon", "receipt is beyond the replay horizon"))
        body = m.body
        try:
            check_receipt_body(body)
        except ACEError as exc:
            raise _Drop(exc) from None
        try:
            permit = (
                verify_permit(body["permit"], state, self._me, now=now)
                if "permit" in body
                else None
            )
        except ACEError as exc:
            raise _Drop(exc) from None
        if permit is not None:
            self._hold(permit, state, now)
        entry = None
        if self._outbox is not None:
            entry = self._outbox.settle(
                body["messageId"],
                body["outcome"],
                body.get("code"),
                sender=m.from_id,
                prekey=body.get("prekey"),
            )
        if self._on_receipt is not None:
            self._on_receipt(m.from_id, body, entry)
        self._see(m.message_id, m.from_id, m.timestamp)
        self._finish(_delivery_key(m.from_id, m.message_id), m)  # the durable seen entry
        return ReceiveOutcome("delivered", True, message=m)

    def _commit(
        self, m: PrivateMessage, now: int, *, receipt: bool, pin: list | None = None
    ) -> ReceiveOutcome:
        """``pin``: a known peer's verified contact ``source`` KEL, pinned (it extends or recovers
        the pin) only once the packet passed dedupe and the rules."""
        key = _delivery_key(m.from_id, m.message_id)
        # Before the rules: a re-sent message is still delivered. A pending journal entry is
        # completed by its re-sent copy; otherwise the seen store alone decides (an acked record
        # awaiting compaction is no seen entry once evicted).
        stored = load_record(self._store, key)
        if stored is not None and stored.get("status") == "pending":
            aborted = self._hand_over(key, PrivateMessage.from_dict(stored["message"]))
            if aborted is not None:
                return self._acked("rejected", m, now, receipt, aborted)
            return self._acked("duplicate", m, now, receipt)
        if self._replay.seen(m.message_id, m.from_id):
            return self._acked("duplicate", m, now, receipt)
        if self._replay.covered(m.from_id, m.timestamp):
            # Never receipted: the sender's next retry carries a fresh timestamp.
            raise _Drop(ACEError("replay_horizon", "message is beyond the replay horizon"))
        event = self._event(m)
        try:
            if (
                m.thread_id is not None
                and self._outbox is not None
                and governed(self._rules, m.type)
                and self._outbox.busy(m.from_id, m.thread_id) is not None
            ):
                raise ACEError("thread_busy", "a message of ours on this thread awaits its receipt")
            run_check(self._rules, event, m.body)
        except ACEError as exc:
            if exc.category != "permanent" and exc.code != "thread_busy":
                raise
            return self._acked("rejected", m, now, receipt, exc)
        if self._check_capacity is not None:
            self._check_capacity(m)
        if pin is not None:
            self._peers.pin(pin, now)
        write_record(
            self._store, key, {"status": "pending", "message": m.to_dict(), "receivedAt": now}
        )
        aborted = self._hand_over(key, m)
        if aborted is not None:
            return self._acked("rejected", m, now, receipt, aborted)
        return self._acked("delivered", m, now, receipt)

    def _acked(
        self,
        kind: Literal["delivered", "duplicate", "rejected"],
        m: PrivateMessage,
        now: int,
        receipt: bool,
        err: ACEError | None = None,
    ) -> ReceiveOutcome:
        out = ReceiveOutcome(kind, True, message=None if err is not None else m, error=err)
        return self._receipted(out, m.from_id, m.message_id, now) if receipt else out

    def _hand_over(self, key: str, m: PrivateMessage) -> ACEError | None:
        """Complete a journaled ``pending`` delivery (live, after a crash, or on a re-sent packet):
        commit the rules, add the seen entry, hand over, mark done, as one transaction. A permanent
        commit failure aborts it (the record is deleted, nothing is seen or handed over) and is
        returned for a ``rejected:<code>`` answer; ``commit`` is idempotent, so one that already
        applied never fails on a re-run. A contact packet the client refuses (``_Drop``) is done
        too. Any other failure raises and leaves the record pending."""
        try:
            run_commit(self._rules, self._event(m), m.body)
        except ACEError as exc:
            if exc.category != "permanent":
                raise
            self._store.delete(key)
            return exc
        self._see(m.message_id, m.from_id, m.timestamp)
        try:
            self._on_message(m)
        except _Drop:
            self._finish(key, m)
            raise
        self._finish(key, m)
        return None

    def _see(self, message_id: str, from_id: str, timestamp: int) -> bool:
        if not self._replay.accepts(message_id, from_id, timestamp):
            return False
        self._replay.commit(message_id, from_id, timestamp)
        return True

    def _finish(self, key: str, m: PrivateMessage) -> None:
        """Mark the record acked: only its seen entry stays until the next snapshot, never the
        delivered plaintext (the pending record's message was the copy recovery needed)."""
        write_record(
            self._store,
            key,
            {
                "status": "acked",
                "from": m.from_id,
                "messageId": m.message_id,
                "timestamp": m.timestamp,
            },
        )
        self._since_snapshot.add(key)
        if len(self._since_snapshot) >= _SNAPSHOT_EVERY:
            self._snapshot()

    def _reject(self, p: Packet, err: ACEError, now: int) -> ReceiveOutcome:
        out = ReceiveOutcome("rejected", True, error=err)
        prekey = p.prekey_id if err.code == "unknown_prekey" else None
        return self._receipted(out, p.from_id, p.message_id, now, prekey)

    def _receipted(
        self, out: ReceiveOutcome, to: str, message_id: str, now: int, prekey: str | None = None
    ) -> ReceiveOutcome:
        """``out`` with its receipt: one that cannot be built for now is a retry, one without a
        route is not sent."""
        code = None if out.error is None else out.error.code
        try:
            return replace(out, receipt=self._receipt(to, message_id, now, code, prekey))
        except ACEError as exc:
            if exc.is_transient:
                raise _Retry(exc, out) from None
            return out

    def _receipt(
        self, to: str, message_id: str, now: int, code: str | None, prekey: str | None
    ) -> Reply | None:
        """A receipt to ``to``, renewing our permit when it has no current one. None when no live
        descriptor of ``to`` is known."""
        agent = self._resolve(to) if self._resolve is not None else self._peers.agent(to)
        if agent is None or agent.expires_at <= now:
            return None
        body: dict = {
            "messageId": message_id,
            "outcome": "delivered" if code is None else "rejected",
        }
        if code is not None:
            body["code"] = code
        if prekey is not None:
            body["prekey"] = prekey
        permit = None
        if self._peers.is_admitted(to) and (
            self._peers.reply_permit(to, check_usable(self._identity, now), now) is None
        ):
            permit = body["permit"] = create_permit(self._identity, to, now=now)
        # the packet's timestamp, so the offered seed's window starts with the packet's
        t = tail_time(self._identity.get_kel(), now)
        plaintext = encode_content(
            RECEIPT_TYPE,
            CORE.messages[RECEIPT_TYPE].digest,
            body,
            prekey=self._vault.offer(to, t).public_key,
        )
        # Never to a held peer prekey: a receipt is never retried.
        packet = create_packet(self._identity, to, agent.prekey, plaintext, timestamp=t)
        return Reply(to, packet, permit)
