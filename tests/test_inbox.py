import json

import pytest

from ace import (
    CORE,
    TEXT,
    ACEError,
    Inbox,
    Outbox,
    PrekeyVault,
    ProfileManifest,
    Profiles,
    create_packet,
    create_permit,
    decode_content,
    decode_packet,
    decrypt_packet,
    encode_content,
)
from ace.limits import (
    MAX_FETCH_ATTEMPTS,
    MAX_PERMIT_LIFETIME,
    OFFLINE_WINDOW_SECONDS,
    TIMESTAMP_WINDOW_SECONDS,
)
from tests.helpers import NOW, PEER_PREKEY, Clock, Party, raises, wire

TEXT_DIGEST = TEXT.messages["ace:text:1"].digest
CONTACT_DIGEST = CORE.messages["ace:contact:1"].digest


class World:
    def __init__(
        self,
        *,
        contact="closed",
        admitted=True,
        refresh=None,
        on_message=None,
        capacity=None,
        born=None,
    ):
        self.clock = Clock()
        self.a, self.b = Party(self.clock, born=born), Party(self.clock, born=born)
        self.got = []
        self.refreshes = []
        if admitted:
            self.b.peers.adopt(self.a.source())
            self.b.peers.set_status(self.a.id, "admitted")
            self.a.peers.adopt(self.b.source())
            self.a.peers.set_status(self.b.id, "admitted")
        self.outbox = Outbox(
            self.a.identity, self.a.store, Profiles(), vault=self.a.vault, clock=self.clock
        )
        self.inbox = Inbox.open(
            self.b.identity,
            self.b.store,
            self.b.vault,
            self.b.peers,
            Profiles(),
            on_message=on_message or self.got.append,
            contact=contact,
            refresh=refresh or (lambda ace_id: self.refreshes.append(ace_id)),
            check_capacity=capacity,
            clock=self.clock,
        )
        self.a_inbox = Inbox.open(
            self.a.identity,
            self.a.store,
            self.a.vault,
            self.a.peers,
            Profiles(),
            on_message=lambda m: None,
            outbox=self.outbox,
            clock=self.clock,
        )

    def packet(
        self,
        type_="ace:text:1",
        body=None,
        digest=None,
        ts=None,
        sender=None,
        mid=None,
        prekey=None,
    ):
        sender = sender or self.a
        plain = encode_content(
            type_,
            digest or TEXT_DIGEST,
            body if body is not None else {"message": "hi"},
            prekey=PEER_PREKEY,
        )
        return create_packet(
            sender.identity,
            self.b.id,
            prekey or self.b.vault.current(),
            plain,
            timestamp=self.clock.now if ts is None else ts,
            message_id=mid,
        )

    def receipt_body(self, out):
        p = decode_packet(out.receipt.packet)
        return decode_content(decrypt_packet(p, self.a.vault))["body"]


def test_delivered_then_duplicate_with_receipts():
    w = World()
    p = w.packet()
    out = w.inbox.receive(wire(p))
    assert out.kind == "delivered" and out.ack and w.got[0].body == {"message": "hi"}
    body = w.receipt_body(out)
    assert body["messageId"] == p["messageId"] and body["outcome"] == "delivered"
    assert "permit" in body  # first receipt carries a permit for the admitted peer
    assert out.receipt.permit == body["permit"]
    w.b.peers.note_issued(w.a.id, out.receipt.permit)  # the caller sent the receipt
    again = w.inbox.receive(wire(p))
    assert again.kind == "duplicate" and len(w.got) == 1
    body2 = w.receipt_body(again)
    assert body2["outcome"] == "delivered" and "permit" not in body2  # still fresh


def test_unsupported_schema_and_invalid_body_are_rejected():
    w = World()
    custom = ProfileManifest(
        {
            "id": "urn:x:1",
            "messages": [
                {
                    "type": "urn:x:m:1",
                    "schema": {
                        "type": "object",
                        "properties": {},
                        "required": [],
                        "additionalProperties": True,
                    },
                }
            ],
        }
    )
    out = w.inbox.receive(wire(w.packet("urn:x:m:1", {}, custom.messages["urn:x:m:1"].digest)))
    assert out.kind == "rejected" and out.error.code == "unsupported_schema"
    body = w.receipt_body(out)
    assert (body["outcome"], body["code"]) == ("rejected", "unsupported_schema")
    out = w.inbox.receive(wire(w.packet(body={"message": 5})))
    assert out.kind == "rejected" and w.receipt_body(out)["code"] == "invalid_body"
    assert w.got == []


def test_beyond_the_replay_horizon_is_dropped_never_delivered():
    w = World()
    w.inbox._replay._horizon = w.clock.now - 10  # as if capacity eviction raised it
    out = w.inbox.receive(wire(w.packet(ts=w.clock.now - 20)))
    assert out.kind == "dropped" and out.error.code == "replay_horizon"
    assert out.receipt is None and w.got == []


def test_admission_before_any_lookup():
    w = World(admitted=False)
    stranger_text = w.packet()
    out = w.inbox.receive(wire(stranger_text))
    assert out.kind == "dropped" and out.ack and out.receipt is None
    assert w.refreshes == [] and w.b.peers.get(w.a.id) is None  # no lookup, no pin
    # blocked senders are dropped too
    w.b.peers.set_status(w.a.id, "blocked")
    assert w.inbox.receive(wire(w.packet())).kind == "dropped"


def contact(w, kind="request", profile=TEXT, permit=True, ts=None, prekey=None):
    body = {
        "kind": kind,
        "profile": profile.id,
        "note": "hello",
        "source": w.a.source(profiles=[profile.descriptor()]),
    }
    if permit:
        body["permit"] = create_permit(w.a.identity, w.b.id, now=w.clock.now)
    return w.packet("ace:contact:1", body, CONTACT_DIGEST, ts=ts, prekey=prekey)


def test_only_an_authenticated_packet_puts_the_key_offered_to_its_sender_in_use(tmp_path):
    """The offered key becomes the in-use one on a packet *from* the peer, so one that opens under
    it but is not signed by the peer changes no vault state."""
    w = World(admitted=False, contact="open")
    w.inbox.close()
    path = tmp_path / "prekeys.json"
    vault = PrekeyVault(path)
    vault.current(w.clock.now - 10)
    offered = vault.offer(w.a.id, w.clock.now)
    inbox = Inbox.open(
        w.b.identity,
        w.b.store,
        vault,
        w.b.peers,
        Profiles(),
        on_message=w.got.append,
        contact="open",
        clock=w.clock,
    )
    genuine = contact(w, prekey=offered)
    forged = {**genuine, "signature": w.packet(sender=Party(w.clock))["signature"]}
    before = path.read_bytes()
    out = inbox.receive(wire(forged))
    assert out.kind == "dropped" and out.error.code == "invalid_signature"
    assert path.read_bytes() == before
    assert inbox.receive(wire(genuine)).kind == "delivered"
    assert path.read_bytes() != before  # the authenticated packet put the offered key in use
    inbox.close()


def test_a_peer_packet_that_does_not_open_leaves_the_offered_key():
    """Only a packet from the peer that *opens* under the offered key puts it in use; one dropped
    at the window, before opening, changes nothing."""
    w = World()
    offered = w.b.vault.offer(w.a.id, w.clock.now)
    late = w.packet(prekey=offered, ts=w.clock.now + TIMESTAMP_WINDOW_SECONDS + 60)
    assert w.inbox.receive(wire(late)).kind == "dropped"
    assert w.b.vault.offer(w.a.id, w.clock.now) == offered
    assert w.inbox.receive(wire(w.packet(prekey=offered))).kind == "delivered"
    assert w.b.vault.offer(w.a.id, w.clock.now) != offered


def test_stranger_contacts_only_while_open_and_never_admit():
    private = World(admitted=False)
    assert private.inbox.receive(wire(contact(private))).kind == "dropped"
    # born before the oldest packet below, which it could not sign otherwise
    w = World(admitted=False, contact="open", born=NOW - OFFLINE_WINDOW_SECONDS - 60)
    out = w.inbox.receive(wire(contact(w)))
    assert out.kind == "delivered" and out.receipt is None  # contacts are never receipted
    assert w.got[0].type == "ace:contact:1"
    assert w.b.peers.get(w.a.id) is None  # nothing pinned or admitted by remote content
    for bad in (
        contact(w, kind="accepted"),
        contact(w, permit=False),
        contact(w, ts=w.clock.now - OFFLINE_WINDOW_SECONDS - 1),
    ):
        assert w.inbox.receive(wire(bad)).kind == "dropped"
    # a non-contact from a stranger is dropped even while open
    assert w.inbox.receive(wire(w.packet())).kind == "dropped"


def test_unknown_prekey_signature_and_window():
    w = World()
    old = w.b.vault.current()
    w.b.vault.rotate(w.clock.now)
    w.b.vault.prune(w.clock.now + 10**7)
    out = w.inbox.receive(wire(w.packet(prekey=old)))
    assert out.kind == "rejected" and w.receipt_body(out)["code"] == "unknown_prekey"
    p = w.packet()
    p["signature"]["value"] = w.packet()["signature"]["value"]
    assert w.inbox.receive(wire(p)).kind == "dropped"
    assert w.inbox.receive(wire(w.packet(ts=w.clock.now + 301))).kind == "dropped"
    assert w.inbox.receive(b"{not json").kind == "dropped"


def test_newer_delegation_refreshes_once_then_retries():
    w = World()
    w.a.identity.delegate(now=w.clock.now)
    out = w.inbox.receive(wire(w.packet()))
    assert w.refreshes == [w.a.id]
    assert out.kind == "dropped"  # refresh brought nothing newer: stale_peer_binding
    raw = wire(w.packet())
    out = w.inbox.receive(raw)
    assert out.kind == "retry" and not out.ack  # suppressed refresh within 30 s
    # a suppressed refresh counts toward MAX_FETCH_ATTEMPTS: no head-of-line block
    assert [w.inbox.receive(raw).kind for _ in range(2)] == ["retry", "quarantined"]
    assert len(w.inbox.quarantined()) == 1
    w.clock.now += 31
    w.b.peers.pin(w.a.identity.get_kel())
    assert w.inbox.receive(wire(w.packet())).kind == "delivered"


def test_poison_packet_is_quarantined_after_three_attempts():
    def boom(m):
        raise RuntimeError("host bug")

    w = World(on_message=boom)
    raw = wire(w.packet())
    kinds = [w.inbox.receive(raw).kind for _ in range(3)]
    assert kinds == ["retry", "retry", "quarantined"]
    assert len(w.inbox.quarantined()) == 1


def test_capacity_holds_without_counting():
    from ace import ACEError

    def full(m):
        raise ACEError("receiver_capacity", "full")

    w = World(capacity=full)
    raw = wire(w.packet())
    assert [w.inbox.receive(raw).kind for _ in range(4)] == ["retry"] * 4


def test_receipts_settle_the_outbox_and_renew_permits():
    w = World()
    mid = w.outbox.enqueue(w.b.id, "ace:text:1", {"message": "hi"})
    sent = []
    w.outbox.deliver(
        mid,
        lambda packet, agent: sent.append(packet),
        lambda ace_id, refresh=False: w.a.peers.agent(ace_id),
    )
    out = w.inbox.receive(wire(sent[0]))
    assert out.kind == "delivered"
    back = w.a_inbox.receive(wire(out.receipt.packet))
    assert back.kind == "delivered" and w.outbox.get(mid).status == "delivered"
    held = w.a.peers.held_permit(w.b.id)
    assert held["issuer"] == w.b.id and held["subject"] == w.a.id
    # a receipt never produces a receipt
    assert back.receipt is None
    # renewal: once less than 15 days remain, the next receipt carries a fresh permit
    w.clock.now += MAX_PERMIT_LIFETIME - 15 * 86400 + 1
    w.b.peers.adopt(w.a.source())
    out = w.inbox.receive(wire(w.packet()))
    assert "permit" in w.receipt_body(out)


def test_restart_recovers_seen_store():
    w = World()
    p = w.packet()
    assert w.inbox.receive(wire(p)).kind == "delivered"
    w.inbox.close()
    again = Inbox.open(
        w.b.identity,
        w.b.store,
        w.b.vault,
        w.b.peers,
        Profiles(),
        on_message=w.got.append,
        clock=w.clock,
    )
    assert again.receive(wire(p)).kind == "duplicate" and len(w.got) == 1
    with raises("lock_busy"):
        Inbox.open(
            w.b.identity,
            w.b.store,
            w.b.vault,
            w.b.peers,
            Profiles(),
            on_message=w.got.append,
            clock=w.clock,
        )


def test_missing_seen_store_beside_delivery_history_is_storage_failed():
    w = World()
    p = w.packet()
    assert w.inbox.receive(wire(p)).kind == "delivered"
    w.inbox._lock.release()  # crash: the journaled delivery record was never compacted
    assert w.b.store.list("inbox/deliveries/")
    w.b.store.delete("inbox/replay.json")
    with raises("storage_failed"):
        Inbox.open(
            w.b.identity,
            w.b.store,
            w.b.vault,
            w.b.peers,
            Profiles(),
            on_message=w.got.append,
            clock=w.clock,
        )
    assert len(w.got) == 1 and w.b.store.read("inbox/replay.json") is None


def test_quarantine_keeps_only_a_bounded_header():
    def boom(m):
        raise RuntimeError("host bug")

    w = World(on_message=boom)
    p = w.packet(body={"message": "x" * 60000})
    raw = wire(p)
    for _ in range(3):
        w.inbox.receive(raw)
    (rec,) = w.inbox.quarantined()
    header = {k: p[k] for k in ("ace", "from", "to", "messageId", "timestamp")}
    assert rec["packet"] == {**header, "prekey": p["encryption"]["prekey"]}
    assert len(json.dumps(rec)) < 4096


MARKER = b"plaintext-marker-7f3a9c"


def _leaked(store):
    return [k for k in store.list("") if MARKER in store.read(k)]


def _reopen(w, on_message=None):
    return Inbox.open(
        w.b.identity,
        w.b.store,
        w.b.vault,
        w.b.peers,
        Profiles(),
        on_message=on_message or w.got.append,
        clock=w.clock,
    )


def test_acked_delivery_records_hold_no_plaintext_and_dedup_survives_a_crash():
    w = World()
    packets = [w.packet(body={"message": f"{MARKER.decode()} {i}"}) for i in range(5)]
    for p in packets:
        assert w.inbox.receive(wire(p)).kind == "delivered"
    assert len(w.b.store.list("inbox/deliveries/")) == 5
    assert _leaked(w.b.store) == []
    # crash before the next snapshot: only the records carry these seen entries
    w.inbox._lock.release()
    again = _reopen(w)
    assert [again.receive(wire(p)).kind for p in packets] == ["duplicate"] * 5
    assert len(w.got) == 5


def test_interrupted_hand_over_is_redelivered_after_restart_then_its_body_is_gone():
    def crash(m):
        raise RuntimeError("process died")

    w = World(on_message=crash)
    assert w.inbox.receive(wire(w.packet(body={"message": MARKER.decode()}))).kind == "retry"
    assert len(_leaked(w.b.store)) == 1  # the pending record: the only copy recovery can hand over
    w.inbox._lock.release()
    _reopen(w)
    assert [m.body["message"] for m in w.got] == [MARKER.decode()]
    assert _leaked(w.b.store) == []


def _receipt(w: World) -> bytes:
    mid = w.outbox.enqueue(w.b.id, "ace:text:1", {"message": "hi"})
    sent = []
    w.outbox.deliver(
        mid,
        lambda packet, agent: sent.append(packet),
        lambda ace_id, refresh=False: w.a.peers.agent(ace_id),
    )
    out = w.inbox.receive(wire(sent[0]))
    assert out.kind == "delivered"
    return wire(out.receipt.packet)


def test_a_replayed_receipt_is_a_duplicate_even_after_a_crash():
    w = World()
    raw = _receipt(w)
    assert w.a_inbox.receive(raw).kind == "delivered"
    assert w.a_inbox.receive(raw).kind == "duplicate"
    w.a_inbox._lock.release()  # crash before any snapshot: the seen entry is durable anyway
    again = Inbox.open(
        w.a.identity,
        w.a.store,
        w.a.vault,
        w.a.peers,
        Profiles(),
        on_message=lambda m: None,
        outbox=w.outbox,
        clock=w.clock,
    )
    assert again.receive(raw).kind == "duplicate"


def test_a_receipt_beyond_the_replay_horizon_is_dropped():
    w = World()
    raw = _receipt(w)
    w.a_inbox._replay._horizon = w.clock.now  # as if eviction raised it past the receipt
    out = w.a_inbox.receive(raw)
    assert out.kind == "dropped" and out.error.code == "replay_horizon"


def test_receipt_send_exhausting_the_budget_acks_without_quarantine():
    w = World()
    raw = wire(w.packet())

    def unreachable(reply):
        raise ACEError("relay_unavailable", "sender relay unreachable")

    kinds = [w.inbox.receive(raw, send_receipt=unreachable).kind for _ in range(3)]
    assert kinds == ["retry", "retry", "duplicate"]
    assert w.inbox.quarantined() == [] and w.b.store.list("inbox/attempts/") == []
    assert len(w.got) == 1


@pytest.mark.parametrize("fails", ["resolve", "send"])
def test_a_receipt_no_route_takes_is_not_sent(fails):
    w = World()

    def refused(_):
        raise ACEError("not_permitted", "refused")

    if fails == "resolve":
        w.inbox._resolve = refused
    out = w.inbox.receive(wire(w.packet()), send_receipt=refused)
    assert out.kind == "delivered" and out.ack and len(w.got) == 1


def test_a_receipt_that_cannot_be_built_for_now_never_quarantines_the_message():
    w = World()

    def unreachable(_):
        raise ACEError("relay_unavailable", "down")

    w.inbox._resolve = unreachable
    raw = wire(w.packet())
    kinds = [w.inbox.receive(raw).kind for _ in range(MAX_FETCH_ATTEMPTS)]
    assert kinds == ["retry"] * (MAX_FETCH_ATTEMPTS - 1) + ["duplicate"]
    assert len(w.got) == 1 and w.inbox.quarantined() == []


def test_rejected_receipt_send_exhausting_the_budget_quarantines():
    w = World()
    raw = wire(w.packet(body={"message": 5}))  # invalid_body: rejected, never delivered

    def unreachable(reply):
        raise ACEError("relay_unavailable", "sender relay unreachable")

    outs = [w.inbox.receive(raw, send_receipt=unreachable) for _ in range(MAX_FETCH_ATTEMPTS)]
    assert [o.kind for o in outs] == ["retry"] * (MAX_FETCH_ATTEMPTS - 1) + ["quarantined"]
    assert outs[-1].ack and outs[-1].error.code == "relay_unavailable"
    assert len(w.inbox.quarantined()) == 1 and w.b.store.list("inbox/attempts/") == []
    assert w.got == []


def test_a_transiently_failed_refresh_still_suppresses_the_next_one():
    calls = []

    def refresh(ace_id):
        calls.append(ace_id)
        raise ACEError("relay_unavailable", "down")

    w = World(refresh=refresh)
    w.a.identity.delegate(now=w.clock.now)
    assert w.inbox.receive(wire(w.packet())).kind == "retry"
    assert w.inbox.receive(wire(w.packet())).kind == "retry"
    assert calls == [w.a.id]
    w.clock.now += 30
    assert w.inbox.receive(wire(w.packet())).kind == "retry"
    assert calls == [w.a.id] * 2


def test_a_dropped_contact_never_moves_the_pin():
    w = World()
    before = w.b.peers.state(w.a.id).seq
    w.a.identity.delegate(now=w.clock.now)  # the pin is now behind: contact-candidate path
    seen = contact(w)
    w.inbox._see(seen["messageId"], w.a.id, seen["timestamp"])  # already processed
    assert w.inbox.receive(wire(seen)).kind == "duplicate"
    assert w.b.peers.state(w.a.id).seq == before
    w.clock.now += 30  # the next pin refresh is due
    w.inbox._replay._horizon = w.clock.now  # beyond the horizon
    out = w.inbox.receive(wire(contact(w)))
    assert out.kind == "dropped" and out.error.code == "replay_horizon"
    assert w.b.peers.state(w.a.id).seq == before
    w.clock.now += 30
    w.inbox._replay._horizon = 0
    assert w.inbox.receive(wire(contact(w))).kind == "delivered"
    assert w.b.peers.state(w.a.id).seq == before + 1
