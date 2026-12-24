import json
import os

from ace import (
    TEXT,
    ACEError,
    PrekeyVault,
    _xwing,
    create_packet,
    decode_content,
    decode_packet,
    decrypt_packet,
    encode_content,
)
from ace.prekeys import Prekey, prekey_id
from tests.helpers import prekey_public_key, wire
from tests.test_inbox import TEXT_DIGEST

RECEIPT = "ace:receipt:1"


def _pair(net, *, b_vault=None):
    """A connects, B (open, listed) accepts: both admitted, nothing held yet."""
    alice = net.agent()
    bob = net.agent(vault=b_vault, contact="open", listed=True)
    a, b = alice.identity.get_ace_id(), bob.identity.get_ace_id()
    alice.connect(b, profile=TEXT.id)
    bob.pull()
    bob.accept(a)
    alice.pull()
    assert alice.peers.status(b) == "admitted" and bob.peers.status(a) == "admitted"
    return net.clock, alice, bob, a, b


def _id(c):
    return c.identity.get_ace_id()


def _pin(holder, peer):
    return holder.peers.state(peer).last_hash


def _since(relay, n, frm, to):
    """Packets accepted by the relay since index ``n``, from ``frm`` to ``to``."""
    return [
        decode_packet(s["packet"])
        for s in relay.sent[n:]
        if s["packet"]["from"] == _id(frm) and s["packet"]["to"] == _id(to)
    ]


def _content(p, recipient, now):
    return decode_content(decrypt_packet(p, recipient.vault, now))


def _offered(p, recipient, now):
    """The peer prekey ID a packet carries (decrypted by its recipient)."""
    return prekey_id(_content(p, recipient, now)["prekey"])


def _ratchet(relay, clock, alice, bob, a, b):
    """m1 A→B, receipt, m2 A→B (to B's offered key), receipt. Returns the relay index at start
    and the ID B offered A in its first receipt."""
    start = len(relay.sent)
    m1 = alice.send(b, "ace:text:1", {"message": "m1"})
    (p1,) = _since(relay, start, alice, bob)
    assert p1.prekey_id == bob.vault.current().id  # A holds nothing yet: B's published prekey
    n = len(relay.sent)
    bob.pull()
    (r1,) = _since(relay, n, bob, alice)
    assert _content(r1, alice, clock.now)["type"] == RECEIPT
    assert r1.prekey_id == alice.vault.current().id
    offered = _offered(r1, alice, clock.now)
    alice.pull()
    assert alice.outbox.get(m1).status == "delivered"
    n = len(relay.sent)
    m2 = alice.send(b, "ace:text:1", {"message": "m2"})
    (p2,) = _since(relay, n, alice, bob)
    assert p2.prekey_id == offered != bob.vault.current().id
    bob.pull()
    alice.pull()
    assert alice.outbox.get(m2).status == "delivered"
    assert [m.body["message"] for m in bob.received if m.type == "ace:text:1"] == ["m1", "m2"]
    return start, offered


def test_ratchet_ping_pong(net):
    relay = net.relay
    clock, alice, bob, a, b = _pair(net)
    _, offered = _ratchet(relay, clock, alice, bob, a, b)
    # B's vault: the offered key is now in use (opens for A only) and a new one is offered
    assert bob.vault.open(offered, clock.now, sender=a) is not None
    assert bob.vault.offer(a, clock.now).id != offered


def test_receipt_uses_published_prekey(net):
    relay = net.relay
    clock, alice, bob, a, b = _pair(net)
    start, _ = _ratchet(relay, clock, alice, bob, a, b)
    reply = bob.send(a, "ace:text:1", {"message": "back"})  # B holds A's offered key now
    alice.pull()
    bob.pull()
    assert bob.outbox.get(reply).status == "delivered"
    receipts = 0
    for sender, recipient in ((alice, bob), (bob, alice)):
        for p in _since(relay, start, sender, recipient):
            if _content(p, recipient, clock.now)["type"] == RECEIPT:
                receipts += 1
                assert p.prekey_id == recipient.vault.current().id
    assert receipts == 3


def test_retry_uses_published_prekey(net):
    relay = net.relay
    clock, alice, bob, a, b = _pair(net)
    _, offered = _ratchet(relay, clock, alice, bob, a, b)
    n = len(relay.sent)
    mid = alice.send(b, "ace:text:1", {"message": "m3"})  # B offline: nothing pulled
    clock.now += 61
    alice.attempt(mid)
    first, second = _since(relay, n, alice, bob)
    assert first.prekey_id != bob.vault.current().id  # the held key (B's newest offer)
    assert "admission" not in _content(first, bob, clock.now)
    assert second.prekey_id == bob.vault.current().id
    assert "admission" in _content(second, bob, clock.now)


def test_reinstall_recovers_on_second_attempt(net):
    relay = net.relay
    clock, alice, bob, a, b = _pair(net)
    _ratchet(relay, clock, alice, bob, a, b)
    bob.close()
    clock.now += 5
    bob = net.agent(bob.identity, contact="open", listed=True)
    assert bob.peers.get(a) is None
    mid = alice.send(b, "ace:text:1", {"message": "m3"})
    n = len(relay.sent)
    (out,) = bob.pull()
    assert out.kind == "dropped" and _since(relay, n, bob, alice) == []  # no receipt
    clock.now += 61
    (attempt,) = alice.flush()
    assert attempt.result == "sent"
    (out,) = bob.pull()
    assert out.kind == "delivered" and bob.peers.status(a) == "admitted"
    assert bob.vault.held(a, _pin(bob, a), clock.now) is not None  # recorded by the recovery path
    alice.pull()
    assert alice.outbox.get(mid).status == "delivered"


def test_reorder_keeps_newer_held_key(net):
    clock, alice, bob, a, b = _pair(net)
    t = clock.now
    keys = [prekey_public_key(bytes([i]) * 32) for i in (1, 2)]
    for ts, key in ((t + 10, keys[0]), (t + 5, keys[1])):
        plain = encode_content("ace:text:1", TEXT_DIGEST, {"message": "x"}, prekey=key)
        p = create_packet(alice.identity, b, bob.vault.current(), plain, timestamp=ts)
        assert bob.inbox.receive(wire(p)).kind == "delivered"
    assert bob.vault.held(a, _pin(bob, a), t).id == prekey_id(keys[0])


def test_unknown_prekey_on_held_key_drops_it(net, tmp_path):
    relay = net.relay
    path = tmp_path / "bob-prekeys.json"
    clock, alice, bob, a, b = _pair(net, b_vault=PrekeyVault(path))
    _ratchet(relay, clock, alice, bob, a, b)
    held = alice.vault.held(b, _pin(alice, b), clock.now)
    assert held is not None
    doc = json.loads(path.read_bytes())  # B loses its peer state
    doc["peers"] = {}
    fd = os.open(path, os.O_WRONLY | os.O_TRUNC)
    with os.fdopen(fd, "w") as f:
        json.dump(doc, f)
    clock.now += 1
    n = len(relay.sent)
    mid = alice.send(b, "ace:text:1", {"message": "m3"})
    (first,) = _since(relay, n, alice, bob)
    assert first.prekey_id == held.id
    (out,) = bob.pull()
    assert out.kind == "rejected" and out.error.code == "unknown_prekey"
    alice.pull()
    assert alice.outbox.get(mid).refresh
    # the rejection carried B's new offer, which replaced the rejected key
    assert alice.vault.held(b, _pin(alice, b), clock.now).id != held.id
    n = len(relay.sent)
    (attempt,) = alice.flush()
    assert attempt.result == "sent"
    (retry,) = _since(relay, n, alice, bob)
    assert retry.prekey_id == bob.vault.current().id
    bob.pull()
    alice.pull()
    assert alice.outbox.get(mid).status == "delivered"

    # a rejection naming the key still held drops it before the retry chooses
    n = len(relay.sent)
    mid = alice.send(b, "ace:text:1", {"message": "m4"})
    (first,) = _since(relay, n, alice, bob)
    held = alice.vault.held(b, _pin(alice, b), clock.now)
    assert first.prekey_id == held.id
    alice.outbox.settle(mid, "rejected", "unknown_prekey", sender=b, prekey=held.id)
    n = len(relay.sent)
    alice.flush()
    (retry,) = _since(relay, n, alice, bob)
    assert retry.prekey_id == bob.vault.current().id
    assert alice.vault.held(b, _pin(alice, b), clock.now) is None


def test_held_key_with_all_zero_x25519_half(net):
    """An all-zero X25519 half is a valid X-Wing key (no added X25519 checks), so the first attempt
    goes to it; B answers ``unknown_prekey`` and the retry uses the published key."""
    relay = net.relay
    clock, alice, bob, a, b = _pair(net)
    _ratchet(relay, clock, alice, bob, a, b)
    pin = _pin(alice, b)
    real = alice.vault.held(b, pin, clock.now).public_key
    low_order = real[:-32] + bytes(32)
    alice.vault.drop_held(b)
    alice.vault.hold(b, Prekey(prekey_id(low_order), low_order), clock.now, pin)
    n = len(relay.sent)
    mid = alice.send(b, "ace:text:1", {"message": "m3"})
    (first,) = _since(relay, n, alice, bob)
    assert first.prekey_id == prekey_id(low_order)
    (out,) = bob.pull()
    assert out.kind == "rejected" and out.error.code == "unknown_prekey"
    alice.pull()
    assert alice.outbox.get(mid).refresh
    n = len(relay.sent)
    (attempt,) = alice.flush()
    assert attempt.result == "sent"
    (retry,) = _since(relay, n, alice, bob)
    assert retry.prekey_id == bob.vault.current().id
    assert alice.vault.held(b, pin, clock.now) is None
    bob.pull()
    alice.pull()
    assert alice.outbox.get(mid).status == "delivered"


def test_held_key_failing_the_mlkem_modulus_check_falls_back_to_published(net):
    """A held key whose ML-KEM half fails pyca's modulus check cannot be encapsulated to
    (``invalid_argument``, never an outage): it is dropped and the same first attempt goes to
    the published prekey."""
    relay = net.relay
    clock, alice, bob, a, b = _pair(net)
    _ratchet(relay, clock, alice, bob, a, b)
    pin = _pin(alice, b)
    real = alice.vault.held(b, pin, clock.now).public_key
    bad = b"\xff\xff" + real[2:]  # the first 12-bit coefficient is 0xfff >= q
    try:
        _xwing.encapsulate(bad)
    except ACEError as exc:
        assert exc.code == "invalid_argument"
    else:
        raise AssertionError("encapsulated to a key failing the modulus check")
    alice.vault.drop_held(b)
    alice.vault.hold(b, Prekey(prekey_id(bad), bad), clock.now, pin)
    n = len(relay.sent)
    mid = alice.send(b, "ace:text:1", {"message": "m3"})
    (first,) = _since(relay, n, alice, bob)
    assert first.prekey_id == bob.vault.current().id
    assert alice.vault.held(b, pin, clock.now) is None
    assert alice.outbox.get(mid).attempts == 1
    (out,) = bob.pull()
    assert out.kind == "delivered"
    alice.pull()
    assert alice.outbox.get(mid).status == "delivered"


def test_block_drops_held_key(net):
    relay = net.relay
    clock, alice, bob, a, b = _pair(net)
    _ratchet(relay, clock, alice, bob, a, b)
    pin = _pin(alice, b)
    assert alice.vault.held(b, pin, clock.now) is not None
    alice.block(b)
    assert alice.vault.held(b, pin, clock.now) is None


def test_contact_packets_record_no_held_key(net):
    clock, alice, bob, a, b = _pair(net)
    assert alice.vault.held(b, _pin(alice, b), clock.now) is None
    assert bob.vault.held(a, _pin(bob, a), clock.now) is None
    assert isinstance(bob.vault.offer(a, clock.now), Prekey)
