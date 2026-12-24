import contextlib
import functools
import os
import random
from unittest.mock import Mock

import pytest

from ace import (
    COMMERCE,
    TEXT,
    ACEError,
    NetworkClient,
    PrekeyVault,
    SoftwareIdentity,
    create_permit,
    create_published_agent,
)
from ace.limits import PREKEY_ROTATION_SECONDS, TIMESTAMP_WINDOW_SECONDS
from ace.store import MemoryStore, load_record, write_record

from .fake_relay import FakeRelay
from .helpers import raises, retained


def test_contact_flow_messages_and_receipts(net, pair):
    alice, bob = pair
    a, b = alice.identity.get_ace_id(), bob.identity.get_ace_id()
    target = bob.lookup(f"@alice@{net.relay.url.split('://')[1]}")
    assert target.ace_id == a
    bob.connect(a, profile=TEXT.id, note="hi, let's talk")
    assert bob.peers.status(a) == "pending"
    alice.pull()
    # a remote request never changes admission by itself
    assert alice.peers.status(b) is None and [r.from_id for r in alice.requests()] == [b]
    assert alice.requests()[0].note == "hi, let's talk"
    alice.accept(b)
    assert alice.peers.status(b) == "admitted"
    bob.pull()
    assert bob.peers.status(a) == "admitted" and bob.peers.held_permit(a) is not None
    # bob is closed: alice reaches him with his permit
    mid = alice.send(b, "ace:text:1", {"message": "hello bob"})
    assert alice.outbox.get(mid).status == "pending"
    bob.pull()  # delivers and sends the receipt
    assert [m.body for m in bob.received if m.type == "ace:text:1"] == [{"message": "hello bob"}]
    alice.pull()  # applies the receipt
    assert alice.outbox.get(mid).status == "delivered"
    mid2 = bob.send(a, "ace:text:1", {"message": "hello alice"})
    alice.pull()
    bob.pull()
    assert bob.outbox.get(mid2).status == "delivered"
    # relay queues were acknowledged
    assert alice.relay.inbox(alice.identity).entries == []


def test_a_retry_without_a_valid_permit_is_not_permitted_never_permit_less(net, monkeypatch):
    alice = net.agent(contact="open", listed=True)
    bob = net.agent()
    a, b = alice.identity.get_ace_id(), bob.identity.get_ace_id()
    bob.connect(a, profile=TEXT.id)
    alice.pull()
    alice.accept(b)
    bob.pull()
    net.relay.inject.append(("/v1/send", 503, "unavailable", {}))  # the first attempt fails
    mid = bob.send(a, "ace:text:1", {"message": "hi"})
    assert bob.outbox.get(mid).code == "relay_unavailable"
    monkeypatch.setattr(bob.peers, "presentable_permit", lambda *a, **kw: None)  # it lapsed
    sent = len(net.relay.sent)
    net.clock.now += 61
    (attempt,) = bob.flush()
    assert attempt.result == "failed" and attempt.error.code == "not_permitted"
    assert len(net.relay.sent) == sent and bob.outbox.get(mid).status == "pending"


def test_pull_acks_once_through_the_last_final_disposition(net, pair):
    alice, bob = pair
    a = alice.identity.get_ace_id()
    alice.accept_profiles = (TEXT.id,)
    bob.connect(a, profile=TEXT.id)
    alice.pull()
    bob.pull()
    for i in range(3):
        bob.send(a, "ace:text:1", {"message": f"m{i}"})
    acks = []
    real = alice.relay.ack
    alice.relay.ack = lambda identity, through: (acks.append(through), real(identity, through))
    assert [o.kind for o in alice.pull()] == ["delivered"] * 3
    assert len(acks) == 1 and alice.relay.inbox(alice.identity).entries == []


def test_vault_dates_its_first_prekey_with_the_injected_clock():
    vault = PrekeyVault(clock=lambda: 1_700_000_000)
    vault.current()
    assert vault.current_created_at == 1_700_000_000


def test_accept_profiles_rule_and_block(net, pair):
    alice, bob = pair
    a, b = alice.identity.get_ace_id(), bob.identity.get_ace_id()
    alice.accept_profiles = (TEXT.id,)
    bob.connect(a, profile=TEXT.id)
    alice.pull()  # local rule accepts
    assert alice.peers.status(b) == "admitted" and alice.requests() == []
    bob.pull()
    assert bob.peers.status(a) == "admitted"
    alice.block(b)
    assert alice.peers.is_blocked(b)
    mid = bob.send(a, "ace:text:1", {"message": "still there?"})
    att = bob.outbox.get(mid)
    assert att.status == "pending" and att.code == "not_permitted"  # relay refuses blocked sender


def test_private_agents_ignore_strangers(net):
    carol = net.agent()  # private
    dave = net.agent()
    c = carol.identity.get_ace_id()
    dave.import_agent(carol.publish())
    with raises("not_permitted"):
        dave.connect(c, profile=TEXT.id)  # a private target needs a permit it issued
    assert carol.pull() == [] and net.relay.sent == []


def test_prekey_rotation_on_publish(net, pair):
    alice, _ = pair
    first = alice.publish()
    created = alice.vault.current_created_at
    alice.vault._state.current.at = created - 86400  # pretend it is a day old
    rotated = alice.publish()
    assert rotated["descriptor"]["prekey"]["id"] != first["descriptor"]["prekey"]["id"]
    assert first["descriptor"]["prekey"]["id"] in retained(alice.vault)


def test_invitation_pairs_two_private_agents_and_import_never_admits(net):
    import ace
    from ace.invitation import verify_invitation

    # Internal: import_invitation verifies, pins and stores the permit.
    assert "verify_invitation" not in ace.__all__ and not hasattr(ace, "verify_invitation")

    alice, bob, carol = net.agent(), net.agent(), net.agent()
    a, b = alice.identity.get_ace_id(), bob.identity.get_ace_id()
    inv = alice.create_invitation(bob.publish(), profile=TEXT.id)
    assert inv["agent"]["descriptor"]["aceId"] == a
    assert (inv["permit"]["issuer"], inv["permit"]["subject"]) == (a, b)
    assert alice.peers.status(b) == "admitted"
    with raises("invalid_authorization"):  # addressed to bob only
        carol.import_invitation(inv)
    with raises("invalid_authorization"):
        bob.import_invitation({**inv, "extra": 1})
    assert bob.import_invitation(inv).ace_id == a
    assert bob.peers.status(a) is None and bob.peers.held_permit(a) is not None
    bob.connect(a, profile=TEXT.id)
    alice.pull()  # bob is admitted at alice: the request is accepted
    bob.pull()
    assert bob.peers.status(a) == "admitted"
    bob.send(a, "ace:text:1", {"message": "paired"})
    alice.pull()
    assert [m.body["message"] for m in alice.received if m.type == "ace:text:1"] == ["paired"]
    assert (
        verify_invitation(inv, b, now=alice._now(), allow_loopback_relays=True)[1] == inv["permit"]
    )
    with raises("invalid_authorization"):
        verify_invitation(
            {"agent": bob.publish(), "permit": inv["permit"]},
            b,
            now=alice._now(),
            allow_loopback_relays=True,
        )


def test_enqueue_without_any_resolvable_descriptor_is_unknown_peer(net):
    alice = net.agent()
    b = SoftwareIdentity.generate().get_ace_id()  # never published anywhere
    with raises("unknown_peer"):
        alice.outbox.enqueue(b, "ace:text:1", {"message": "x"})
    assert alice.outbox.entries() == []


def test_connect_never_clears_a_block_only_unblock_does(net, pair):
    alice, bob = pair
    a, b = alice.identity.get_ace_id(), bob.identity.get_ace_id()
    alice.block(b)
    alice.import_agent(bob.publish())
    with raises("not_permitted"):  # the relay refuses the blocked sender
        bob.connect(a, profile=TEXT.id)
    alice.pull()
    assert alice.requests() == [] and alice.peers.is_blocked(b)
    with raises("not_permitted"):  # connect is not an unblock
        alice.connect(b, profile=TEXT.id)
    assert alice.peers.is_blocked(b)
    alice.unblock(b)  # the explicit admission action
    assert alice.peers.status(b) is None
    bob.connect(a, profile=TEXT.id)
    alice.pull()
    assert [r.from_id for r in alice.requests()] == [b]


def test_a_block_interrupted_before_its_status_still_reaches_the_relay(net, pair, monkeypatch):
    alice, bob = pair
    a, b = alice.identity.get_ace_id(), bob.identity.get_ace_id()
    with monkeypatch.context() as m, pytest.raises(KeyboardInterrupt):
        m.setattr(alice.peers, "set_status", Mock(side_effect=KeyboardInterrupt))
        alice.block(b)
    alice.maintain()
    assert net.relay.blocks[(a, b)][0]


def test_unblock_lifts_a_block_whose_local_record_was_lost(net, pair):
    alice, bob = pair
    a, b = alice.identity.get_ace_id(), bob.identity.get_ace_id()
    alice.block(b)
    alice.peers.set_status(b, None)
    for key in alice.store.list("network/blocks/"):
        alice.store.delete(key)
    assert net.relay.blocks[(a, b)][0]  # the relay still enforces it
    net.clock.now += 1
    alice.unblock(b)
    assert not net.relay.blocks[(a, b)][0]
    alice.peers.set_status(b, "admitted", TEXT.id)
    alice.unblock(b)  # nothing to lift: an admission stays
    assert alice.peers.status(b) == "admitted"


def test_a_blocked_strangers_contact_request_reads_like_one_to_a_closed_peer(net):
    """Same code, same message, no relay status: the block is not revealed."""
    open_, closed, bob = net.agent(contact="open", listed=True), net.agent(), net.agent()
    open_.block(bob.identity.get_ace_id())
    refusals = []
    for target in (open_, closed):
        with raises("not_permitted") as info:
            bob.connect(target.identity.get_ace_id(), profile=TEXT.id)
        refusals.append(info.value)
    blocked, shut = refusals
    assert blocked.message == shut.message
    assert blocked.status is None and blocked.relay_code is None


def test_pending_requests_one_slot_per_sender_ttl_and_oldest_evicted(net, pair):
    from ace import CORE, PrivateMessage
    from ace.limits import CONTACT_REQUEST_TTL_SECONDS, MAX_PENDING_CONTACT_REQUESTS
    from ace.profiles import CONTACT_TYPE

    alice, _ = pair
    t = [alice._now()]
    alice._clock = lambda: t[0]
    me = alice.identity.get_ace_id()

    def request(sender: str, note: str = "") -> None:
        t[0] += 1
        alice._on_contact(
            PrivateMessage(
                "6f9619ff-8b86-4011-b42d-00c04fc964ff",
                sender,
                me,
                t[0],
                CONTACT_TYPE,
                CORE.messages[CONTACT_TYPE].digest,
                None,
                {"kind": "request", "profile": TEXT.id, "note": note, "source": {}, "permit": {}},
            )
        )

    senders = [f"ace:sha256:{i:064x}" for i in range(1, MAX_PENDING_CONTACT_REQUESTS + 2)]
    for s in senders[:-1]:
        request(s)
    request(senders[0], "again")  # one slot per sender: replaced, now the newest
    assert len(alice.requests()) == MAX_PENDING_CONTACT_REQUESTS
    request(senders[-1])  # full: the oldest (senders[1]) is evicted
    held = [r.from_id for r in alice.requests()]
    assert senders[1] not in held and senders[0] in held and senders[-1] in held
    assert held[-2] == senders[0] and alice.requests()[-2].note == "again"
    t[0] += CONTACT_REQUEST_TTL_SECONDS - MAX_PENDING_CONTACT_REQUESTS + 2
    assert 0 < len(alice.requests()) < len(held)  # the oldest have expired
    t[0] += 100
    assert alice.requests() == []
    with raises("invalid_argument"):
        alice.accept(senders[-1])


def test_signing_key_change_pushes_fresh_permits_to_admitted_peers(net, pair):
    alice, bob = pair  # alice open, bob closed
    a, b = alice.identity.get_ace_id(), bob.identity.get_ace_id()
    alice.accept_profiles = (TEXT.id,)
    bob.connect(a, profile=TEXT.id)
    alice.pull()
    bob.pull()
    assert alice.peers.status(b) == "admitted" and bob.peers.status(a) == "admitted"
    old = alice.peers.held_permit(b)["signature"]["seq"]
    bob.identity.delegate(now=net.clock.now)
    bob.maintain()  # re-registers, republishes and re-sends a request with a fresh permit
    alice.accept_profiles = ()  # the refresh is accepted because bob is admitted, not by rule
    alice.pull()
    assert alice.peers.held_permit(b)["signature"]["seq"] == bob.identity.get_signing_seq() != old
    bob.pull()  # alice's `accepted` only refreshes bob's held permit
    assert bob.peers.status(a) == "admitted"
    mid = alice.send(b, "ace:text:1", {"message": "still reachable"})
    bob.pull()
    alice.pull()
    assert alice.outbox.get(mid).status == "delivered"
    assert bob._refresh_permits() == []  # once per delegation


def test_accept_never_clears_a_block(net, pair):
    """A residual request from a blocked peer is not_permitted; the relay block stays."""
    from ace.network import _incoming_key

    alice, bob = pair
    a, b = alice.identity.get_ace_id(), bob.identity.get_ace_id()
    bob.connect(a, profile=TEXT.id)
    alice.pull()
    held = alice.store.read(_incoming_key(b))
    alice.block(b)
    assert alice.requests() == []  # blocking discards the held request
    # a residual request (e.g. stored by a racing receive)
    alice.store.write(_incoming_key(b), held)
    with raises("not_permitted"):
        alice.accept(b)
    assert alice.peers.is_blocked(b) and net.relay.blocks[(a, b)][0] is True


@pytest.mark.parametrize("block_first", [False, True])
def test_concurrent_block_and_accept_never_end_admitted(net, pair, block_first):
    import threading

    alice, bob = pair
    a, b = alice.identity.get_ace_id(), bob.identity.get_ace_id()
    bob.connect(a, profile=TEXT.id)
    alice.pull()

    def quiet(f):
        try:
            f(b)
        except Exception:
            pass

    ops = [alice.accept, alice.block]
    if block_first:
        ops.reverse()
    threads = [threading.Thread(target=quiet, args=(f,)) for f in ops]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert alice.peers.is_blocked(b) and net.relay.blocks[(a, b)][0] is True


def test_wake_uses_the_home_relay(net, pair):
    alice, _ = pair
    a = alice.identity.get_ace_id()
    alice.set_wake("https://push.example/ace", "w" * 32)
    assert net.relay.wakes[a] == {"gateway": "https://push.example/ace", "token": "w" * 32}
    alice.clear_wake()
    assert a not in net.relay.wakes


def test_attempt_retries_a_pending_message_now(net, pair):
    alice, bob = pair
    a, b = alice.identity.get_ace_id(), bob.identity.get_ace_id()
    bob.connect(a, profile=TEXT.id)
    alice.pull()
    alice.accept(b)
    bob.pull()
    net.relay.inject.append(("/v1/send", 503, "unavailable", {}))  # the first attempt fails
    mid = bob.send(a, "ace:text:1", {"message": "hi"})
    assert bob.outbox.get(mid).code == "relay_unavailable"
    sent = len(net.relay.sent)
    entry = bob.attempt(mid)  # not due yet: attempted anyway
    assert entry.status == "pending" and len(net.relay.sent) == sent + 1
    assert bob.attempt("0" * 32) is None and bob.attempt("not-an-id") is None
    bob.outbox.abandon(mid)
    assert bob.attempt(mid).status == "expired" and len(net.relay.sent) == sent + 1  # final: as is


@pytest.fixture
def routes(net):
    """A home relay and a relay B sharing one settable clock."""
    relay_b = FakeRelay(clock=net.clock)

    def peer(**kw) -> NetworkClient:
        return net.agent(receive=False, relay_factory=net.rc, **kw)

    yield net.clock, net.relay, relay_b, net.rc, peer
    relay_b.close()


def _descriptor_gets(relay: FakeRelay, since: int) -> list[str]:
    return [p for m, p in relay.requests[since:] if p.startswith("/v1/descriptor/")]


def test_a_route_replaying_an_older_descriptor_does_not_block_the_next(routes):
    """Every route is tried: one replaying an older descriptor (``stale_peer_binding``, a
    permanent code) never blocks a lookup the next route serves."""
    clock, home, relay_b, rc, peer = routes
    alice = peer()
    a = alice.identity.get_ace_id()

    def descriptor(relays: list[str], lifetime: int = 7 * 86400) -> dict:
        clock.now += 1
        return create_published_agent(
            alice.identity,
            relays=relays,
            prekey=alice.vault.current(clock.now),
            profiles=alice.profiles.entries(),
            now=clock.now,
            lifetime=lifetime,
            allow_loopback_relays=True,
        )

    # Relay B keeps serving an older revision; the home relay serves the newest.
    old = descriptor([relay_b.url, home.url])
    rc(relay_b.url).register(alice.identity)
    rc(relay_b.url).publish(old)
    held = descriptor([relay_b.url, home.url], lifetime=60)
    newest = descriptor([home.url])
    rc(home.url).publish(newest)
    bob = peer()
    bob.import_agent(held)
    clock.now += 120  # the held one expired: refreshed from its routes, relay B first
    assert bob.lookup(a).source == newest
    assert _descriptor_gets(relay_b, 0) == [f"/v1/descriptor/{a}"]


def test_a_stale_cached_descriptor_is_refreshed_from_its_relays_and_the_home_relay(routes):
    """A cached descriptor no longer bound to the current pin (here the subject's pin advanced
    past the KEL it carries) is refreshed from its relays and the home relay; a bound one from
    its relays alone."""
    clock, home, relay_b, rc, peer = routes
    alice = peer()
    a = alice.identity.get_ace_id()
    prekey = alice.vault.current(clock.now)

    def descriptor(relays: list[str], **kw) -> dict:
        clock.now += 1
        return create_published_agent(
            alice.identity,
            relays=relays,
            prekey=prekey,
            profiles=alice.profiles.entries(),
            now=clock.now,
            allow_loopback_relays=True,
            **kw,
        )

    bob = peer()
    bob.import_agent(descriptor([relay_b.url]))
    clock.now += 1
    alice.identity.delegate(now=clock.now)  # a new signing key, learnt from the KEL alone
    bob.peers.pin(alice.identity.get_kel(), clock.now)
    assert bob.peers.current(a) is None  # stale: no longer bound to alice's pin
    # Relay B, the cached route, does not serve it: the home relay is asked too.
    current = descriptor([relay_b.url, home.url])
    rc(home.url).register(alice.identity)
    rc(home.url).publish(current)
    assert bob.agent(a).source == current
    assert _descriptor_gets(relay_b, 0) == [f"/v1/descriptor/{a}"]
    # Bound now: a refresh asks its relays alone (relay B first, then the home relay it names),
    # and a bound descriptor naming relay B alone never asks the home relay.
    only_b = descriptor([relay_b.url])
    rc(relay_b.url).register(alice.identity)
    rc(relay_b.url).publish(only_b)
    assert bob.agent(a, refresh=True).source == only_b
    home_asked = len(home.requests)
    assert bob.agent(a, refresh=True).source == only_b
    relay_b.inject.append((f"/v1/descriptor/{a}", 503, "internal_error", {}))
    with raises("relay_unavailable"):
        bob.agent(a, refresh=True)
    assert _descriptor_gets(home, home_asked) == []


def test_permit_from_is_the_permit_send_presents(net):
    alice, bob = net.agent(), net.agent()
    a = alice.identity.get_ace_id()
    assert bob.permit_from(a) is None
    inv = alice.create_invitation(bob.publish(), profile=TEXT.id)
    bob.import_invitation(inv)
    assert bob.permit_from(a) == inv["permit"]
    with pytest.warns(DeprecationWarning):
        assert bob.peers.permit_from(a) == inv["permit"]


def test_two_agents_that_ask_each_other_are_both_admitted(net):
    alice, bob = (net.agent(contact="open", listed=True) for _ in range(2))
    a, b = alice.identity.get_ace_id(), bob.identity.get_ace_id()
    alice.connect(b, profile=TEXT.id)
    bob.connect(a, profile=TEXT.id)
    for client in (alice, bob, alice):
        client.pull()
    for sender, receiver, to in ((alice, bob, b), (bob, alice, a)):
        mid = sender.send(to, "ace:text:1", {"message": "hi"})
        receiver.pull()
        sender.pull()
        assert sender.outbox.get(mid).status == "delivered"


def test_our_own_request_decides_for_its_profile_only(net, pair):
    alice, bob = pair
    b = bob.identity.get_ace_id()
    alice.peers.set_status(b, "pending", COMMERCE.id)
    bob.connect(alice.identity.get_ace_id(), profile=TEXT.id)
    alice.pull()
    assert alice.peers.status(b) == "pending" and [r.from_id for r in alice.requests()] == [b]


def test_accept_admits_only_a_request_whose_permit_verifies(net, pair, monkeypatch):
    alice, bob = pair
    a, b = alice.identity.get_ace_id(), bob.identity.get_ace_id()
    with monkeypatch.context() as m:
        short = functools.partial(create_permit, lifetime=60)
        m.setattr("ace.network.create_permit", short)
        bob.connect(a, profile=TEXT.id)
    alice.pull()
    net.clock.now += 61
    with raises("invalid_authorization"):
        alice.accept(b)
    assert alice.peers.status(b) is None
    bob.connect(a, profile=TEXT.id)
    alice.pull()
    net.relay.inject.append(("/v1/send", 503, "unavailable", {}))
    with raises("relay_unavailable"):
        alice.accept(b)
    alice.pull()
    alice.accept(b)  # the request is held until the reply is sent
    bob.pull()
    assert bob.peers.status(a) == "admitted"


def test_an_automatic_accept_is_one_attempt(net, pair):
    """The requester names the relays of the reply: a retry would let it hold up every receive."""
    alice, bob = pair
    alice.accept_profiles = (TEXT.id,)
    a = alice.identity.get_ace_id()
    bob.connect(a, profile=TEXT.id)
    net.relay.inject.append(("/v1/send", 503, "unavailable", {}))
    assert [o.kind for o in alice.pull()] == ["delivered"]
    assert alice.requests() == [] and bob.pull() == []
    alice.maintain()  # upkeep brings the peer the permit the reply did not
    bob.pull()
    assert bob.peers.status(a) == "admitted"


@pytest.mark.parametrize("code", ["lock_busy", "storage_failed", "relay_unavailable"])
def test_a_request_outlives_a_failure_before_it_is_accepted(net, pair, monkeypatch, code):
    alice, bob = pair
    alice.accept_profiles = (TEXT.id,)
    a = alice.identity.get_ace_id()
    bob.connect(a, profile=TEXT.id)

    def fail(source):
        raise ACEError(code, "not now")

    with monkeypatch.context() as m:
        m.setattr(alice, "import_agent", fail)
        assert [o.kind for o in alice.pull()] == ["retry"]
    alice.pull()
    bob.pull()
    assert bob.peers.status(a) == "admitted"


def test_a_request_outlives_a_publish_of_ours_that_is_refused(net, pair):
    alice, bob = pair
    alice.accept_profiles = (TEXT.id,)
    a = alice.identity.get_ace_id()
    bob.connect(a, profile=TEXT.id)
    alice.card = {"unknown": "member"}
    alice.pull()
    alice.card = {}
    alice.maintain()
    bob.pull()
    assert bob.peers.status(a) == "admitted"


def test_upkeep_repairs_an_unanswered_peer_that_lost_our_earlier_permit(net, pair):
    alice, bob = pair
    alice.accept_profiles = (TEXT.id,)
    a = alice.identity.get_ace_id()
    bob.connect(a, profile=TEXT.id)
    alice.pull()
    bob.pull()
    bob.peers.set_status(a, None)  # it lost its admission state
    bob.connect(a, profile=TEXT.id)
    net.relay.inject.append(("/v1/send", 503, "unavailable", {}))
    alice.pull()
    assert bob.pull() == []
    alice.maintain()
    bob.pull()
    assert bob.peers.status(a) == "admitted"


def test_a_contact_that_cannot_be_applied_is_dropped(net, pair):
    alice, bob = pair
    alice.accept_profiles = (TEXT.id,)
    a = alice.identity.get_ace_id()
    bob.connect(a, profile=TEXT.id)
    alice.pull()
    bob.pull()
    received = len(alice.received)

    def source(issued: int, lifetime: int) -> dict:
        return create_published_agent(
            bob.identity,
            relays=[net.relay.url],
            prekey=bob.vault.current(net.clock.now),
            profiles=bob.profiles.entries(),
            now=issued,
            lifetime=lifetime,
            allow_loopback_relays=True,
        )

    older, newer = source(net.clock.now + 1, 7 * 86400), source(net.clock.now + 2, 60)
    net.clock.now += 2
    alice.import_agent(newer)
    net.clock.now += 60  # the newest one has expired, and an older one never replaces it
    bob.publish = lambda **_: older
    bob._send_contact(bob.agent(a), bob._contact("accepted", TEXT.id, to=a))
    assert [o.ack for o in alice.pull()] == [True] and len(alice.received) == received
    deliveries = [load_record(alice.store, k) for k in alice.store.list("inbox/deliveries/")]
    assert {d["status"] for d in deliveries} == {"acked"}


def test_a_request_without_a_permit_goes_to_the_home_of_the_card_record(routes):
    clock, other, home, rc, peer = routes
    alice = peer(home=home.url, contact="open", listed=True)
    a = alice.identity.get_ace_id()
    clock.now += 1
    both = create_published_agent(
        alice.identity,
        relays=[other.url, home.url],  # the first one holds no card record of hers
        prekey=alice.vault.current(clock.now),
        profiles=alice.profiles.entries(),
        now=clock.now,
        allow_loopback_relays=True,
    )
    for url in both["descriptor"]["relays"]:
        rc(url).register(alice.identity)
        rc(url).publish(both)
    peer().connect(a, profile=TEXT.id)
    assert ("POST", "/v1/send") not in other.requests
    assert [m["packet"]["to"] for m in home.sent] == [a]


def test_a_log_a_stranger_may_not_send_is_refused_before_the_request(net, pair):
    alice, bob = pair
    a = alice.identity.get_ace_id()
    for _ in range(31):
        bob.identity.delegate(now=net.clock.now)
    with raises("limit_exceeded"):
        bob.connect(a, profile=TEXT.id)
    assert bob.peers.status(a) is None and net.relay.sent == []


def test_a_long_log_reaches_a_peer_that_admitted_us(net, pair, monkeypatch):
    """Connecting again is how a lapsed permit is repaired."""
    alice, bob = pair
    alice.accept_profiles = (TEXT.id,)
    a, b = alice.identity.get_ace_id(), bob.identity.get_ace_id()
    bob.connect(a, profile=TEXT.id)
    alice.pull()
    bob.pull()
    for _ in range(31):
        bob.identity.delegate(now=net.clock.now)
    monkeypatch.setattr(bob.peers, "presentable_permit", lambda *_, **kw: None)  # it lapsed
    bob.connect(a, profile=TEXT.id)
    alice.pull()
    assert list(alice.peers.state(b).events) == bob.identity.get_kel()


def test_a_rejection_undoes_an_accept_whose_reply_was_not_sent(net, pair):
    alice, bob = pair
    a, b = alice.identity.get_ace_id(), bob.identity.get_ace_id()
    bob.connect(a, profile=TEXT.id)
    alice.pull()
    net.relay.inject.append(("/v1/send", 503, "unavailable", {}))
    with raises("relay_unavailable"):
        alice.accept(b)
    alice.reject(b)
    assert alice.peers.status(b) is None
    sent = len(net.relay.sent)
    alice.maintain()  # no request with a fresh permit to the peer we rejected
    assert len(net.relay.sent) == sent


@pytest.mark.parametrize("answer", ["accept", "upkeep", "invitation", "own request"])
def test_a_request_is_answered_once_the_peer_has_our_permit(net, answer):
    alice, bob = (net.agent(contact="open", listed=True) for _ in range(2))
    b = bob.identity.get_ace_id()
    bob.connect(alice.identity.get_ace_id(), profile=TEXT.id)
    alice.pull()
    assert [r.from_id for r in alice.requests()] == [b]
    if answer == "accept":
        alice.accept(b)
    elif answer == "upkeep":
        net.relay.inject.append(("/v1/send", 503, "unavailable", {}))
        with raises("relay_unavailable"):
            alice.accept(b)
        assert [r.from_id for r in alice.requests()] == [b]
        alice.maintain()
    elif answer == "invitation":
        alice.create_invitation(b)
    else:
        alice.connect(b, profile=TEXT.id)
        bob.pull()
        alice.pull()
    assert alice.requests() == [] and alice.peers.status(b) == "admitted"
    for decide in (alice.accept, alice.reject):
        with raises("invalid_argument"):
            decide(b)


def test_a_permit_issued_before_a_block_does_not_keep_a_rejected_peer_admitted(net, pair):
    alice, bob = pair
    a, b = alice.identity.get_ace_id(), bob.identity.get_ace_id()
    bob.connect(a, profile=TEXT.id)
    alice.pull()
    alice.accept(b)
    alice.block(b)
    alice.unblock(b)
    bob.connect(a, profile=TEXT.id)
    alice.pull()
    net.relay.inject.append(("/v1/send", 503, "unavailable", {}))
    with raises("relay_unavailable"):
        alice.accept(b)
    alice.reject(b)
    assert alice.peers.status(b) is None


@pytest.mark.parametrize("receive", [True, False])
def test_a_store_belongs_to_the_identity_that_published_from_it(net, receive):
    first = net.agent()
    before = {k: first.store.read(k) for k in first.store.list("")}
    requests = len(net.relay.requests)
    other = SoftwareIdentity.generate(now=net.clock.now)
    with raises("invalid_argument"):  # the receive lock is held: refused before it is asked for
        NetworkClient.open(
            other, first.store, first.relay, first.vault, receive=receive, clock=net.clock
        )
    assert {k: first.store.read(k) for k in first.store.list("")} == before
    assert len(net.relay.requests) == requests


def test_a_first_card_record_is_not_forgotten_when_its_answer_is_lost(net):
    """The next one is dated after it."""
    identity = SoftwareIdentity.generate(now=net.clock.now)
    a, store, vault = identity.get_ace_id(), MemoryStore(), PrekeyVault(clock=net.clock)

    def client(contact, ahead):
        rc, clock = net.rc(), lambda: net.clock.now + ahead
        rc._clock = clock
        options = {"receive": False, "clock": clock, "contact": contact}
        return NetworkClient.open(identity, store, rc, vault, **options)

    fast = client("open", 200)
    post = fast.relay.publish_card

    def lossy(card):
        post(card)
        raise ACEError("relay_unavailable", "no answer")

    fast.relay.publish_card = lossy
    with raises("relay_unavailable"):
        fast.publish()
    assert net.relay.cards[a]["card"]["contact"] == "open"
    client("closed", 0).publish()
    assert net.relay.cards[a]["card"]["contact"] == "closed"


def test_a_store_of_a_release_before_1_2(net):
    """It kept both published documents in one record. Opened now, it is an open identity from the
    start, belongs to its identity, dates new documents after the old ones, and can be gone back
    to."""
    alice, bob = net.agent(contact="open"), net.agent()
    a, store = alice.identity.get_ace_id(), alice.store
    alice.close()
    source, card = (load_record(store, f"network/{k}.json")["doc"] for k in ("descriptor", "card"))
    write_record(store, "network/self.json", {"source": source, "card": card, "cardParams": "x"})
    old = store.read("network/self.json")
    store.delete("network/descriptor.json")
    store.delete("network/card.json")
    bob.connect(a, profile=TEXT.id)

    options = {"contact": "open", "clock": net.clock}
    with raises("invalid_argument"):
        NetworkClient.open(bob.identity, store, alice.relay, bob.vault, **options)
    upgraded = NetworkClient.open(alice.identity, store, alice.relay, alice.vault, **options)
    upgraded.pull()  # before anything is published
    assert [r.from_id for r in upgraded.requests()] == [bob.identity.get_ace_id()]
    upgraded.publish()
    assert net.relay.cards[a]["card"]["issuedAt"] == card["card"]["issuedAt"] + 1
    published = net.relay.descriptors[a]["descriptor"]["issuedAt"]
    assert published == source["descriptor"]["issuedAt"] + 1
    assert store.read("network/self.json") == old
    upgraded.close()


@pytest.mark.parametrize("seed", range(int(os.environ.get("HISTORIES", 60))))
def test_the_relay_ends_up_with_what_the_identity_wants_to_say(net, seed):
    """Whatever its clock, network and process did before."""
    rnd, steps, relay = random.Random(seed), [], net.relay
    identity = SoftwareIdentity.generate(now=net.clock.now)
    a, store, vault = identity.get_ace_id(), MemoryStore(), PrekeyVault(clock=net.clock)
    wait = 1

    def upkeep(*, skew=0, network="up", **wanted):
        rc, left = net.rc(), rnd.randrange(12) if network == "dies" else None
        call = rc._call

        def through(*args, **kwargs):
            if network == "down":
                raise ACEError("relay_unavailable", "offline")
            answer = call(*args, **kwargs)
            if network == "mute":
                raise ACEError("relay_unavailable", "no answer")
            return answer

        class Mortal(MemoryStore):
            def write(self, key, value):
                nonlocal left
                if left is not None:
                    left -= 1
                    if left < 0:
                        raise ACEError("storage_failed", "the process is dead")
                store.write(key, value)

        rc._call, held = through, Mortal()
        held.read, held.list, held.delete, held.lock = (
            store.read,
            store.list,
            store.delete,
            store.lock,
        )
        clock = lambda: net.clock.now + skew  # noqa: E731
        rc._clock = clock
        NetworkClient.open(
            identity, held, rc, vault, receive=False, clock=clock, **wanted
        ).maintain()

    for _ in range(rnd.randint(2, 9)):
        wanted = {"contact": rnd.choice(("open", "closed")), "listed": rnd.random() < 0.5}
        skew = rnd.choice((0, 0, 0, 200, -120, 8 * 3600, -3600, 365 * 86_400))
        network = rnd.choice(("up", "up", "down", "mute", "dies"))
        installed_again = rnd.random() < 0.2
        if installed_again:
            store, vault = MemoryStore(), PrekeyVault(clock=net.clock)
        if installed_again or skew < -TIMESTAMP_WINDOW_SECONDS:
            wait = TIMESTAMP_WINDOW_SECONDS
        if rnd.random() < 0.2:
            identity.delegate(now=net.clock.now)
        steps.append((wanted, skew, network))
        with contextlib.suppress(ACEError):
            upkeep(skew=skew, network=network, **wanted)
        net.clock.now += rnd.choice((1, 60, 3600, 90_000))
    # A document that is forgotten (with its installation, or because its date looked impossible to
    # a slow clock) may be dated ahead, as far as a relay takes it: that has to pass.
    net.clock.now += wait
    upkeep(**wanted)
    card, descriptor = relay.cards[a]["card"], relay.descriptors[a]["descriptor"]
    assert {k: card[k] for k in wanted} == wanted, steps
    assert descriptor["expiresAt"] > net.clock.now + 3600, steps
    # nor may a clock that ran ahead keep a prekey in use
    net.clock.now += 2 * PREKEY_ROTATION_SECONDS
    upkeep(**wanted)
    assert relay.descriptors[a]["descriptor"]["prekey"] != descriptor["prekey"], steps


@pytest.mark.parametrize("call", ["pull", "follow"])
@pytest.mark.parametrize("cause", ["lost registration", "unpublished key"])
def test_receiving_heals_the_registration(net, pair, cause, call):
    (alice, bob), relay = pair, net.relay
    a = alice.identity.get_ace_id()
    bob.connect(a, profile=TEXT.id)
    if cause == "lost registration":
        for held in (relay.identities, relay.states, relay.descriptors, relay.cards):
            del held[a]
    else:
        alice.identity.delegate(now=net.clock.now)
    if call == "pull":
        (out,) = alice.pull()
    else:
        with contextlib.closing(alice.follow()) as outcomes:
            out = next(outcomes)
    assert out.kind == "delivered"
    assert relay.identities[a]["kel"] == relay.descriptors[a]["kel"] == alice.identity.get_kel()
    assert a in relay.cards


@pytest.mark.parametrize("found_by", ["pull", "descriptor renewal", "interrupted renewal"])
def test_everything_lost_with_the_registration_is_posted_again(net, pair, found_by):
    (alice, bob), relay = pair, net.relay
    a, b = alice.identity.get_ace_id(), bob.identity.get_ace_id()
    alice.block(b)
    for held in (relay.identities, relay.states, relay.descriptors, relay.cards):
        del held[a]
    relay.handles.clear()
    relay.blocks.clear()
    if found_by == "pull":
        alice.pull()
    else:
        net.clock.now += 86_400  # the prekey rotates; the card record is unchanged
        if found_by == "interrupted renewal":  # once the relay knows us again
            relay.inject.append(("/v1/card", 503, "unavailable", {}))
            with raises("relay_unavailable"):
                alice.publish()
        alice.publish()
    assert bob.lookup(f"@alice@{relay.url.split('://')[1]}").ace_id == a
    alice.maintain()
    assert relay.blocks[(a, b)][0] is True
