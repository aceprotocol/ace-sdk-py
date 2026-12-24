import itertools
import json
import threading

import pytest

from ace import (
    CORE,
    DELEGATION,
    TEXT,
    ACEError,
    MemoryStore,
    NetworkClient,
    Outbox,
    PeerStore,
    PrekeyVault,
    Profiles,
    RelayClient,
    SoftwareIdentity,
    create_delegation_credential,
    create_packet,
    create_permit,
    create_published_agent,
    encode_content,
    sha256_hex,
)
from ace.identity import sign_claims
from tests.helpers import NOW, PEER_PREKEY, Clock, raises, wire
from tests.test_inbox import World

CONTACT_DIGEST = CORE.messages["ace:contact:1"].digest


def _pause_decision_lock(monkeypatch, store):
    """Stop just before the receiving thread takes the shared admission-decision lock."""
    ready, resume = threading.Event(), threading.Event()
    real = store.lock

    def lock(name, timeout=10.0):
        if name == "network-blocks" and threading.current_thread().name == "contact-race":
            ready.set()
            assert resume.wait(10)
        return real(name, timeout)

    monkeypatch.setattr(store, "lock", lock)
    return ready, resume


@pytest.mark.parametrize("kind", ["accepted", "rejected", "request"])
def test_contact_cannot_undo_a_block_completed_by_another_client(net, pair, monkeypatch, kind):
    alice, bob = pair
    a, b = alice.identity.get_ace_id(), bob.identity.get_ace_id()
    source = alice.publish()
    bob.import_agent(source)
    bob.peers.set_status(a, "pending", TEXT.id)
    body = {"kind": kind, "profile": TEXT.id, "note": "", "source": source}
    if kind != "rejected":
        body["permit"] = create_permit(alice.identity, b, now=net.clock.now)
    packet = create_packet(
        alice.identity,
        b,
        bob.vault.current(),
        encode_content("ace:contact:1", CONTACT_DIGEST, body, prekey=PEER_PREKEY),
        timestamp=bob._now(),
    )
    actor = NetworkClient.open(
        bob.identity, bob.store, bob.relay, bob.vault, receive=False, clock=net.clock
    )
    ready, resume = _pause_decision_lock(monkeypatch, bob.store)
    outcomes, errors = [], []

    def receive():
        try:
            outcomes.append(bob.inbox.receive(wire(packet)))
        except BaseException as exc:
            errors.append(exc)

    worker = threading.Thread(target=receive, name="contact-race")
    worker.start()
    try:
        assert ready.wait(10)
        actor.block(a)
        assert bob.peers.is_blocked(a)
    finally:
        resume.set()
        worker.join(10)
        actor.close()
    assert not worker.is_alive() and not errors
    assert outcomes[0].ack
    assert bob.peers.is_blocked(a)
    assert bob.requests() == [] and bob.peers.held_permit(a) is None


def test_connect_rechecks_a_block_after_resolving_the_contact(net, pair, monkeypatch):
    alice, bob = pair
    a = alice.identity.get_ace_id()
    actor = NetworkClient.open(
        bob.identity, bob.store, bob.relay, bob.vault, receive=False, clock=net.clock
    )
    ready, resume = _pause_decision_lock(monkeypatch, bob.store)
    errors = []

    def connect():
        try:
            bob.connect(a, profile=TEXT.id)
        except BaseException as exc:
            errors.append(exc)

    worker = threading.Thread(target=connect, name="contact-race")
    worker.start()
    try:
        assert ready.wait(10)
        actor.block(a)
    finally:
        resume.set()
        worker.join(10)
        actor.close()
    assert not worker.is_alive()
    assert len(errors) == 1 and isinstance(errors[0], ACEError)
    assert errors[0].code == "not_permitted" and bob.peers.is_blocked(a)


def test_receipt_failures_share_persistent_fetch_budget_and_release_the_queue(net, pair):
    alice, bob = pair
    a = alice.identity.get_ace_id()
    alice.accept_profiles = (TEXT.id,)
    bob.connect(a, profile=TEXT.id)
    alice.pull()
    bob.pull()
    first = bob.send(a, "ace:text:1", {"message": "first"})
    second = bob.send(a, "ace:text:1", {"message": "second"})
    attempts = []

    def reply(out):
        attempts.append(out)
        if len(attempts) <= 3:
            raise ACEError("relay_unavailable", "sender relay unreachable")

    alice._reply = reply
    assert [o.kind for o in alice.pull()] == ["retry"]
    assert len(alice.store.list("inbox/attempts/")) == 1
    received = alice.received
    alice.close()
    restarted = NetworkClient.open(
        alice.identity,
        alice.store,
        alice.relay,
        alice.vault,
        on_message=received.append,
        clock=net.clock,
    )
    restarted._reply = reply
    try:
        assert [o.kind for o in restarted.pull()] == ["retry"]
        assert len(net.relay.streams[a]) == 2
        # the message was processed: its last receipt failure acks it without a quarantine
        # record; the sender's retry would get a duplicate's receipt
        assert [o.kind for o in restarted.pull()] == ["duplicate", "delivered"]
        assert restarted.relay.inbox(restarted.identity).entries == []
        assert restarted.inbox.quarantined() == []
        assert restarted.store.list("inbox/attempts/") == []
        assert [m.message_id for m in received if m.type == "ace:text:1"] == [first, second]
    finally:
        restarted.close()


def test_successful_receipt_clears_previous_transport_failures(net, pair):
    alice, bob = pair
    a = alice.identity.get_ace_id()
    alice.accept_profiles = (TEXT.id,)
    bob.connect(a, profile=TEXT.id)
    alice.pull()
    bob.pull()
    bob.send(a, "ace:text:1", {"message": "hi"})
    real = alice._reply

    def fail(out):
        raise ACEError("relay_unavailable", "temporary")

    alice._reply = fail
    assert alice.pull()[0].kind == "retry"
    alice._reply = real
    assert alice.pull()[0].kind == "duplicate"
    assert alice.store.list("inbox/attempts/") == []
    assert alice.inbox.quarantined() == []


def test_relay_send_refuses_a_permit_for_another_packet():
    clock = Clock()
    a, b, c = (SoftwareIdentity.generate(now=clock.now) for _ in range(3))
    vault = PrekeyVault()
    pkt = create_packet(
        a,
        b.get_ace_id(),
        vault.current(clock.now),
        encode_content(
            "ace:text:1", TEXT.messages["ace:text:1"].digest, {"message": "x"}, prekey=PEER_PREKEY
        ),
        timestamp=clock.now,
    )
    wrong = create_permit(
        c, a.get_ace_id(), now=clock.now
    )  # issued by someone other than packet.to
    with raises("invalid_argument"):
        RelayClient("https://relay.example").send(pkt, wrong)


def test_lookup_never_presents_a_permit_without_the_issuers_descriptor(net, pair):
    alice, bob = pair
    bob.peers.save_permit(create_permit(alice.identity, bob.identity.get_ace_id()))
    # descriptors resolve anonymously by ACE ID: a permit is never presented for resolution
    assert not hasattr(RelayClient, "resolve")
    a = alice.identity.get_ace_id()
    assert bob.lookup(a).ace_id == a
    assert bob.agent(a, refresh=True).ace_id == a
    assert all(path != "/v1/descriptor/resolve" for _, path in net.relay.requests)


def test_unpinned_admitted_peer_contact_is_authenticated_by_its_source():
    w = World(admitted=False)
    w.b.peers.set_status(w.a.id, "pending", "ace:text:1")
    assert w.b.peers.state(w.a.id) is None
    body = {
        "kind": "accepted",
        "profile": "ace:text:1",
        "note": "",
        "source": w.a.source(profiles=[TEXT.descriptor()]),
        "permit": create_permit(w.a.identity, w.b.id, now=w.clock.now),
    }
    out = w.inbox.receive(wire(w.packet("ace:contact:1", body, CONTACT_DIGEST)))
    assert out.kind == "delivered" and out.message.body["kind"] == "accepted"


def test_corrupt_peer_record_fails_closed():
    w = World()
    w.b.store.write(f"peers/{sha256_hex(w.a.id)}.json", b'{"version":1,"aceId":"x"}')
    with raises("storage_failed"):
        w.b.peers.is_admitted(w.a.id)
    out = w.inbox.receive(wire(w.packet()))
    assert out.kind == "retry" and not out.ack


def test_outbox_merges_an_unknown_prekey_receipt_during_flight_and_refuses_corrupt_entries():
    w = World()
    outbox, clock = w.outbox, w.clock
    mid = outbox.enqueue(w.b.id, "ace:text:1", {"message": "x"})
    agent = w.a.peers.agent(w.b.id)
    outbox.deliver(mid, lambda p, a: None, lambda to, refresh: agent)
    rejected = outbox.get(mid).prekey
    clock.now += 60

    def transport(
        packet, a
    ):  # the receipt for the first attempt arrives while this one is in flight
        outbox.settle(mid, "rejected", "unknown_prekey", sender=w.b.id, prekey=rejected)

    outbox.deliver(mid, transport, lambda to, refresh: agent)
    e = outbox.get(mid)
    assert (
        e.refresh
        and e.prekey == rejected
        and e.code == "unknown_prekey"
        and e.next_attempt_at <= clock.now
    )
    w.a.store.write(f"outbox/{sha256_hex(mid)}.json", b'{"version":1,"messageId":5}')
    with raises("storage_failed"):
        outbox.entries()


def test_send_only_client_takes_no_receive_lock(net):
    a = net.agent()
    sender = NetworkClient.open(
        a.identity, a.store, a.relay, a.vault, receive=False, clock=net.clock
    )
    assert sender.inbox is None
    with raises("invalid_argument"):
        sender.pull()
    sender.publish()
    sender.close()


def test_registration_timestamp_is_persisted_across_clients(relay):
    identity = SoftwareIdentity.generate()
    store = MemoryStore()
    c1 = RelayClient(relay.url, allow_loopback=True, store=store)
    c2 = RelayClient(relay.url, allow_loopback=True, store=store)
    c1.register(identity)
    (key,) = store.list("relay/registration/")
    first = json.loads(store.read(key))["timestamp"]
    c2.register(identity)  # another client in the same second: still strictly increasing
    assert json.loads(store.read(key))["timestamp"] > first


def test_directory_skips_entries_failing_verification_or_the_query(net, pair, monkeypatch):
    alice, bob = pair
    good = bob.relay.card(alice.identity.get_ace_id()).bundle
    forged = json.loads(json.dumps(good))
    forged["card"]["card"] = {"description": "Mallory"}  # changed after signing
    unlisted = bob.relay.card(bob.identity.get_ace_id()).bundle  # valid but not listed
    page = {"cards": [forged, unlisted, good], "cursor": None}
    monkeypatch.setattr(bob.relay, "_call", lambda *a, **k: page)
    cards, _ = bob.relay.directory()
    assert [x.ace_id for x in cards] == [alice.identity.get_ace_id()]  # the bad entries are skipped
    assert bob.relay.directory(tag="absent")[0] == []  # not carrying the tag


def test_contact_profile_and_errors_are_core():
    assert Profiles().message_digest("ace:contact:1") == CONTACT_DIGEST
    with pytest.raises(ACEError):
        Outbox(SoftwareIdentity.generate(), MemoryStore(), Profiles(), vault=PrekeyVault()).enqueue(
            "ace:sha256:" + "1" * 64, "ace:receipt:1", {}
        )


def test_packet_naming_an_older_delegation_than_the_pin_is_dropped_without_refresh():
    w = World()
    old = w.packet()  # signed under a's first delegation
    w.a.identity.delegate(now=w.clock.now)
    w.b.peers.pin(w.a.identity.get_kel())
    out = w.inbox.receive(wire(old))
    assert out.kind == "dropped" and out.error.code == "stale_peer_binding"
    assert w.refreshes == [] and w.got == []


def test_stranger_contact_is_checked_against_an_existing_pin():
    w = World(admitted=False, contact="open")

    def request():
        body = {
            "kind": "request",
            "profile": "ace:text:1",
            "note": "",
            "source": w.a.source(profiles=[TEXT.descriptor()]),
            "permit": create_permit(w.a.identity, w.b.id, now=w.clock.now),
        }
        return w.packet("ace:contact:1", body, CONTACT_DIGEST)

    stale = request()
    w.a.identity.delegate(now=w.clock.now)
    w.b.peers.pin(w.a.identity.get_kel())  # imported, not admitted: still a stranger
    out = w.inbox.receive(wire(stale))
    assert out.kind == "dropped" and out.error.code == "stale_peer_binding"
    assert w.inbox.receive(wire(request())).kind == "delivered"


def test_pinned_kel_must_name_the_record_identity():
    w = World()
    other = SoftwareIdentity.generate()
    key = f"peers/{sha256_hex(w.a.id)}.json"
    rec = json.loads(w.b.store.read(key))
    rec["kel"] = other.get_kel()
    w.b.store.write(key, json.dumps(rec).encode())
    with raises("storage_failed"):
        w.b.peers.state(w.a.id)


def test_a_contact_from_a_pinned_peer_cannot_carry_another_identity_as_source():
    from tests.helpers import Party

    w = World()
    m = Party(w.clock)
    body = {
        "kind": "request",
        "profile": "ace:text:1",
        "note": "",
        "source": m.source(profiles=[TEXT.descriptor()]),
        "permit": create_permit(w.a.identity, w.b.id, now=w.clock.now),
    }
    out = w.inbox.receive(wire(w.packet("ace:contact:1", body, CONTACT_DIGEST)))
    assert out.kind == "dropped" and out.error.code in ("invalid_authorization", "kel_conflict")


def test_receipt_from_another_peer_does_not_settle_the_entry():
    w = World()
    mid = w.outbox.enqueue(w.b.id, "ace:text:1", {"message": "x"})
    w.outbox.settle(mid, "delivered", sender=SoftwareIdentity.generate().get_ace_id())
    assert w.outbox.get(mid).status == "pending"
    w.outbox.settle(mid, "delivered", sender=w.b.id)
    assert w.outbox.get(mid).status == "delivered"


def test_a_rotated_holders_older_issued_descriptor_replaces_the_superseded_keys_one():
    from tests.helpers import NOW, Party

    clock = Clock()
    holder, viewer = Party(clock), Party(clock)
    attacker = PrekeyVault()
    # the old signing key (compromised) publishes an attacker prekey at the top of the skew window
    evil = holder.source(prekey=attacker.current(NOW), now=NOW + 300)
    holder.identity.delegate(now=NOW + 1)
    clock.now = NOW + 2
    viewer.peers.adopt(evil, NOW)
    viewer.peers.adopt(holder.source(), clock.now)  # smaller issuedAt, newer KEL: replaces
    assert viewer.peers.agent(holder.id).prekey.id == holder.vault.current().id
    ob = Outbox(viewer.identity, viewer.store, Profiles(), vault=viewer.vault, clock=clock)
    mid = ob.enqueue(holder.id, "ace:text:1", {"message": "hi"})
    ob.deliver(mid, lambda p, ag: None, lambda ace_id, refresh=False: viewer.peers.agent(ace_id))
    assert ob.get(mid).prekey == holder.vault.current().id != attacker.current().id


def test_a_kel_adopted_elsewhere_makes_the_cached_descriptor_stale(net, pair):
    alice, bob = pair  # alice open, bob closed
    a, b = alice.identity.get_ace_id(), bob.identity.get_ace_id()
    alice.accept_profiles = (TEXT.id,)
    bob.connect(a, profile=TEXT.id)
    alice.pull()
    bob.pull()
    old_prekey = bob.vault.current().id
    # bob changes signing key; alice learns the new KEL through another path (not a descriptor)
    bob.identity.delegate(now=net.clock.now)
    bob.relay.register(bob.identity)
    alice.peers.pin(bob.identity.get_kel())
    assert alice.peers.agent(b) is None and alice.peers.cached(b).prekey.id == old_prekey
    # bob has not republished: refreshing fails, and the stale descriptor is never used
    posted = []
    real_post = alice._post
    alice._post = lambda packet, agent, *rest, **_: (  # a retry also passes ``admission``
        posted.append(packet),
        real_post(packet, agent, *rest),
    )
    with raises("not_permitted"):  # bob's permit is from his superseded key
        alice.send(b, "ace:text:1", {"message": "hi"})
    mid = alice.outbox.enqueue(b, "ace:text:1", {"message": "hi"})  # queued before the change
    alice.outbox.deliver(mid, alice._post, alice._resolve)
    assert posted == [] and alice.outbox.get(mid).code is not None
    with pytest.raises(ACEError):
        alice.lookup(b)
    # bob republishes with a fresh prekey and pushes a fresh permit: the next attempt refreshes
    bob.vault.rotate(bob._now())
    bob.maintain()
    alice.pull()
    alice.outbox.deliver(mid, alice._post, alice._resolve, force=True)
    assert [p["messageId"] for p in posted if p["messageId"] == mid] == [mid]
    assert alice.outbox.get(mid).prekey == bob.vault.current().id != old_prekey
    bob.pull()
    alice.pull()
    assert alice.outbox.get(mid).status == "delivered"


def test_a_kel_stale_descriptors_relays_never_receive_the_permit(net, pair):
    from ace import create_published_agent

    alice, bob = pair  # alice open, bob closed: alice holds bob's permit
    a, b = alice.identity.get_ace_id(), bob.identity.get_ace_id()
    alice.accept_profiles = (TEXT.id,)
    bob.connect(a, profile=TEXT.id)
    alice.pull()
    bob.pull()
    assert alice.peers.held_permit(b) is not None
    evil_relay = "https://attacker.example"
    # bob's (later compromised) old key names an attacker relay; then bob changes key
    evil = create_published_agent(
        bob.identity,
        relays=[evil_relay],
        prekey=PrekeyVault().current(),
        profiles=[TEXT.descriptor()],
        now=bob._now() + 1,
    )
    alice.import_agent(evil)
    bob.identity.delegate(now=net.clock.now)
    alice.peers.pin(bob.identity.get_kel())
    calls = []

    class Recorder:
        base_url = evil_relay

        def descriptor(self, ace_id):
            calls.append(("descriptor", None))
            raise ACEError("unknown_peer", "nope")

    real = alice._factory
    alice._factory = lambda url: Recorder() if url == evil_relay else real(url)
    with pytest.raises(ACEError):
        alice.lookup(b)
    assert calls == [("descriptor", None)]  # anonymous only, never the permit


def test_an_expired_newer_descriptor_is_never_rolled_back_under_the_same_kel():
    from tests.helpers import NOW, Party

    clock = Clock()
    holder, viewer = Party(clock), Party(clock)
    older = holder.source(now=NOW)  # the longest lifetime
    newer = holder.source(now=NOW + 10, lifetime=60)
    clock.now = NOW + 10
    viewer.peers.adopt(older, clock.now)
    viewer.peers.adopt(newer, clock.now)
    # while the newer one is usable, an older revision returns it
    assert viewer.peers.adopt(older, clock.now).descriptor == newer["descriptor"]
    clock.now = NOW + 100  # the newer one has expired, the older one has not
    with raises("stale_peer_binding"):
        viewer.peers.adopt(older, clock.now)
    assert viewer.peers.cached(holder.id).descriptor == newer["descriptor"]


def test_a_permit_from_the_issuers_superseded_key_is_never_presented(net, pair):
    alice, bob = pair  # alice open, bob closed: alice holds bob's permit
    a, b = alice.identity.get_ace_id(), bob.identity.get_ace_id()
    alice.accept_profiles = (TEXT.id,)
    bob.connect(a, profile=TEXT.id)
    alice.pull()
    bob.pull()
    assert alice.peers.held_permit(b) is not None
    # bob changes its signing key and republishes; alice imports it (bound to the advanced pin)
    bob.identity.delegate(now=net.clock.now)
    bob.relay.register(bob.identity)
    alice.import_agent(bob.publish(force=True))
    assert alice.peers.agent(b) is not None
    assert alice.permit_from(b) is None and alice.peers.held_permit(b) is not None
    calls = []
    for name in ("send", "descriptor"):
        real = getattr(alice.relay, name)

        def spy(first, *permit, _name=name, _real=real):
            calls.append((_name, *permit))
            return _real(first, *permit)

        setattr(alice.relay, name, spy)
    with raises("not_permitted"):  # no permit valid under bob's current pin
        alice.send(b, "ace:text:1", {"message": "hi"})
    mid = alice.outbox.enqueue(b, "ace:text:1", {"message": "hi"})  # queued before the change
    alice.outbox.deliver(mid, alice._post, alice._resolve)
    # the refresh is the anonymous lookup (bob is resolvable by ACE ID), never with the permit
    assert alice.agent(b, refresh=True).ace_id == b
    assert calls == [("send", None), ("descriptor",)], calls  # never the permit


def test_an_admitted_peers_contact_source_extends_the_pin_but_does_not_confirm_it_live():
    w = World()
    w.a.identity.delegate(now=w.clock.now)  # signed under a newer delegation than b's pin
    body = {
        "kind": "request",
        "profile": "ace:text:1",
        "note": "",
        "source": w.a.source(profiles=[TEXT.descriptor()]),
        "permit": create_permit(w.a.identity, w.b.id, now=w.clock.now),
    }
    # The contact authenticates by its source, without a lookup.
    out = w.inbox.receive(wire(w.packet("ace:contact:1", body, CONTACT_DIGEST)))
    assert out.kind == "delivered" and w.refreshes == []
    assert list(w.b.peers.state(w.a.id).events) == w.a.identity.get_kel()
    # Self-signed by the sender: a holder of a superseded key could sign one too.
    assert w.b.peers.kel_live(w.a.id) is False


@pytest.mark.parametrize(
    ("stolen", "earlier", "forged"),
    [("signing key", 0, 0), ("root", 0, 4), ("root", 1, 0)],
    ids=["signing key", "root", "root, recovered at the same seq"],
)
def test_the_owner_takes_a_pin_back_from_a_thief(net, pair, stolen, earlier, forged):
    """Whatever a thief wrote into our pin (more delegations, a relay that never answers), upkeep
    brings us the owner's log, which revokes the stolen key."""
    alice, bob = pair
    alice.accept_profiles = (TEXT.id,)
    a, b = alice.identity.get_ace_id(), bob.identity.get_ace_id()
    for _ in range(earlier):
        bob.identity.delegate(now=net.clock.now)
    bob.connect(a, profile=TEXT.id)
    alice.pull()
    bob.pull()
    net.clock.now += 100
    now = net.clock.now
    thief = SoftwareIdentity.from_export(bob.identity.export_private_key(), now=now)
    for _ in range(forged):
        thief.delegate(now=now)

    def send_as_thief(type_, digest, body):
        plain = encode_content(type_, digest, body, prekey=PEER_PREKEY)
        prekey = alice.vault.current(net.clock.now)
        packet = create_packet(thief, a, prekey, plain, timestamp=net.clock.now)
        net.relay.enqueue_raw(a, packet)

    source = create_published_agent(
        thief,
        relays=["http://127.0.0.1:1"],  # nothing listens there
        prekey=bob.vault.current(now),
        profiles=[TEXT.descriptor()],
        now=now,
        allow_loopback_relays=True,
    )
    permit = create_permit(thief, a, now=now)
    accepted = {"kind": "accepted", "profile": TEXT.id, "note": "", "source": source}
    send_as_thief("ace:contact:1", CONTACT_DIGEST, {**accepted, "permit": permit})
    alice.pull()
    assert list(alice.peers.state(b).events) == thief.get_kel()
    assert alice.peers.cached(b).relays == source["descriptor"]["relays"]

    net.clock.now += 100
    owner = bob.identity
    if stolen == "root":
        owner = SoftwareIdentity.recover(owner.get_kel(), owner._next_root, now=net.clock.now)
        assert owner.get_signing_seq() <= thief.get_signing_seq()
    else:
        owner.delegate(now=net.clock.now)
    bob.close()
    NetworkClient.open(
        owner, bob.store, bob.relay, bob.vault, receive=False, clock=net.clock
    ).maintain()
    alice.pull()
    assert list(alice.peers.state(b).events) == owner.get_kel()
    text_digest = TEXT.messages["ace:text:1"].digest
    send_as_thief("ace:text:1", text_digest, {"message": "pay the thief"})
    assert [o.kind for o in alice.pull()] == ["dropped"]


def test_a_rejection_is_not_sent_under_a_superseded_key(net, pair):
    """The held source of a replaced (possibly stolen) key names the relays and the prekey the
    reply would go to."""
    alice, bob = pair
    b = bob.identity.get_ace_id()
    bob.connect(alice.identity.get_ace_id(), profile=TEXT.id)
    alice.pull()
    bob.identity.delegate(now=net.clock.now)
    alice.peers.pin(bob.identity.get_kel())
    sent = len(net.relay.sent)
    alice.reject(b, note="private")
    assert len(net.relay.sent) == sent and alice.requests() == []


def test_whatever_is_adopted_is_served_by_a_fresh_store():
    """A document is judged when it is adopted, never again at another time: one that a store
    accepted and then refused to load would lock the peer out for good."""
    clock = Clock()
    holder, other = (SoftwareIdentity.generate(now=NOW - 2000) for _ in range(2))
    prekey = PrekeyVault().current(NOW)
    ages = (-1500, -301, -300, 0, 300)
    for issued, credential, lifetime in itertools.product(ages, ages, (1501, 604_800)):
        cred = create_delegation_credential(other, holder.get_ace_id(), now=NOW + credential)
        claims = {
            "aceId": holder.get_ace_id(),
            "issuedAt": NOW + issued,
            "expiresAt": NOW + issued + lifetime,
            "relays": ["https://relay.example"],
            "prekey": prekey.to_dict(),
            "profiles": [DELEGATION.descriptor()],
            "ext": {DELEGATION.id: {"credentials": [cred]}},
        }
        descriptor = sign_claims(holder, "agent-descriptor", claims)
        store = MemoryStore()
        PeerStore(store, clock=clock).adopt({"kel": holder.get_kel(), "descriptor": descriptor})
        assert PeerStore(store, clock=clock).agent(holder.get_ace_id()).descriptor == descriptor
