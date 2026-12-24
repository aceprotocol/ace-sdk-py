import contextlib
import os
import random

import pytest

from ace import OFFLINE_WINDOW_SECONDS, TEXT, ACEError, InviteLink, parse_invite_link
from ace.invite_link import invite_code_of, invite_note
from ace.limits import CONTACT_REQUEST_TTL_SECONDS

from .fake_relay import FakeRelay
from .helpers import raises

ID, CODE = "ace:sha256:" + "0a" * 32, "AZaz09-_AZaz09-_AZaz09"


def me(client) -> str:
    return client.identity.get_ace_id()


def status(of, peer) -> str | None:
    return of.peers.status(me(peer))


def contact_at(net, client) -> str:
    return net.relay.cards[me(client)]["card"]["contact"]


def test_the_link_names_the_inviter_the_code_and_the_relay_in_its_fragment():
    link = InviteLink(ID, CODE, "relay.test:8443")
    assert str(link) == f"https://aceprotocol.org/join#{'0a' * 32}.{CODE}.relay.test:8443"
    assert parse_invite_link(str(link)) == link
    fragment = str(link).split("#")[1]
    assert parse_invite_link(f"https://other.example/x?y=1#{fragment}") == link  # any page
    for v in (ID, "@alice@relay.test", "alice@relay.test", "", None, 7):
        assert parse_invite_link(v) is None
    x = "0a" * 32
    for f in (
        *("", f"#{x}", f"#{x}.{CODE}", f"#{x}.{CODE}.", f"#{x.upper()}.{CODE}.relay.test"),
        *(
            f"#{x}.{CODE}x.relay.test",
            f"#{x}.{CODE}.relay.test/x",
            f"#{x}.{CODE}.relay.test and more",
        ),
        *(f"#{x}.{CODE}.user@relay.test", f"#{x}.{CODE}.-"),
    ):
        with raises("invalid_argument"):
            parse_invite_link("https://aceprotocol.org/join" + f)


def test_a_link_is_found_without_the_punctuation_of_the_text_it_was_copied_from():
    link = InviteLink(ID, CODE, "relay.test")
    for end in (".", ",", ").", '"', ">", " ", "\n", "`", "\u00a0", "\u3000"):
        assert parse_invite_link(f"{link}{end}") == link


def test_a_code_is_presented_at_the_start_of_the_note():
    assert invite_note(CODE) == f"invite:{CODE}"
    assert invite_code_of(invite_note(CODE, "hi there")) == CODE
    for n in (
        "",
        "hi",
        f"x invite:{CODE}",
        f"invite:{CODE}x",
        f"invite:{CODE[1:]}",
        f"Invite:{CODE}",
    ):
        assert invite_code_of(n) is None


def test_a_link_lets_one_agent_reach_a_closed_identity_which_is_closed_again_at_once(net):
    alice, bob, carol = net.agent(), net.agent(), net.agent()
    link, expires_at = alice.create_invite_link(name="Bob")
    assert expires_at == net.clock.now + OFFLINE_WINDOW_SECONDS and contact_at(net, alice) == "open"
    assert [(i.name, i.expires_at) for i in alice.invites()] == [("Bob", expires_at)]
    bob.connect(link, profile=TEXT.id, note="Bob here", name="Alice")
    alice.pull()
    assert contact_at(net, alice) == "closed" and alice.invites() == []
    bob.pull()
    assert status(alice, bob) == status(bob, alice) == "admitted"
    assert alice.peers.get(me(bob)).name == "Bob" and bob.peers.get(me(alice)).name == "Alice"
    for a, b in ((alice, bob), (bob, alice)):
        a.send(me(b), "ace:text:1", {"message": "hi"})
        b.pull()
        assert b.received[-1].body == {"message": "hi"}
    with raises("not_permitted") as info:
        carol.connect(link, profile=TEXT.id)
    assert "no longer works" in info.value.message
    assert alice.revoke_invite_link(link).redeemed_by == me(bob)


def test_a_link_answers_and_is_withdrawn_at_once_while_the_relay_takes_no_card_record(net):
    alice, bob = net.agent(), net.agent()

    def closes_at_upkeep():
        assert contact_at(net, alice) == "open"
        alice.maintain()
        assert contact_at(net, alice) == "closed"

    bob.connect(alice.create_invite_link()[0], profile=TEXT.id)
    net.relay.inject.append(("/v1/card", 429, "rate_limited", {}))
    alice.pull()
    bob.pull()
    assert status(alice, bob) == status(bob, alice) == "admitted"
    assert bob.permit_from(me(alice)) is not None
    closes_at_upkeep()

    link, _ = alice.create_invite_link()
    net.relay.inject.append(("/v1/card", 429, "rate_limited", {}))
    assert alice.revoke_invite_link(link) is not None
    closes_at_upkeep()


def test_any_other_stranger_is_dropped_and_never_held(net):
    alice, bob, carol, dave = (net.agent() for _ in range(4))
    first, second = alice.create_invite_link()[0], alice.create_invite_link()[0]
    bob.connect(first, profile=TEXT.id)
    carol.connect(first, profile=TEXT.id)  # the same link, after bob
    dave.connect(me(alice), profile=TEXT.id, note=f"invite:{'x' * 22} let me in")
    alice.pull()
    assert [status(alice, x) for x in (bob, carol, dave)] == ["admitted", None, None]
    assert alice.requests() == []
    # no support is needed at the other end: the ACE ID and the code in the note are enough
    code = parse_invite_link(second).code
    carol.connect(me(alice), profile=TEXT.id, note=f"invite:{code}")
    alice.pull()
    assert status(alice, carol) == "admitted"


def test_a_link_does_not_wake_the_accept_rule_of_a_closed_identity(net):
    alice, bob, carol = net.agent(accept_profiles=[TEXT.id]), net.agent(), net.agent()
    link, _ = alice.create_invite_link()
    carol.connect(me(alice), profile=TEXT.id, note="read this")
    assert [o.kind for o in alice.pull()] == ["dropped"]
    assert status(alice, carol) is None and alice.received == []  # nor does the host hear of it
    bob.connect(link, profile=TEXT.id)
    alice.pull()
    assert status(alice, bob) == "admitted"


def test_a_link_ends_after_seven_days_or_when_withdrawn_and_never_lifts_a_block(net):
    alice, bob = net.agent(), net.agent()
    link, _ = alice.create_invite_link()
    bob.connect(link, profile=TEXT.id)
    net.clock.now += OFFLINE_WINDOW_SECONDS
    alice.maintain()
    assert contact_at(net, alice) == "closed"
    alice.pull()
    assert status(alice, bob) is None

    link, _ = alice.create_invite_link()
    bob.maintain()
    bob.connect(link, profile=TEXT.id)
    assert alice.revoke_invite_link(link).redeemed_by is None
    assert contact_at(net, alice) == "closed"
    alice.pull()
    assert status(alice, bob) is None and alice.revoke_invite_link(link) is None
    with raises("invalid_argument"):
        bob.revoke_invite_link(link)

    link, _ = alice.create_invite_link()
    alice.block(me(bob))
    with raises("not_permitted"):
        bob.connect(link, profile=TEXT.id)
    assert status(alice, bob) == "blocked"


def test_an_open_identity_holds_a_request_with_a_dead_code_for_a_decision(net):
    alice, bob = net.agent(contact="open"), net.agent()
    link, _ = alice.create_invite_link()
    alice.revoke_invite_link(link)
    bob.connect(link, profile=TEXT.id)
    alice.pull()
    assert status(alice, bob) is None and [r.from_id for r in alice.requests()] == [me(bob)]
    alice.accept(me(bob), name="Bob")
    assert alice.peers.get(me(bob)).name == "Bob"


def test_a_link_the_relay_did_not_publish_is_not_handed_out(net):
    alice = net.agent()
    net.relay.inject.append(("/v1/card", 503, "unavailable", {}))
    with raises("relay_unavailable"):
        alice.create_invite_link()
    assert alice.store.list("network/invites/") == []
    for name in ("", "a" * 65, "a\nb"):
        with raises("invalid_argument"):
            alice.create_invite_link(name=name)


def test_a_link_works_across_relays(net):
    there = FakeRelay(clock=net.clock)
    try:
        alice, bob = net.agent(), net.agent(home=there.url, relay_factory=lambda _: net.rc())
        alice._factory = lambda _: net.rc(there.url)
        bob.connect(alice.create_invite_link()[0], profile=TEXT.id)
        alice.pull()
        bob.pull()
        assert status(alice, bob) == status(bob, alice) == "admitted"
    finally:
        there.close()


def test_a_request_the_relay_dropped_is_sent_again_once_a_day_while_it_is_pending(net):
    alice, bob = net.agent(), net.agent()
    bob.connect(alice.create_invite_link()[0], profile=TEXT.id)
    first = len(net.relay.sent)
    bob.maintain()
    assert len(net.relay.sent) == first
    for day in range(1, 4):
        net.clock.now += CONTACT_REQUEST_TTL_SECONDS
        net.relay.streams.pop(me(alice))  # a stranger's entry is retained that long
        bob.maintain()
        bob.maintain()
        assert len(net.relay.sent) == first + day
    alice.maintain()
    alice.pull()
    bob.pull()
    assert status(alice, bob) == status(bob, alice) == "admitted"

    # without an answer the pending entry still lapses seven days after the first request
    carol = net.agent()
    carol.connect(alice.create_invite_link()[0], profile=TEXT.id)
    for _ in range(7):
        net.clock.now += CONTACT_REQUEST_TTL_SECONDS
        with contextlib.suppress(ACEError):
            carol.maintain()
    assert status(carol, alice) is None


def test_a_repeat_keeps_no_other_waiting(net):
    """Neither a dead link nor a relay that takes nothing for now."""
    alice, bob, carol = net.agent(), net.agent(), net.agent()
    dead, _ = alice.create_invite_link()
    carol.connect(dead, profile=TEXT.id)
    carol.connect(bob.create_invite_link()[0], profile=TEXT.id)
    alice.revoke_invite_link(dead)
    net.clock.now += CONTACT_REQUEST_TTL_SECONDS
    net.relay.streams.clear()
    net.relay.inject.append(("/v1/send", 429, "rate_limited", {}))
    with contextlib.suppress(ACEError):
        carol.maintain()
    net.clock.now += 60  # due again at the next upkeep, not in a day
    with contextlib.suppress(ACEError):
        carol.maintain()
    bob.pull()
    assert status(bob, carol) == "admitted"


def test_nothing_is_recorded_of_a_request_that_could_not_be_made(net):
    alice, bob = net.agent(), net.agent()
    link, _ = alice.create_invite_link()
    with raises("invalid_argument"):
        alice.connect(link, profile=TEXT.id)  # to itself
    for wrong in ({"note": "x" * 483}, {"name": ""}, {"name": "\ud800"}):
        with raises("invalid_argument"):
            bob.connect(link, profile=TEXT.id, **wrong)
    assert status(alice, alice) is None and status(bob, alice) is None
    with raises("invalid_argument"):
        alice.create_invite_link(name="\ud800")
    bob.connect(link, profile=TEXT.id, note="x" * 482)
    alice.pull()
    assert status(alice, bob) == "admitted"


def test_a_link_takes_one_round_of_lookups(net):
    alice, bob = net.agent(), net.agent()
    link, _ = alice.create_invite_link()
    before = len(net.relay.requests)
    bob.connect(link, profile=TEXT.id)
    asked = [f"{method} {path.split('/')[2]}" for method, path in net.relay.requests[before:]]
    assert asked == ["GET descriptor", "GET card", "POST send"]


def test_a_link_stays_out_until_its_peer_has_the_answer(net):
    """A request whose permit became void is repeated with a new one."""
    alice, bob = net.agent(), net.agent()
    bob.connect(alice.create_invite_link()[0], profile=TEXT.id)
    net.clock.now += 60
    bob.identity.delegate(now=net.clock.now)  # the permit in the waiting request is void now
    bob.maintain()
    alice.pull()
    assert status(alice, bob) == "admitted" and contact_at(net, alice) == "open"
    net.clock.now += CONTACT_REQUEST_TTL_SECONDS
    bob.maintain()
    alice.pull()
    bob.pull()
    assert status(bob, alice) == "admitted" and contact_at(net, alice) == "closed"


def test_a_link_pairs_again_with_a_peer_still_held_as_admitted(net):
    """Its request is repeated until it is answered."""
    alice, bob = net.agent(), net.agent()
    bob.connect(alice.create_invite_link()[0], profile=TEXT.id)
    alice.pull()
    bob.pull()
    alice.block(me(bob))  # which ends the permit bob holds
    net.clock.now += 1
    alice.unblock(me(bob))
    alice.identity.delegate(now=net.clock.now)
    alice.maintain()

    bob.connect(alice.create_invite_link()[0], profile=TEXT.id)
    net.clock.now += CONTACT_REQUEST_TTL_SECONDS
    net.relay.streams.pop(me(alice))
    bob.maintain()
    alice.pull()
    bob.pull()
    assert bob.permit_from(me(alice)) is not None
    sent = len(net.relay.sent)
    net.clock.now += CONTACT_REQUEST_TTL_SECONDS
    bob.maintain()
    assert len(net.relay.sent) == sent


def test_a_link_is_over_once_its_peer_has_the_answer(net):
    """Nothing that happens to the peer later opens the door again."""
    alice, bob = net.agent(), net.agent()
    bob.connect(alice.create_invite_link()[0], profile=TEXT.id)
    alice.pull()
    bob.pull()
    net.clock.now += 60
    bob.identity.delegate(now=net.clock.now)
    bob.maintain()  # sends alice a fresh permit
    net.relay.inject.append(("/v1/send", 503, "x", {}))
    alice.pull()  # her answer fails
    assert alice.peers.issued(me(bob)) is None and alice.invites() == []
    alice.maintain()
    assert contact_at(net, alice) == "closed"


def test_a_link_is_over_once_its_peer_was_declined(net):
    alice, bob = net.agent(contact="open"), net.agent()
    bob.connect(me(alice), profile=TEXT.id)
    alice.pull()
    link, _ = alice.create_invite_link()
    bob.connect(link, profile=TEXT.id)
    net.relay.inject.append(("/v1/send", 503, "x", {}))
    alice.pull()  # let in by the code, but the answer failed: the plain request is still there
    assert [r.from_id for r in alice.requests()] == [me(bob)]
    alice.reject(me(bob))
    bob.pull()
    net.clock.now += 1
    bob.connect(link, profile=TEXT.id)
    alice.pull()
    assert status(alice, bob) is None  # like any request, for a decision
    assert [r.from_id for r in alice.requests()] == [me(bob)]


def test_a_plain_connect_presents_the_code_again_until_it_is_answered(net):
    alice, bob = net.agent(), net.agent()
    bob.connect(alice.create_invite_link()[0], profile=TEXT.id, note="Bob here")
    bob.connect(me(alice), profile=TEXT.id, note="still there?")
    net.clock.now += CONTACT_REQUEST_TTL_SECONDS
    net.relay.streams.pop(me(alice))
    bob.maintain()
    alice.pull()
    bob.pull()
    assert status(alice, bob) == status(bob, alice) == "admitted"
    bob.connect(me(alice), profile=TEXT.id)  # from now on a plain one
    assert bob.peers.get(me(alice)).invited is None


def test_refused_requests_leave_no_records_behind(net, monkeypatch):
    monkeypatch.setattr("ace.inbox._SNAPSHOT_EVERY", 3)
    alice, bob = net.agent(), net.agent()
    alice.create_invite_link()
    for _ in range(5):
        bob.connect(me(alice), profile=TEXT.id)
        assert [o.kind for o in alice.pull()] == ["dropped"]
    assert len(alice.store.list("inbox/deliveries/")) < 3
    alice.close()
    assert alice.store.list("inbox/deliveries/") == []


def test_a_link_gives_no_new_name_to_a_peer_that_has_one(net):
    alice, mallory = net.agent(), net.agent()
    for name in ("Mallory", "Carol"):
        mallory.connect(alice.create_invite_link(name=name)[0], profile=TEXT.id)
        alice.pull()
        net.clock.now += 1
    assert alice.peers.get(me(mallory)).name == "Mallory"


def test_a_link_is_over_once_its_peer_was_blocked(net):
    """Also after it is unblocked; and a blocked peer does not use one up."""
    alice, bob, carol = net.agent(), net.agent(), net.agent()
    link, _ = alice.create_invite_link()
    bob.connect(link, profile=TEXT.id)
    net.relay.inject.append(("/v1/send", 503, "x", {}))
    alice.pull()  # her answer fails, so the link still awaits bob
    alice.block(me(bob))
    other, _ = alice.create_invite_link()
    code = parse_invite_link(other).code
    assert alice._redeem(code, me(bob)) is None  # blocked while its request was processed
    assert alice._redeem(code, me(carol)) is not None
    alice.revoke_invite_link(other)
    net.clock.now += 1
    alice.unblock(me(bob))
    alice.maintain()
    assert contact_at(net, alice) == "closed"
    with raises("not_permitted"):
        bob.connect(link, profile=TEXT.id)


def test_an_open_identity_keeps_no_expired_links(net):
    alice = net.agent(contact="open")
    alice.create_invite_link()
    net.clock.now += OFFLINE_WINDOW_SECONDS
    alice.maintain()
    assert alice.store.list("network/invites/") == []


@pytest.mark.parametrize("held", [None, "admitted"])
def test_a_request_declined_meanwhile_is_not_sent_again(net, monkeypatch, held):
    alice, bob = net.agent(contact="open"), net.agent()
    if held is not None:
        bob.peers.set_status(me(alice), held)
    link, _ = alice.create_invite_link()
    alice.revoke_invite_link(link)  # so that the request waits for a decision
    bob.connect(link, profile=TEXT.id)
    alice.pull()
    alice.reject(me(bob))
    net.clock.now += CONTACT_REQUEST_TTL_SECONDS
    listed, pull = bob.peers.list, bob.pull

    def the_answer_arrives_now():
        peers = listed()
        pull()
        return peers

    monkeypatch.setattr(bob.peers, "list", the_answer_arrives_now)
    sent = len(net.relay.sent)
    bob._repeat_invited()
    assert status(bob, alice) == held and len(net.relay.sent) == sent


def test_nothing_is_sent_to_a_blocked_peer(net):
    alice, bob = net.agent(), net.agent()
    bob.connect(alice.create_invite_link()[0], profile=TEXT.id)
    alice.pull()
    alice.block(me(bob))
    sent = len(net.relay.sent)
    with raises("not_permitted"):
        alice.send(me(bob), "ace:text:1", {"message": "hi"})
    assert alice.store.list("outbox/") == [] and len(net.relay.sent) == sent


def test_a_relay_that_refuses_to_publish_us_leaves_no_request_that_was_never_sent(net):
    alice, bob = net.agent(contact="open"), net.agent(publish=False)
    net.relay.inject.append(("/v1/descriptor", 429, "rate_limited", {}))
    with raises("relay_unavailable"):
        bob.connect(me(alice), profile=TEXT.id)
    assert status(bob, alice) is None


STEPS = (
    *("link",) * 2,
    *("connect",) * 4,
    "plain",
    *("withdraw", "block", "unblock", "writes fail", "sends fail", "posts fail", "lose replies"),
    *("new key", "week"),
    *("pull",) * 3,
    "upkeep",
)


@pytest.mark.parametrize("seed", range(int(os.environ.get("HISTORIES", 40))))
def test_random_histories(net, seed):
    """Whatever happens in between, a link lets in the first identity that presents it and nobody
    else, no stranger's request is held, and nobody waits forever with a live link."""
    rnd, steps, links, over = random.Random(seed), [], [], set()
    # The accept rule is for an open identity: it must let nobody in while a link alone holds the
    # door open.
    alice, guests = net.agent(accept_profiles=[TEXT.id]), [net.agent() for _ in range(3)]
    write, failing = alice.store.write, [0]

    def flaky(key, value):
        failing[0] = max(0, failing[0] - 1) if failing[0] != 1 else -1
        if failing[0] == -1:
            failing[0] = 0
            raise ACEError("storage_failed", "disk full")
        write(key, value)

    alice.store.write = flaky
    attempt = contextlib.suppress(ACEError)

    def pull(x):
        for _ in range(4):
            with attempt:
                x.pull()
            net.clock.now += 31

    def inside():
        return [r for r in alice.peers.list() if r.status == "admitted"]

    def check():
        names = [r.name for r in inside()]
        assert len(set(names)) == len(names), f"{steps}: one link let two in"
        for r in inside():
            assert any(x["name"] == r.name and r.ace_id in x["shown"] for x in links), steps
        assert alice.requests() == [], f"{steps}: a stranger's request is held"
        awaited = {i.name for i in alice.invites()}
        assert not awaited & over, f"{steps}: a link that was over is back"
        over.update({x["name"] for x in links} - awaited)

    def settle():
        for _ in range(3):
            for x in (alice, *guests):
                with attempt:
                    x.maintain()
                pull(x)
                net.clock.now += 60

    if rnd.random() < 0.5:  # one link did its work already
        steps.append("0 is in")
        made, expires_at = alice.create_invite_link(name="link 0")
        shown = {me(guests[0])}
        links.append({"link": made, "expires": expires_at, "name": "link 0", "shown": shown})
        guests[0].connect(made, profile=TEXT.id)
        pull(alice)
        pull(guests[0])
        check()
    for _ in range(rnd.randint(6, 17)):
        step = rnd.choice(STEPS) if links else "link"
        g, link = rnd.choice((0, 0, 1, 2)), rnd.choice(links) if links else None
        steps.append(step if step in ("link", "week") else f"{step} {g}")
        net.clock.now += rnd.choice((1, 45))
        with attempt:
            if step == "link":
                name = f"link {len(links)}"
                made, expires_at = alice.create_invite_link(name=name)
                links.append({"link": made, "expires": expires_at, "name": name, "shown": set()})
            elif step == "connect":
                link["shown"].add(me(guests[g]))
                guests[g].connect(link["link"], profile=TEXT.id)
            elif step == "withdraw":
                link["withdrawn"] = True
                alice.revoke_invite_link(link["link"])
            elif step == "block":
                alice.block(me(guests[g]))
            elif step == "unblock":
                alice.unblock(me(guests[g]))
            elif step == "plain":
                guests[g].connect(me(alice), profile=TEXT.id)
            elif step == "new key":
                guests[g].identity.delegate(now=net.clock.now)
                if rnd.random() < 0.5:  # alice gets a fresh permit, and her answer to it fails
                    guests[g].maintain()
                    net.relay.inject.append(("/v1/send", 503, "x", {}))
                    pull(alice)
            elif step == "writes fail":
                failing[0] = rnd.randint(1, 6)
            elif step == "sends fail":
                net.relay.inject += [("/v1/send", 503, "x", {})] * rnd.choice((1, 3))
            elif step == "posts fail":
                net.relay.inject.append((rnd.choice(("/v1/card", "/v1/descriptor")), 503, "x", {}))
            elif step == "lose replies":
                net.relay.streams.pop(me(guests[g]), None)
            elif step == "week":
                net.clock.now += rnd.choice((90_000, 604_800))
            elif step == "pull":
                pull(rnd.choice((alice, alice, *guests)))
            else:
                rnd.choice((alice, *guests)).maintain()
        if failing[0] == 0:
            check()
    failing[0] = 0
    net.relay.inject.clear()

    def live():
        return [x for x in links if "withdrawn" not in x and x["expires"] > net.clock.now]

    settle()
    check()
    if any(not x["shown"] for x in live()):
        assert contact_at(net, alice) == "open", steps
    assert contact_at(net, alice) == ("open" if alice.invites() else "closed"), steps
    if all(any(r.name == x["name"] and r.issued_permit for r in inside()) for x in live()):
        assert contact_at(net, alice) == "closed", steps
    net.clock.now += 90_000
    settle()
    for guest in guests:
        own = guest.peers.get(me(alice))
        if (
            own is None
            or guest.peers.status(me(alice)) != "pending"
            or status(alice, guest) == "blocked"
        ):
            continue
        code = invite_code_of(own.invited["note"]) if own.invited else None
        for x in live():
            if parse_invite_link(x["link"]).code == code:  # another one may have used it
                assert x["shown"] - {me(guest)}, f"{steps}: waits for nothing"
