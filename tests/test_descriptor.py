import copy

import pytest

from ace import (
    COMMERCE,
    DELEGATION,
    DELEGATION_PROFILE_ID,
    TEXT,
    MemoryStore,
    PeerStore,
    PrekeyVault,
    SoftwareIdentity,
    create_card_record,
    create_delegation_credential,
    create_inception,
    create_permit,
    create_published_agent,
    create_rotation,
    create_signing_delegation,
    verify_card_bundle,
    verify_kel,
    verify_permit,
    verify_published_agent,
)
from ace.identity import sign_claims
from ace.kel import reconcile_kel
from ace.keys import generate_software_key, key_digest
from ace.limits import MAX_DESCRIPTOR_LIFETIME, MAX_PERMIT_LIFETIME
from tests.helpers import NOW, Clock, Party, raises


@pytest.fixture
def p():
    return Party(Clock())


def test_create_and_verify(p):
    src = p.source(profiles=[TEXT.descriptor()])
    a = verify_published_agent(src, now=NOW)
    assert a.ace_id == p.id and a.prekey == p.vault.current()
    assert set(src["descriptor"]) == {
        "aceId",
        "issuedAt",
        "expiresAt",
        "relays",
        "prekey",
        "profiles",
        "signature",
    }
    with raises("invalid_authorization"):
        verify_published_agent(src, now=NOW + 604800)  # expired (the default lifetime)
    tampered = copy.deepcopy(src)
    tampered["descriptor"]["expiresAt"] -= 1
    with raises("invalid_authorization"):
        verify_published_agent(tampered, now=NOW)


def test_lifetime_is_at_most_seven_days(p):
    src = p.source(lifetime=MAX_DESCRIPTOR_LIFETIME)
    assert src["descriptor"]["expiresAt"] - src["descriptor"]["issuedAt"] == 604800
    with raises("invalid_argument"):
        p.source(lifetime=MAX_DESCRIPTOR_LIFETIME + 1)


@pytest.mark.parametrize(
    "member",
    [{"visibility": "public"}, {"handle": "alice"}, {"card": {}}],
)
def test_card_record_members_are_unknown(p, member):
    d = {k: v for k, v in p.source()["descriptor"].items() if k != "signature"}
    signed = sign_claims(p.identity, "agent-descriptor", {**d, **member})
    with raises("invalid_authorization"):
        verify_published_agent({"kel": p.identity.get_kel(), "descriptor": signed}, now=NOW)


@pytest.mark.parametrize(
    "kw",
    [
        {"relays": ["http://relay.example"]},
        {"relays": ["https://relay.example/"]},
        {"profiles": [{"id": "ace:core:1", "digest": "0" * 64}]},
        {"profiles": [TEXT.descriptor()], "ext": {"ace:text:1": {}}},  # text defines no ext
        {"profiles": [TEXT.descriptor()], "ext": {"urn:x:1": {}}},  # not announced
        {"profiles": [{"id": "urn:x:1", "digest": "0" * 64}], "ext": {"urn:x:1": 1}},
        {"profiles": [COMMERCE.descriptor()], "ext": {"ace:commerce:1": {"settlement": []}}},
    ],
)
def test_invalid_fields_invalidate_the_descriptor(p, kw):
    with raises("invalid_authorization"):
        p.source(**kw)


def test_ext(p):
    ext = {
        "ace:commerce:1": {
            "settlement": [
                {"method": "stablecoin", "asset": "eip155:8453/erc20:0xabc"},
                {"method": "stripe-link"},
            ]
        },
        "urn:x:1": {"anything": [1, 2]},
    }
    src = p.source(
        profiles=[COMMERCE.descriptor(), {"id": "urn:x:1", "digest": "1" * 64}],
        ext=ext,
    )
    assert verify_published_agent(src, now=NOW).ext == ext


def test_permits(p):
    q = Party(p.clock)
    permit = create_permit(p.identity, q.id, now=NOW)
    assert permit["expiresAt"] - permit["issuedAt"] == MAX_PERMIT_LIFETIME
    state = verify_kel(p.identity.get_kel(), NOW)
    assert verify_permit(permit, state, q.id, now=NOW + 100) == permit
    with raises("invalid_authorization"):
        verify_permit(permit, state, q.id, now=NOW + MAX_PERMIT_LIFETIME)
    with raises("invalid_authorization"):
        verify_permit(permit, state, p.id, now=NOW)  # wrong subject
    with raises("invalid_authorization"):
        create_permit(p.identity, q.id, now=NOW, lifetime=MAX_PERMIT_LIFETIME + 1)
    # a signing-key change invalidates earlier permits
    p.identity.delegate(now=NOW + 1)
    with raises("stale_peer_binding"):
        verify_permit(permit, verify_kel(p.identity.get_kel(), NOW + 2), q.id, now=NOW + 2)


def test_descriptor_pinning_keeps_the_newest(p):
    peers = PeerStore(MemoryStore(), clock=p.clock)
    new = p.source(now=NOW, relays=["https://new.example"])
    old = p.source(now=NOW - 10, relays=["https://old.example"])
    peers.adopt(new)
    assert peers.adopt(old).relays == ["https://new.example"]  # an older descriptor is ignored
    assert peers.agent(p.id).relays == ["https://new.example"]


def _broken_kel(source: dict) -> dict:
    source = copy.deepcopy(source)
    source["kel"] = source["kel"][:1]  # verifies, but is not usable: invalid_kel
    return source


def test_delegation_ext_shape_is_checked_before_the_kel():
    p = Party(Clock())
    profiles = [DELEGATION.descriptor()]
    with raises("invalid_kel"):
        verify_published_agent(_broken_kel(p.source(profiles=profiles)), now=p.clock.now)
    good = create_delegation_credential(Party(p.clock).identity, p.id, now=p.clock.now)
    bad_sig = copy.deepcopy(good)
    bad_sig["signature"]["value"] = "AAAA"
    for value in ({"credentials": [{}]}, {"credentials": [1]}, {"credentials": [bad_sig]}, {}):
        source = _broken_kel(p.source(profiles=profiles))
        source["descriptor"]["ext"] = {DELEGATION_PROFILE_ID: value}
        with raises("invalid_authorization"):
            verify_published_agent(source, now=p.clock.now)


def test_signature_value_length_is_shape():
    p = Party(Clock())
    source = _broken_kel(p.source())
    source["descriptor"]["signature"]["value"] = "AAAA"
    with raises("invalid_authorization"):
        verify_published_agent(source, now=p.clock.now)
    # under a good KEL too, before the seq is compared (never stale_peer_binding)
    source = p.source()
    source["descriptor"]["signature"].update(value="AAAA", seq=99)
    with raises("invalid_authorization"):
        verify_published_agent(source, now=p.clock.now)


def _forks():
    """Two branches of one identity delegating the same key ``k`` at seq 2: ``a`` (a dlg, then
    ``k`` at 1001) and ``b``, which recovers ``a`` (a rot, then ``k`` at 1500)."""
    root, nxt, k = generate_software_key(), generate_software_key(), generate_software_key()
    icp = create_inception(root, key_digest(nxt.scheme, nxt.public_key()), 1000)
    s0 = verify_kel([icp], 1000)
    a = [icp, create_signing_delegation(s0, root, generate_software_key().public_key(), 1000)]
    a.append(create_signing_delegation(verify_kel(a, 1001), root, k.public_key(), 1001))
    rot = create_rotation(
        s0, nxt, key_digest("ml-dsa-65", generate_software_key().public_key()), 1500
    )
    b = [icp, rot]
    b.append(create_signing_delegation(verify_kel(b, 1500), nxt, k.public_key(), 1500))
    assert reconcile_kel(verify_kel(a, 1600), verify_kel(b, 1600))[1] == "recovered"
    return SoftwareIdentity(root, None, k, a, 1001), b


def test_a_document_of_a_recovered_branch_is_stale_under_the_new_kel():
    old, b = _forks()
    source = create_published_agent(
        old, relays=["https://relay.example"], prekey=PrekeyVault().current(), now=1001
    )
    card = create_card_record(
        old, home="https://relay.example", contact="closed", listed=False, now=1001
    )
    verify_published_agent(source, now=1001)
    with raises("stale_peer_binding"):
        verify_published_agent({**source, "kel": b}, now=1600)
    with raises("stale_peer_binding"):
        verify_card_bundle({**card, "kel": b}, 1600)


def test_documents_are_issued_no_earlier_than_the_kels_last_event():
    ident = SoftwareIdentity.generate(now=2000)
    source = create_published_agent(
        ident, relays=["https://relay.example"], prekey=PrekeyVault().current(), now=1900
    )
    assert source["descriptor"]["issuedAt"] == 2000
    verify_published_agent(source, now=1900)
    card = create_card_record(
        ident, home="https://relay.example", contact="closed", listed=False, now=1900
    )
    assert card["card"]["issuedAt"] == 2000
    verify_card_bundle(card, 1900)
