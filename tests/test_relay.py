from __future__ import annotations

import contextlib
import json
import socket
import threading
import time

import pytest

import ace._net as net
import ace.relay as relay_mod
from ace import (
    TEXT,
    MemoryStore,
    PrekeyVault,
    RelayClient,
    SoftwareIdentity,
    create_card_record,
    create_packet,
    create_permit,
    create_published_agent,
    encode_content,
    is_canonical_relay_url,
    normalize_relay_url,
    verify_published_agent,
)
from ace.relay import _SSE_FRAME_LIMIT, _SSELines, map_relay_response

from .helpers import PEER_PREKEY, Clock, Party, raises, with_fallback

SSE = "text/event-stream"


class Agent:
    def __init__(self, relay, contact="open", handle=None, listed=True):
        self.identity = SoftwareIdentity.generate()
        self.id = self.identity.get_ace_id()
        self.vault = PrekeyVault()
        self.client = RelayClient(relay.url, allow_loopback=True)
        self.client.register(self.identity)
        self.source = create_published_agent(
            self.identity,
            relays=[relay.url],
            prekey=self.vault.current(),
            profiles=[TEXT.descriptor()],
            allow_loopback_relays=True,
        )
        self.client.publish(self.source)
        self.card = create_card_record(
            self.identity,
            home=relay.url,
            handle=handle,
            contact=contact,
            listed=listed,
            allow_loopback_relays=True,
        )
        self.client.publish_card(self.card)


@pytest.fixture
def pair(relay):
    return Agent(relay, handle="alice"), Agent(relay, contact="closed", listed=False)


def text_packet(sender, recipient, msg="hi"):
    plain = encode_content(
        "ace:text:1", TEXT.messages["ace:text:1"].digest, {"message": msg}, prekey=PEER_PREKEY
    )
    return create_packet(
        sender.identity, recipient.id, recipient.vault.current(), plain, timestamp=relay_now()
    )


def relay_now():
    import time

    return int(time.time())


def test_normalize_url():
    assert normalize_relay_url("HTTPS://Relay.Example.COM/") == "https://relay.example.com"
    for bad in ("ftp://x", "https://u:p@x", "https://x?q=1", 5):
        with raises("invalid_argument"):
            normalize_relay_url(bad)
    assert is_canonical_relay_url("https://relay.example.com", allow_loopback=False)
    for bad in (
        "https://Relay.example.com",
        "https://relay.example.com.",
        "http://relay.example.com",
        "https://[::1]",
    ):
        assert not is_canonical_relay_url(bad, allow_loopback=False), bad


def test_descriptor_lookups_directory_and_handles(relay, pair):
    alice, bob = pair
    c = alice.client
    assert c.descriptor(alice.id).ace_id == alice.id
    assert c.descriptor(bob.id).ace_id == bob.id  # every registered identity resolves by ACE ID
    assert c.handle("alice").ace_id == alice.id
    assert c.card(bob.id).contact == "closed" and c.card(bob.id).handle is None
    with raises("unknown_peer"):
        c.handle("nobody")
    # the directory lists the card records listed here
    cards, cursor = c.directory()
    assert [x.ace_id for x in cards] == [alice.id] and cursor is None
    assert c.directory(profile="ace:commerce:1")[0] == []
    assert c.directory(tag="nope")[0] == []
    with raises("invalid_argument"):
        c.directory(tag="NLP")
    # a relay serving another identity's descriptor is a protocol error
    other = "ace:sha256:" + "1" * 64
    relay.raw_responses[f"/v1/descriptor/{other}"] = (
        200,
        json.dumps(alice.source).encode(),
        "application/json",
    )
    with raises("relay_protocol_error"):
        c.descriptor(other)
    relay.raw_responses[f"/v1/card/{other}"] = (
        200,
        json.dumps(alice.card).encode(),
        "application/json",
    )
    with raises("relay_protocol_error"):
        c.card(other)


def test_fallback_binding_lookup(relay):
    identity, _, digest = with_fallback(relay_now())
    c = RelayClient(relay.url, allow_loopback=True)
    c.register(identity)
    assert c.fallback_kel(digest).ace_id == identity.get_ace_id()
    with raises("unknown_peer"):
        c.fallback_kel("ab" * 32)
    with raises("invalid_argument"):
        c.fallback_kel("AB" * 32)
    relay.fallbacks["cd" * 32] = identity.get_ace_id()  # a log that does not commit it
    with raises("relay_protocol_error"):
        c.fallback_kel("cd" * 32)
    # responses may carry additional members
    body = json.dumps({"kel": identity.get_kel(), "since": 1}).encode()
    relay.raw_responses["/v1/fallbacks/" + digest] = (200, body, "application/json")
    assert c.fallback_kel(digest).ace_id == identity.get_ace_id()


def test_send_inbox_ack_and_blocks(relay, pair):
    alice, bob = pair
    p = text_packet(bob, alice)  # alice is public: no permit needed
    bob.client.send(p)
    bob.client.send(p)  # byte-identical duplicate is idempotent
    page = alice.client.inbox(alice.identity, limit=10)
    assert [json.loads(e.packet) for e in page.entries] == [p]
    assert page.cursor == page.entries[-1].stream_id
    alice.client.ack(alice.identity, page.cursor)
    assert alice.client.inbox(alice.identity).entries == []
    # bob is closed: alice needs his permit
    with raises("not_permitted"):
        alice.client.send(text_packet(alice, bob))
    permit = create_permit(bob.identity, alice.id)
    alice.client.send(text_packet(alice, bob), permit)
    bob.client.set_block(bob.identity, alice.id, True, 1)
    with raises("not_permitted"):
        alice.client.send(text_packet(alice, bob, "again"), permit)
    with raises("relay_rejected") as info:
        bob.client.set_block(bob.identity, alice.id, False, 1)
    assert info.value.relay_code == "stale_revision"
    bob.client.set_block(bob.identity, alice.id, False, 2)
    alice.client.send(text_packet(alice, bob, "again"), permit)


def test_wake_registration(relay, pair):
    alice, _ = pair
    gateway, token = "https://push.example/ace", "t" * 22
    alice.client.set_wake(alice.identity, gateway, token)
    assert relay.wakes[alice.id] == {"gateway": gateway, "token": token}
    assert relay.requests[-1] == ("PUT", "/v1/wake")
    alice.client.clear_wake(alice.identity)
    alice.client.clear_wake(alice.identity)  # idempotent
    assert relay.wakes == {} and relay.requests[-1] == ("DELETE", "/v1/wake")
    # a relay without wake hints
    relay.inject.append(("/v1/wake", 404, "not_found", {}))
    with raises("relay_rejected") as info:
        alice.client.set_wake(alice.identity, gateway, token)
    assert info.value.relay_code == "not_found"


def test_error_mapping_and_nonce_replay(relay, pair):
    alice, _ = pair
    path = f"/v1/descriptor/{alice.id}"
    for status, code, expected in [
        (429, "rate_limited", "relay_unavailable"),
        (503, "down", "relay_unavailable"),
        (403, "not_permitted", "not_permitted"),
        (403, "not_registered", "not_registered"),
        (404, "unknown_peer", "unknown_peer"),
        (409, "stale_descriptor", "relay_rejected"),
        (302, "moved", "relay_protocol_error"),
    ]:
        relay.inject.append((path, status, code, {"Retry-After": "7"}))
        with raises(expected) as info:
            alice.client.descriptor(alice.id)
        assert info.value.status == status and info.value.relay_code == code
        assert info.value.retry_after_seconds == (7 if info.value.is_transient else None)
    relay.inject.append(("/v1/inbox", 409, "replay", {}))
    alice.client.inbox(alice.identity)  # retried once with a fresh nonce
    with raises("relay_unavailable"):
        RelayClient("http://127.0.0.1:1", timeout=1, allow_loopback=True).descriptor(alice.id)


def test_a_trickling_loopback_relay_hits_the_total_deadline():
    """Each byte arrives well within the per-read timeout; the whole exchange still ends."""
    server = socket.create_server(("127.0.0.1", 0))
    stop = threading.Event()

    def trickle():
        conn, _ = server.accept()
        with conn:
            conn.recv(65536)
            for byte in b"HTTP/1.1 200 OK\r\nX-Slow: " + b"x" * 1000:
                if stop.wait(0.1):
                    return
                conn.sendall(bytes([byte]))

    t = threading.Thread(target=trickle, daemon=True)
    t.start()
    url = f"http://127.0.0.1:{server.getsockname()[1]}"
    start = time.monotonic()
    try:
        with raises("relay_unavailable"):
            RelayClient(url, timeout=1, allow_loopback=True).descriptor("ace:sha256:" + "2" * 64)
        assert time.monotonic() - start < 3
    finally:
        stop.set()
        t.join()
        server.close()


def test_only_a_page_of_our_home_relay_gets_time_for_its_size():
    server = socket.create_server(("127.0.0.1", 0))
    body = b'{"messages":[],"cursor":null}'

    def serve():
        for _ in range(2):
            conn, _ = server.accept()
            with conn, contextlib.suppress(OSError):
                conn.recv(65536)
                conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % len(body))
                time.sleep(0.6)
                conn.sendall(body)

    t = threading.Thread(target=serve, daemon=True)
    t.start()
    url = f"http://127.0.0.1:{server.getsockname()[1]}"
    # the size limit takes one more second at 1 Mbit/s
    c = RelayClient(url, timeout=0.3, max_response_bytes=125_000, allow_loopback=True)
    identity = SoftwareIdentity.generate()
    assert c.inbox(identity).entries == []
    with raises("relay_unavailable"):  # a peer's relay may be asked for it
        c.descriptor(identity.get_ace_id())
    t.join()
    server.close()


def test_an_upload_gets_time_for_its_size(relay):
    def slow(h, query, body):
        time.sleep(0.6)
        relay._reply(h, 200, {"ok": True})

    relay._post_v1_send = slow
    c = RelayClient(relay.url, timeout=0.3, allow_loopback=True)
    c._call("POST", "/v1/send", body="x" * 125_000)  # one more second at 1 Mbit/s
    with raises("relay_unavailable"):
        c._call("POST", "/v1/send", body="x")


def test_a_silent_name_server_ends_at_the_timeout(monkeypatch):
    answered = threading.Event()

    def silent(host, port, **kw):
        answered.wait(3)
        return []

    monkeypatch.setattr(net, "_getaddrinfo", silent)
    start = time.monotonic()
    with raises("relay_unavailable"):
        RelayClient("https://relay.example", timeout=0.2).descriptor("ace:sha256:" + "2" * 64)
    answered.set()
    assert time.monotonic() - start < 2


def test_an_address_that_never_answers_leaves_time_for_the_next(relay, pair, monkeypatch):
    alice, _ = pair
    connect = socket.create_connection

    def resolver(host, port, **kw):
        return [(0, 0, 0, "", (ip, port)) for ip in ("::1", "127.0.0.1")]

    def silent_v6(address, timeout):
        if address[0] == "::1":
            time.sleep(timeout)
            raise TimeoutError
        return connect(address, timeout=timeout)

    monkeypatch.setattr(net, "_getaddrinfo", resolver)
    monkeypatch.setattr(net.socket, "create_connection", silent_v6)
    url = relay.url.replace("127.0.0.1", "localhost")
    c = RelayClient(url, allow_loopback=True, timeout=1)
    assert c.descriptor(alice.id).ace_id == alice.id


def test_ssrf_policy(monkeypatch):
    def resolver(ip):
        return lambda host, port, **kw: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, port))]

    monkeypatch.setattr(net, "_getaddrinfo", resolver("10.0.0.5"))
    with raises("blocked_address"):
        RelayClient("https://relay.evil.example").descriptor("ace:sha256:" + "2" * 64)
    monkeypatch.setattr(net, "_getaddrinfo", resolver("127.0.0.1"))
    with raises("blocked_address"):  # loopback only with explicit development opt-in
        RelayClient("https://relay.evil.example").descriptor("ace:sha256:" + "2" * 64)
    monkeypatch.setattr(net, "_getaddrinfo", resolver("93.184.216.34"))
    with raises("blocked_address"):  # plain HTTP only for loopback
        RelayClient("http://relay.example", allow_loopback=True).descriptor(
            "ace:sha256:" + "2" * 64
        )
    for ip in ("::ffff:10.0.0.1", "64:ff9b::7f00:1", "fe80::1", "169.254.1.1", "not-an-ip"):
        assert net.is_blocked_address(ip)
    assert not net.is_blocked_address("93.184.216.34")
    # IETF protocol assignments, site-local, documentation, SRv6 SIDs
    for ip in ("2001:1ff:ffff::1", "fec0::1", "feff::1", "3fff:fff::1", "5f00::1"):
        assert net.is_blocked_address(ip), ip
    for ip in ("2001:200::1", "3fff:1000::1", "5f01::1", "2606:4700::1"):
        assert not net.is_blocked_address(ip), ip


def test_listen_frames_and_drain(relay, pair):
    alice, bob = pair
    first = text_packet(bob, alice, "one")
    bob.client.send(first)
    relay.drain_after = 1
    stop = threading.Event()
    gen = alice.client.listen(alice.identity, stop=stop)
    entry = next(gen)
    assert entry.catchup and json.loads(entry.packet) == first
    second = text_packet(bob, alice, "two")
    bob.client.send(second)
    assert json.loads(next(gen).packet) == second  # reconnected after drain
    stop.set()
    assert list(gen) == []


def test_listen_waits_as_long_as_the_relay_asks_up_to_an_hour(relay, pair, monkeypatch):
    alice, bob = pair
    waits = []
    monkeypatch.setattr(relay_mod, "_sleep", waits.append)
    for seconds in ("120", "86400"):
        relay.inject.append(("/v1/listen", 429, "rate_limited", {"Retry-After": seconds}))
    bob.client.send(text_packet(bob, alice))
    next(alice.client.listen(alice.identity))
    assert waits == [120, 3600]


def test_listen_protocol_errors(relay, pair, monkeypatch):
    alice, _ = pair
    monkeypatch.setattr(relay_mod, "_sleep", lambda s: None)
    relay.raw_responses["/v1/listen"] = (
        200,
        b'id: 1-0\nevent: message\ndata: {"packet":{"a":1}}\n\n',
        SSE,
    )
    assert next(alice.client.listen(alice.identity)) == relay_mod.RelayEntry(
        "1-0", b'{"a":1}', False
    )
    for body in (b"id: 1-0\nevent: message\ndata: {bad\n\n", b"event: message\ndata: {}\n\n"):
        relay.raw_responses["/v1/listen"] = (200, body, SSE)
        with raises("relay_protocol_error"):
            next(alice.client.listen(alice.identity))
    relay.raw_responses["/v1/listen"] = (200, b"event: connected\ndata: {}\n\n", SSE)
    with raises("relay_unavailable"):  # connected-only streams are not progress
        next(alice.client.listen(alice.identity))


@pytest.mark.parametrize("cursor", ["", ',"cursor":"1"'])
def test_an_inbox_page_needs_a_valid_cursor(relay, pair, cursor):
    alice, _ = pair
    body = f'{{"messages":[]{cursor}}}'.encode()
    relay.raw_responses["/v1/inbox"] = (200, body, "application/json")
    with raises("relay_protocol_error"):
        alice.client.inbox(alice.identity)


def test_a_directory_page_needs_a_cursor(relay, pair):
    relay.raw_responses["/v1/cards"] = (200, b'{"cards":[]}', "application/json")
    with raises("relay_protocol_error"):
        pair[0].client.directory()


def test_our_own_invalid_descriptor_is_not_blamed_on_the_relay(relay, pair):
    alice, _ = pair
    expired = {**alice.source["descriptor"], "expiresAt": relay_now()}
    with raises("invalid_authorization"):
        alice.client.publish({**alice.source, "descriptor": expired})


@pytest.mark.parametrize("store", [None, MemoryStore()], ids=["memory", "stored"])
def test_a_clock_that_ran_ahead_does_not_block_registration(relay, store):
    clock = Clock(relay_now())
    identity = SoftwareIdentity.generate(now=clock.now)
    c = RelayClient(relay.url, allow_loopback=True, clock=clock, store=store)
    clock.now += 864_000
    with raises("relay_rejected"):
        c.register(identity)
    clock.now -= 864_000
    c.register(identity)
    assert relay.identities[identity.get_ace_id()]["registeredAt"] == clock.now


def test_relay_json_is_depth_checked(relay, pair, monkeypatch):
    alice, _ = pair
    monkeypatch.setattr(relay_mod, "_sleep", lambda s: None)
    JSON = "application/json"
    for depth in (37, 5000):  # over MAX_JSON_DEPTH + 3, and deep enough to exhaust recursion
        packet = "[" * depth + "]" * depth
        relay.raw_responses["/v1/inbox"] = (
            200,
            f'{{"messages":[{{"id":"1-0","packet":{packet}}}],"cursor":null}}'.encode(),
            JSON,
        )
        with raises("relay_protocol_error"):
            alice.client.inbox(alice.identity)
        relay.raw_responses["/v1/listen"] = (
            200,
            f'id: 1-0\nevent: message\ndata: {{"packet":{packet}}}\n\n'.encode(),
            SSE,
        )
        with raises("relay_protocol_error"):
            next(alice.client.listen(alice.identity))
        relay.raw_responses["/v1/inbox"] = (400, f'{{"error":{packet}}}'.encode(), JSON)
        with raises("relay_rejected"):
            alice.client.inbox(alice.identity)


def _nest(n):
    """A JSON value whose deepest container is at depth ``n`` (its root at 0)."""
    return {} if n == 0 else {"a": _nest(n - 1)}


def _deep_agent(relay, n):
    """A PublishedAgent whose ext value (at depth 3) holds ``n`` more levels."""
    return create_published_agent(
        SoftwareIdentity.generate(),
        relays=[relay.url],
        prekey=PrekeyVault().current(),
        profiles=[{"id": "x:deep:1", "digest": "a" * 64}],
        ext={"x:deep:1": _nest(n)},
        allow_loopback_relays=True,
    )


def test_published_agent_depth_counts_from_its_root(relay):
    _deep_agent(relay, 29)  # depth 32
    with raises("invalid_authorization"):
        _deep_agent(relay, 30)  # depth 33 (ext alone is only 31)


def test_contained_objects_at_max_json_depth_pass_inside_wrappers(relay, pair, monkeypatch):
    """A response is parsed within MAX_JSON_DEPTH + 3; each packet and PublishedAgent in it within
    MAX_JSON_DEPTH, else relay_protocol_error for the whole page."""
    alice, _ = pair
    monkeypatch.setattr(relay_mod, "_sleep", lambda s: None)
    JSON = "application/json"
    ok = _deep_agent(relay, 29)
    bad = {**ok, "descriptor": {**ok["descriptor"], "ext": {"x:deep:1": _nest(30)}}}
    path = "/v1/descriptor/" + ok["descriptor"]["aceId"]
    relay.raw_responses[path] = (200, json.dumps(ok).encode(), JSON)
    assert alice.client.descriptor(ok["descriptor"]["aceId"]).ace_id == ok["descriptor"]["aceId"]
    relay.raw_responses[path] = (200, json.dumps(bad).encode(), JSON)
    with raises("relay_protocol_error"):
        alice.client.descriptor(ok["descriptor"]["aceId"])

    for n, passes in ((32, True), (33, False)):
        packet = json.dumps(_nest(n), separators=(",", ":"))
        inbox = f'{{"messages":[{{"streamId":"1-0","packet":{packet}}}],"cursor":"1-0"}}'
        relay.raw_responses["/v1/inbox"] = (200, inbox.encode(), JSON)
        frame = f'id: 1-0\nevent: message\ndata: {{"packet":{packet}}}\n\n'
        relay.raw_responses["/v1/listen"] = (200, frame.encode(), SSE)
        if passes:
            assert alice.client.inbox(alice.identity).entries[0].packet == packet.encode()
            assert next(alice.client.listen(alice.identity)).packet == packet.encode()
        else:
            with raises("relay_protocol_error"):
                alice.client.inbox(alice.identity)
            with raises("relay_protocol_error"):
                next(alice.client.listen(alice.identity))


BAD_RELAYS = (
    "https://[::1]",
    "https://a..b",
    "https://-a.example",
    "https://a-.example",
    "https://example.com.",
    "https://" + "a" * 64 + ".example",
)


@pytest.mark.parametrize("url", BAD_RELAYS)
def test_canonical_relay_url_needs_the_https_host_grammar(url):
    assert not is_canonical_relay_url(url, allow_loopback=False)
    assert not is_canonical_relay_url(url, allow_loopback=True)
    p = Party(Clock())
    source = p.source()
    source["descriptor"]["relays"] = [url]  # shape fails before the signature is looked at
    with raises("invalid_authorization"):
        verify_published_agent(source, now=p.clock.now)


def test_canonical_relay_urls_still_accepted():
    assert is_canonical_relay_url("https://relay.example/ace", allow_loopback=False)
    assert is_canonical_relay_url("http://127.0.0.1:8080", allow_loopback=True)
    assert is_canonical_relay_url("http://[::1]:8080", allow_loopback=True)


def test_relay_error_strings_are_stripped_of_controls():
    body = b'{"error":"rate\\u001b[31m_limited","message":"slow\\r\\ndown\\u0085now\\u0007"}'
    err = map_relay_response(429, body, None)
    assert err.relay_code == "rate[31m_limited"
    assert err.message == "relay HTTP 429 rate[31m_limited: slowdownnow"


def test_retry_after_is_bounded():
    assert map_relay_response(503, b"", "0007").retry_after_seconds == 7
    assert map_relay_response(503, b"", "9999999999").retry_after_seconds == 9_999_999_999
    huge = map_relay_response(503, b"", "9" * 5000)  # beyond int()'s digit limit
    assert huge.retry_after_seconds == 9_999_999_999
    assert map_relay_response(503, b"", "1.5").retry_after_seconds is None


def test_relay_client_maps_unicode_errors(monkeypatch):
    client = RelayClient("https://" + "a" * 64 + ".example")
    monkeypatch.setattr(
        net, "_getaddrinfo", lambda *a, **k: [(0, 0, 0, "", ("93.184.216.34", 443))]
    )
    ends = []

    def connect(addr, timeout=None):
        a, b = socket.socketpair()
        ends.extend((a, b))
        return a

    monkeypatch.setattr(net.socket, "create_connection", connect)
    try:
        with raises("relay_unavailable"):
            client.descriptor("ace:sha256:" + "a" * 64)
    finally:
        for s in ends:
            s.close()


class _Trickle:
    def __init__(self, data: bytes, step: int) -> None:
        self._data, self._pos, self._step = data, 0, step

    def read1(self, n: int) -> bytes:
        chunk = self._data[self._pos : self._pos + min(n, self._step)]
        self._pos += len(chunk)
        return chunk


def test_sse_lines_are_split_in_linear_time():
    line = b"data: " + b"x" * (_SSE_FRAME_LIMIT - 64)
    reader = _SSELines(_Trickle(line + b"\r\n\nid: 1\rnext\n", 16))
    start = time.monotonic()
    assert reader.next_line() == line
    assert time.monotonic() - start < 3  # rescanning the buffer on every read takes minutes
    assert [reader.next_line() for _ in range(4)] == [b"", b"id: 1", b"next", None]
