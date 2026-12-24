from __future__ import annotations

import json
from contextlib import contextmanager
from decimal import Decimal
from fractions import Fraction

import pytest

from ace import (
    ACEError,
    MemoryStore,
    NetworkClient,
    PeerStore,
    PrekeyVault,
    RelayClient,
    SoftwareIdentity,
    create_inception,
    create_published_agent,
    create_signing_delegation,
    generate_software_key,
    key_digest,
    verify_kel,
)
from ace._xwing import DecapsulationKey
from ace.keys import SoftwareKey

from .fake_relay import FakeRelay

NOW = 1760140800


def prekey_public_key(seed: bytes) -> bytes:
    return DecapsulationKey(seed).public_key


#: A peer prekey for private content (any X-Wing public key; senders offer one per packet).
PEER_PREKEY = prekey_public_key(bytes(range(32)))
# Not integer Unix seconds in [0, 2^53-1].
BAD_CLOCK_VALUES = (
    float("nan"),
    float("inf"),
    float("-inf"),
    -1,
    -0.5,
    True,
    False,
    "1",
    None,
    1 << 53,
    Fraction(10**400),
    Fraction(10**400 + 1, 3),
    Fraction(-1, 2),
    Decimal("NaN"),
    Decimal("1"),
)


@contextmanager
def raises(code: str):
    with pytest.raises(ACEError) as info:
        yield info
    assert info.value.code == code, f"expected {code}, got {info.value.code}: {info.value.message}"


class Clock:
    def __init__(self, now: int = NOW) -> None:
        self.now = now

    def __call__(self) -> int:
        return self.now


class Party:
    """An identity with its store, prekey vault and peer store (no network). ``born``: when its
    KEL was made (default ten seconds ago); it signs nothing dated earlier."""

    def __init__(
        self,
        clock: Clock,
        relay: str = "https://relay.example",
        *,
        born: int | None = None,
        **descriptor,
    ) -> None:
        self.clock = clock
        self.identity = SoftwareIdentity.generate(now=clock.now - 10 if born is None else born)
        self.id = self.identity.get_ace_id()
        self.store = MemoryStore()
        self.vault = PrekeyVault()
        self.vault.current(clock.now - 10)
        self.peers = PeerStore(self.store, clock=clock)
        self.relay = relay
        self.descriptor = descriptor

    def source(self, **overrides) -> dict:
        kw = {
            "relays": [self.relay],
            "prekey": self.vault.current(),
            "profiles": [],
            "now": self.clock.now,
            **self.descriptor,
        }
        kw.update(overrides)
        return create_published_agent(self.identity, **kw)


def with_fallback(now: int) -> tuple[SoftwareIdentity, SoftwareKey, str]:
    """An identity whose log commits a fallback root, its next root and the fallback's digest."""
    root, next_root, fallback, signing = (generate_software_key() for _ in range(4))
    nxt, fb = (key_digest(k.scheme, k.public_key()) for k in (next_root, fallback))
    icp = create_inception(root, nxt, now, fb)
    dlg = create_signing_delegation(verify_kel([icp], now), root, signing.public_key(), now)
    return SoftwareIdentity(root, next_root, signing, [icp, dlg], now), next_root, fb.hex()


class Net:
    """A fake relay and NetworkClients sharing one settable clock; ``close`` closes them all."""

    def __init__(self) -> None:
        self.clock = Clock()
        self.relay = FakeRelay(clock=self.clock)
        self.clients: list[NetworkClient] = []

    def rc(self, url: str | None = None) -> RelayClient:
        return RelayClient(url or self.relay.url, allow_loopback=True, clock=self.clock)

    def agent(
        self,
        identity: SoftwareIdentity | None = None,
        *,
        home: str | None = None,
        vault: PrekeyVault | None = None,
        publish: bool = True,
        **kw,
    ) -> NetworkClient:
        """A client homed on ``home`` (default this relay); ``received`` collects its messages.
        ``publish`` registers it on demand."""
        received: list = []
        c = NetworkClient.open(
            identity or SoftwareIdentity.generate(now=self.clock.now - 10),
            MemoryStore(),
            self.rc(home),
            vault or PrekeyVault(clock=self.clock),
            on_message=received.append,
            clock=self.clock,
            **kw,
        )
        c.received = received
        self.clients.append(c)
        if publish:
            c.publish()
        return c

    def close(self) -> None:
        for c in self.clients:
            c.close()
        self.relay.close()


def wire(packet: dict) -> bytes:
    return json.dumps(packet, separators=(",", ":")).encode()


def open_packet(packet, sender, vault, *, now: int):
    """Decode, verify, decrypt and decode a packet; schema checks are the caller's."""
    from ace import PrivateMessage, decode_content, decode_packet, decrypt_packet, verify_packet
    from ace.packet import check_window

    p = decode_packet(packet) if isinstance(packet, dict) else packet
    verify_packet(p, sender, now)
    check_window(p, now)
    return PrivateMessage.of(p, decode_content(decrypt_packet(p, vault, now)))


def retained(vault) -> list[str]:
    """The superseded prekey IDs a vault still holds (white-box)."""
    return [r.prekey.id for r in vault._state.retired]
