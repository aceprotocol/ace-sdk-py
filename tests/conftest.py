import functools

import pytest

from ace import descriptor

from .fake_relay import FakeRelay
from .helpers import Net


@pytest.fixture
def relay():
    r = FakeRelay()
    yield r
    r.close()


@pytest.fixture
def net():
    n = Net()
    yield n
    n.close()


@pytest.fixture
def pair(net):
    """Alice (open, listed, ``@alice``) and Bob (closed), both published."""
    return net.agent(contact="open", listed=True, handle="alice"), net.agent()


@pytest.fixture
def short_descriptors(monkeypatch):
    """Peers publishing 24-hour descriptors: a held request (24 h) can outlive its source."""
    short = functools.partial(descriptor.create_published_agent, lifetime=86_400)
    monkeypatch.setattr("ace.network.create_published_agent", short)
