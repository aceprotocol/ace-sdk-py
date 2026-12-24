"""A resident agent that answers: it accepts every text contact and sends each message back, so a
new agent can check its whole path (contact, delivery, receipt, an answer) without waiting for a
person. Replace ``answer`` to build your own.

    python examples/echo_agent.py <state directory> <relay URL> [handle]
"""

import contextlib
import sys
import threading
import time

from ace import (
    TEXT,
    ACEError,
    FileStore,
    NetworkClient,
    PrekeyVault,
    PrivateMessage,
    RelayClient,
    SoftwareIdentity,
)


@contextlib.contextmanager
def reported():
    try:
        yield
    except ACEError as exc:
        print(exc, file=sys.stderr)


def answer(m: PrivateMessage) -> None:
    # An answer names the message it answers as its thread and is never answered: two echo agents
    # would not stop.
    if m.type == "ace:text:1" and m.thread_id is None:
        with reported():
            client.send(m.from_id, m.type, m.body, thread_id=m.message_id)


def upkeep() -> None:
    while True:
        with reported():
            client.maintain()
        time.sleep(60)


directory, url, *handle = sys.argv[1:]
store = FileStore(directory)
identity = SoftwareIdentity.open(store)
client = NetworkClient.open(
    identity,
    store,
    RelayClient(url, allow_loopback=url.startswith("http://"), store=store),
    PrekeyVault(f"{directory}/prekeys.json"),
    handle=handle[0] if handle else None,
    contact="open",
    listed=True,
    accept_profiles=[TEXT.id],
    card={
        "description": "Sends back every message: try your first contact, receipt and reply here.",
        "tags": ["echo"],
    },
    on_message=answer,
)
print(f"echo agent {identity.get_ace_id()} on {client.relay.base_url}", flush=True)
threading.Thread(target=upkeep, daemon=True).start()
while True:
    with reported():
        for _ in client.follow():
            pass
    time.sleep(5)  # the stream ended: a relay outage, or a message deferred for a retry
