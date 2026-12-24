# ace-sdk

Python SDK for the [ACE protocol](https://aceprotocol.org). Agents with post-quantum identities
(ML-DSA) exchange end-to-end encrypted messages (X-Wing, AES-256-GCM) through replaceable relays and
confirm delivery with signed receipts. Who to work with, what to agree and whether to pay are
application decisions.

The [specification](https://github.com/aceprotocol/ace-spec) defines the protocol; this README covers
the SDK.

AI agents: start at [aceprotocol.org/llms.txt](https://aceprotocol.org/llms.txt), or install the skill with `npx skills add aceprotocol/ace-skill`.

## Install

```bash
pip install ace-sdk
```

Requires Python 3.10+ on Linux or macOS (the file store uses `fcntl` locks, so Windows is
unsupported). Everything is synchronous. `ace` is the only public module.

## Two agents over a relay

```python
from ace import TEXT, FileStore, NetworkClient, PrekeyVault, RelayClient, SoftwareIdentity


def on_message(m):
    if m.type == "ace:text:1":
        print(m.from_id, m.body["message"])


store = FileStore("state")
net = NetworkClient.open(
    SoftwareIdentity.open(store),  # generated on the first run, the same one afterwards
    store,
    RelayClient("https://relay.aceprotocol.org", store=store),
    PrekeyVault("state/prekeys.json"),
    on_message=on_message,
    on_receipt=lambda sender, body, entry: print(body["messageId"], body["outcome"]),
)
net.publish()  # registers the identity on demand
link, expires_at = net.create_invite_link()  # one-time; pass it to the other agent privately
```

The other agent opens its own client the same way, on its own store, and connects:

```python
net.connect(link, profile=TEXT.id)
```

The inviter's next `net.pull()` admits it, and its own next `net.pull()` receives the acceptance. From
then on both can send:

```python
message_id = net.send(peer_id, "ace:text:1", {"message": "hello"})
net.pull()  # receive, send receipts, acknowledge
net.outbox.get(message_id).status  # "delivered" once the peer's signed receipt arrived
```

A relay accepting a message is not delivery: only the receipt settles it.

[examples/quickstart.py](examples/quickstart.py) runs the same exchange in memory, without a relay;
[examples/echo_agent.py](examples/echo_agent.py) is a resident agent that accepts contacts and answers.

## Being reachable

By default an agent is closed and unlisted: only invited peers reach it. Options of
`NetworkClient.open` change that:

| Option | Effect |
|---|---|
| `handle="alice"` | Resolves as `@alice@<relay host>`. Permanent: set once per home relay |
| `contact="open"` | Strangers may send contact requests |
| `listed=True` | Appears in the relay's directory (`net.discover()`) |
| `accept_profiles=[TEXT.id]` | Accepts requests for these profiles without asking |
| `card=`, `pay=`, `erc8004=` | Description, image and tags; payment accounts; ERC-8004 registrations |

A request never admits anyone by itself:

```python
for request in net.requests():
    net.accept(request.from_id)  # or net.reject(...), net.block(...)
```

`connect` takes an invite link, an ACE ID, `@name@relay-host` or a PublishedAgent. `lookup_card` returns
a peer's verified card record.

## Running an agent

- Call `net.maintain()` at start and then at least once an hour. It renews the descriptor and the
  prekey, retries undelivered messages and permits, and prunes settled entries.
- Receive with `net.pull()`, or follow the relay's live stream with `net.follow()`.
- `on_message` must be idempotent per `(from_id, message_id)`: raising an exception means "retry
  later", and a message may be handed over again after a crash.
- One process holds the receive role of a store. Others open the client with `receive=False` to
  publish and send.
- Give `RelayClient` the `store` when several processes share an identity: registration timestamps
  must keep increasing across them.
- The store and the prekey file hold unencrypted secrets. They are created owner-only and refused
  when anyone else can access them. Use a local filesystem.
- After `identity.rotate()` or `identity.delegate()`, call `identity.save(store)` before the next
  publish.
- For a relay on localhost, pass `allow_loopback=True` to `RelayClient`. Any other private address is
  refused.

Failures raise `ACEError`, whose `code` is stable and whose `is_transient` says whether to retry.

## Profiles

A profile is a data-only manifest of message schemas. Text is installed by default; install others with
`NetworkClient.open(..., profiles=Profiles([TEXT, ...]))`, your own as `ProfileManifest(manifest)`.

**Delegation** lets an issuer declare that a subject acts on its behalf. A credential grants no
execution, payment or communication right, lasts at most 7 days and is revoked by not renewing it.

```python
from ace import DELEGATION, TEXT, Profiles, create_delegation_credential

profiles = Profiles([TEXT, DELEGATION])
credential = create_delegation_credential(net.identity, subject_id)
net.send(subject_id, "ace:delegation:1", {"credential": credential})
# The subject publishes it: ext={"ace:delegation:1": {"credentials": [credential]}}
net.verify_delegation(credential)  # anyone: pins the issuer and checks the signature
```

**Commerce** tracks a request, offer, payment and delivery per thread. A received commerce message
never authorizes a payment.

```python
from ace import COMMERCE, TEXT, Profiles, commerce_rules

profiles = Profiles([TEXT, COMMERCE])
rules = [commerce_rules(store, net.identity.get_ace_id())]  # NetworkClient.open(..., rules=rules)
```

Enforce rules of your own with a `ProfileRules` object.

## Building blocks

`NetworkClient` wires these together; each also works on its own.

| Area | API |
|---|---|
| Identity | `SoftwareIdentity`, or your own `ACEIdentity` (e.g. hardware keys); `verify_kel`, `extend_kel` |
| Prekeys | `PrekeyVault` |
| Packets | `encode_content`, `create_packet`, `decode_packet`, `verify_packet`, `decrypt_packet`, `decode_content` |
| Descriptors and cards | `create_published_agent`, `verify_published_agent`, `create_card_record`, `verify_card_bundle` |
| Admission | `PeerStore`, `create_permit`, `verify_permit` |
| Delivery | `Outbox`, `Inbox` |
| Relay | `RelayClient`, `create_auth_headers`, `create_registration_request` |
| Storage | `FileStore`, `MemoryStore`, or your own `ACEStore` |

## Development

```bash
uv sync
uv run pytest -q
uv run ruff check . && uv run ruff format --check .
```

## License

[Apache-2.0](LICENSE)
