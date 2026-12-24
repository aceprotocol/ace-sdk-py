from __future__ import annotations

import copy
import sys
from collections.abc import Iterable
from typing import Any, Dict, List, Protocol, TypedDict

if sys.version_info >= (3, 11):
    from typing import NotRequired
else:
    from typing_extensions import NotRequired

from ._encoding import (
    canonical_state_bytes,
    check_wire_int,
    decode_b64,
    from_base64,
    loads_object,
    resolve_now,
    to_base64,
)
from ._signing import SCHEME, signing_message
from .errors import ACEError
from .kel import (
    KelState,
    create_inception,
    create_rotation,
    create_signing_delegation,
    is_usable,
    reconcile_kel,
    tail_time,
    verify_kel,
)
from .keys import SoftwareKey, generate_software_key, key_digest
from .limits import MAX_KEL_BYTES
from .store import ACEStore

_STORE_KEY = "identity.json"


class ACEIdentity(Protocol):
    """What the SDK needs from an identity (software, Secure Enclave, HSM, ...)."""

    def get_ace_id(self) -> str: ...
    def get_signing_public_key(self) -> bytes: ...
    def get_signing_seq(self) -> int:
        """Seq of the ``dlg`` event that delegated the signing key."""
        ...

    def get_kel(self) -> List[Dict[str, Any]]: ...
    def sign(self, message: bytes, action: str) -> bytes:
        """Sign the full message ``M`` with the signing key, ctx = UTF-8(action)."""
        ...


class SoftwareIdentityExport(TypedDict):
    """All Base64 except ``kel``."""

    rootSeed: str
    nextRootSeed: NotRequired[str]
    signingSeed: str
    kel: List[Dict[str, Any]]


def check_usable(identity: ACEIdentity, now: int) -> KelState:
    """The identity's verified log state, or ``identity_unavailable`` when it must not sign now.

    The log is verified at ``max(now, ts of its last event)``; the signing delegation must be
    live and must be the identity's own key and ``seq``."""
    check_wire_int(now, "now")
    try:
        kel = identity.get_kel()
        t = tail_time(kel, now)
        state = verify_kel(kel, t)
        pk = bytes(identity.get_signing_public_key())
        seq = identity.get_signing_seq()
    except ACEError as exc:
        raise ACEError(
            "identity_unavailable", f"identity kel does not verify: {exc.message}"
        ) from None
    except Exception as exc:
        raise ACEError(
            "identity_unavailable", f"identity unavailable: {type(exc).__name__}"
        ) from None
    s = state.signing
    if not is_usable(state, t):
        raise ACEError("identity_unavailable", "signing delegation missing or expired")
    if s is None or s.public_key != pk or type(seq) is not int or s.seq != seq:
        raise ACEError("identity_unavailable", "identity signing key or seq does not match its kel")
    return state


def sign_operational(identity: ACEIdentity, signed_at: int, payload: bytes, action: str) -> dict:
    state = check_usable(identity, signed_at)
    seq = state.signing.seq
    message = signing_message(identity.get_ace_id(), signed_at, seq, payload)
    return {"scheme": SCHEME, "seq": seq, "value": to_base64(identity.sign(message, action))}


def sign_claims(identity: ACEIdentity, action: str, claims: dict) -> dict:
    payload = canonical_state_bytes(claims)
    return {**claims, "signature": sign_operational(identity, claims["issuedAt"], payload, action)}


def _check_next_digest(digest: object) -> bytes | None:
    if digest is not None and (not isinstance(digest, (bytes, bytearray)) or len(digest) != 32):
        raise ACEError("invalid_argument", "next_root_digest must be 32 bytes")
    return None if digest is None else bytes(digest)


def _revealed(events: Iterable[dict]) -> set[bytes]:
    """Digests of the keys the events reveal, each possibly exposed."""
    keys = (ev["key"] if ev["t"] == "dlg" else ev["root"] for ev in events)
    return {key_digest(k["scheme"], from_base64(k["publicKey"])) for k in keys}


def _kept_fallback(state: KelState, events: Iterable[dict], next_digest: bytes) -> bytes | None:
    """The fallback root a ``rot`` revealing the next root must commit again to keep; None when
    there is none, ``events`` revealed it or the ``rot`` promotes it to the next root."""
    digest = None if state.fallback is None else bytes.fromhex(state.fallback)
    return None if digest in _revealed(events) | {next_digest} else digest


def _new_next_root(
    next_root_digest: bytes | None, current: SoftwareKey, events: Iterable[dict]
) -> tuple[SoftwareKey | None, bytes]:
    """The next root to commit and its digest. Any key the log reveals (a root or a delegated
    signing key) is possibly exposed, so committing one is refused."""
    if next_root_digest is not None:
        nxt, digest = None, bytes(next_root_digest)
    else:
        nxt = generate_software_key()
        digest = key_digest(nxt.scheme, nxt.public_key())
    if digest in _revealed(events) | {key_digest(current.scheme, current.public_key())}:
        raise ACEError(
            "invalid_argument",
            "the next root must differ from every root and signing key the log reveals",
        )
    return nxt, digest


def _delegation(
    state: KelState, root: SoftwareKey, key: bytes, ts: int, not_after: int | None = None
) -> dict:
    """``dlg`` of ``key`` signed by ``root``. A key that is the current or a committed root is
    refused: its signatures would expose a root key."""
    committed = (state.next, state.fallback)
    if key == state.root_public_key or key_digest(SCHEME, key).hex() in committed:
        raise ACEError(
            "invalid_argument", "the signing key must be neither the current nor a committed root"
        )
    return create_signing_delegation(state, root, key, ts, not_after)


def _check_committed(key: SoftwareKey, state: KelState) -> None:
    if key_digest(key.scheme, key.public_key()).hex() != state.next:
        raise ACEError("invalid_argument", "next_root does not match the committed next root")


class SoftwareIdentity:
    """Root, optional next root and signing key in memory, plus the KEL."""

    def __init__(
        self,
        root: SoftwareKey,
        next_root: SoftwareKey | None,
        signing: SoftwareKey,
        kel: list[dict],
        now: int,
    ) -> None:
        state = verify_kel(kel, now)
        if state.root_public_key != root.public_key():
            raise ACEError("invalid_argument", "root seed does not match the kel")
        if next_root is not None:
            _check_committed(next_root, state)
        if state.signing is None:
            raise ACEError("invalid_kel", "kel has no signing delegation")
        if state.signing.public_key != signing.public_key():
            raise ACEError("invalid_argument", "signing seed does not match the kel")
        self._root, self._next_root, self._signing = root, next_root, signing
        self._kel, self._state = copy.deepcopy(kel), state

    @classmethod
    def generate(
        cls, next_root_digest: bytes | None = None, now: int | None = None
    ) -> "SoftwareIdentity":
        next_root_digest = _check_next_digest(next_root_digest)
        ts = resolve_now(now)
        root, signing = generate_software_key(), generate_software_key()
        next_root, digest = _new_next_root(next_root_digest, root, ())
        icp = create_inception(root, digest, ts)
        dlg = _delegation(verify_kel([icp], ts), root, signing.public_key(), ts)
        return cls(root, next_root, signing, [icp, dlg], ts)

    @classmethod
    def from_export(cls, data: object, now: int | None = None) -> "SoftwareIdentity":
        if not isinstance(data, dict) or not set(data) <= {
            "rootSeed",
            "nextRootSeed",
            "signingSeed",
            "kel",
        }:
            raise ACEError(
                "invalid_argument", "export must be {rootSeed, nextRootSeed?, signingSeed, kel}"
            )
        kel = data.get("kel")
        if not isinstance(kel, list) or not kel:
            raise ACEError("invalid_kel", "export.kel must be a non-empty array")
        ts = tail_time(kel, resolve_now(now))

        def key(name: str) -> SoftwareKey:
            return SoftwareKey(decode_b64(data.get(name), "invalid_argument", name))

        nxt = key("nextRootSeed") if "nextRootSeed" in data else None
        return cls(key("rootSeed"), nxt, key("signingSeed"), kel, ts)

    @classmethod
    def recover(
        cls,
        kel: list[dict],
        next_root: SoftwareKey,
        now: int | None = None,
        next_root_digest: bytes | None = None,
    ) -> "SoftwareIdentity":
        """Fork the log at the start of the current root epoch, append ``rot`` signed by the
        committed ``next_root`` (keeping the fallback root) and a fresh signing delegation."""
        if not isinstance(next_root, SoftwareKey):
            raise ACEError("invalid_argument", "next_root must be a SoftwareKey")
        next_root_digest = _check_next_digest(next_root_digest)
        now_ts = resolve_now(now)
        full = verify_kel(kel, now_ts)
        start = max(i for i, e in enumerate(full.events) if e["t"] in ("icp", "rot"))
        events = copy.deepcopy(list(full.events[: start + 1]))
        ts = tail_time(events, now_ts)
        state = verify_kel(events, ts)
        _check_committed(next_root, state)
        # The dropped events (possibly a thief's) revealed their keys too.
        new_next, digest = _new_next_root(next_root_digest, next_root, full.events)
        signing = generate_software_key()
        fallback = _kept_fallback(state, full.events, digest)
        events.append(create_rotation(state, next_root, digest, ts, fallback))
        events.append(_delegation(verify_kel(events, ts), next_root, signing.public_key(), ts))
        return cls(next_root, new_next, signing, events, ts)

    @classmethod
    def open(cls, store: ACEStore) -> "SoftwareIdentity":
        """The identity kept in ``store`` (``identity.json``), generated and saved on first use.
        The seeds are stored unencrypted: the store must be this user's alone, as a ``FileStore``
        is. Use ``export_private_key`` for anything stronger."""
        with store.lock("identity"):
            identity = cls._kept(store)
            if identity is None:
                identity = cls.generate()
                identity._keep(store)
            return identity

    def save(self, store: ACEStore) -> None:
        """Keep this identity in ``store`` for ``open``: after ``rotate`` or ``delegate``, before
        the next publish. Its log must continue or recover the one the store keeps: another
        identity, or a copy that lacks a key change saved since, is ``invalid_argument``, as the
        kept keys would be lost."""
        with store.lock("identity"):
            kept = self._kept(store)
            if kept is not None and not self._supersedes(kept):
                raise ACEError(
                    "invalid_argument",
                    f"the store keeps {kept.get_ace_id()} with key changes this copy does not "
                    "have: open the store again",
                )
            self._keep(store)

    def _supersedes(self, kept: "SoftwareIdentity") -> bool:
        try:
            state, _ = reconcile_kel(kept._state, self._state)
        except ACEError:
            return False
        return state.last_hash == self._state.last_hash

    @classmethod
    def _kept(cls, store: ACEStore) -> "SoftwareIdentity | None":
        raw = store.read(_STORE_KEY)
        if raw is None:
            return None
        return cls.from_export(loads_object(raw, "storage_failed", _STORE_KEY))

    def _keep(self, store: ACEStore) -> None:
        store.write(_STORE_KEY, canonical_state_bytes(self.export_private_key()))

    def export_private_key(self) -> SoftwareIdentityExport:
        out: SoftwareIdentityExport = {
            "rootSeed": to_base64(self._root.seed),
            "signingSeed": to_base64(self._signing.seed),
            "kel": copy.deepcopy(self._kel),
        }
        if self._next_root is not None:
            out["nextRootSeed"] = to_base64(self._next_root.seed)
        return out

    def get_ace_id(self) -> str:
        return self._state.ace_id

    def get_signing_public_key(self) -> bytes:
        return self._signing.public_key()

    def get_signing_seq(self) -> int:
        return self._state.signing.seq

    def get_kel(self) -> list[dict]:
        return copy.deepcopy(self._kel)

    def sign(self, message: bytes, action: str) -> bytes:
        return self._signing.sign(message, action)

    def _append(self, events: list[dict], now: int) -> None:
        kel = [*self._kel, *events]
        state = verify_kel(kel, now)
        if len(canonical_state_bytes(kel)) > MAX_KEL_BYTES:
            raise ACEError(
                "limit_exceeded", f"a log of {len(kel)} events could no longer be published"
            )
        self._kel, self._state = kel, state

    def rotate(
        self,
        now: int | None = None,
        next_root_digest: bytes | None = None,
        next_root: SoftwareKey | None = None,
        drop_fallback: bool = False,
    ) -> None:
        """Reveal the committed next root and commit a new one; re-delegates the signing key,
        without a ``notAfter`` (``delegate`` sets one). The fallback root stays committed unless
        ``drop_fallback``."""
        if next_root is not None:
            if self._next_root is not None:
                raise ACEError("invalid_argument", "the next root key is held by this identity")
            if not isinstance(next_root, SoftwareKey):
                raise ACEError("invalid_argument", "next_root must be a SoftwareKey")
            _check_committed(next_root, self._state)
            revealed = next_root
        elif self._next_root is None:
            raise ACEError("invalid_argument", "the next root key is not held by this identity")
        else:
            revealed = self._next_root
        next_root_digest = _check_next_digest(next_root_digest)
        ts = tail_time(self._kel, resolve_now(now))
        new_next, digest = _new_next_root(next_root_digest, revealed, self._state.events)
        fallback = (
            None if drop_fallback else _kept_fallback(self._state, self._state.events, digest)
        )
        rot = create_rotation(self._state, revealed, digest, ts, fallback)
        rotated = verify_kel([*self._kel, rot], ts)
        self._append([rot, _delegation(rotated, revealed, self._signing.public_key(), ts)], ts)
        self._root, self._next_root = revealed, new_next

    def delegate(self, now: int | None = None, not_after: int | None = None) -> None:
        """Delegate a fresh signing key (``dlg``), optionally with ``notAfter``."""
        ts = tail_time(self._kel, resolve_now(now))
        key = generate_software_key()
        self._append([_delegation(self._state, self._root, key.public_key(), ts, not_after)], ts)
        self._signing = key
