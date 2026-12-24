"""Key event logs. An ACE ID is the SHA-256 of its log's inception event."""

from __future__ import annotations

import copy
import threading
from dataclasses import dataclass, field, replace

from ._encoding import (
    canonical_state_bytes,
    decode_b64,
    decode_fixed_b64,
    is_sha256_hex,
    sha256_hex,
    to_base64,
    wire_int,
)
from ._signing import (
    SCHEME,
    SIGNATURE_SIZE,
    encode_payload,
    is_signing_key,
    signing_message,
    verify_signature,
)
from .errors import ACEError, ACEErrorCode
from .keys import KeyProvider, key_digest
from .limits import MAX_KEL_EVENTS, MAX_SIGNING_KEY_LIFETIME, TIMESTAMP_WINDOW_SECONDS

_KEYS = {
    "icp": {"t", "seq", "ts", "root", "next", "sig"},
    "rot": {"t", "seq", "ts", "prev", "root", "next", "sig"},
    "dlg": {"t", "seq", "ts", "prev", "key", "sig"},
}


@dataclass(frozen=True)
class DelegatedKey:
    scheme: str
    public_key: bytes
    seq: int
    not_after: int | None


@dataclass(frozen=True)
class KelState:
    ace_id: str
    seq: int
    last_hash: str
    root_scheme: str
    root_public_key: bytes
    next: str
    fallback: str | None
    signing: DelegatedKey | None
    events: tuple[dict, ...] = field(hash=False)
    event_hashes: tuple[str, ...] = field(hash=False, repr=False)


def _bad(msg: str) -> ACEError:
    return ACEError("invalid_kel", msg)


def _key_bytes(obj: object, what: str) -> tuple[str, bytes]:
    if not isinstance(obj, dict) or set(obj) != {"scheme", "publicKey"}:
        raise _bad(f"{what} must be {{scheme, publicKey}}")
    scheme = obj["scheme"]
    if not isinstance(scheme, str):
        raise _bad(f"{what}.scheme must be a string")
    return scheme, decode_b64(obj["publicKey"], "invalid_kel", f"{what}.publicKey")


def event_bytes(event: dict) -> bytes:
    """Canonical bytes (signatures excluded). Raises invalid_kel on shape errors."""
    t = event.get("t") if isinstance(event, dict) else None
    if not isinstance(t, str) or t not in _KEYS:
        raise _bad("event must be icp, rot or dlg")
    allowed = _KEYS[t] | ({"notAfter"} if t == "dlg" else {"fallback"})
    required = _KEYS[t] - {"sig"}
    if not set(event) <= allowed or not required <= set(event):
        raise _bad(f"{t} has unknown or missing members")
    seq, ts = wire_int(event["seq"]), wire_int(event["ts"])
    if seq is None or ts is None:
        raise _bad("seq and ts must be wire integers")
    if t != "icp" and not is_sha256_hex(event["prev"]):
        raise _bad("prev must be 64 lowercase hex")
    if t != "dlg":
        scheme, pk = _key_bytes(event["root"], "root")
        if not is_sha256_hex(event["next"]):
            raise _bad("next must be 64 lowercase hex")
        commits = [bytes.fromhex(event["next"])]
        if "fallback" in event:
            if not is_sha256_hex(event["fallback"]) or event["fallback"] == event["next"]:
                raise _bad("fallback must be 64 lowercase hex other than next")
            commits.append(bytes.fromhex(event["fallback"]))
        head = [t, str(seq), str(ts)] + ([] if t == "icp" else [event["prev"]])
        return encode_payload(*head, scheme, pk, *commits)
    scheme, pk = _key_bytes(event["key"], "key")
    if "notAfter" in event:
        n = wire_int(event["notAfter"])
        if n is None:
            raise _bad("notAfter must be a wire integer")
        na = str(n)
    else:
        na = ""
    return encode_payload("dlg", str(seq), str(ts), event["prev"], scheme, pk, na)


def compute_ace_id(inception_bytes: bytes) -> str:
    return "ace:sha256:" + sha256_hex(inception_bytes)


def _sig(provider: KeyProvider, ace_id: str, ts: int, eb: bytes) -> dict:
    sig = provider.sign(signing_message(ace_id, ts, None, eb), "kel")
    return {"scheme": provider.scheme, "value": to_base64(sig)}


def _check_sig(
    sig: object, ace_id: str, ts: int, eb: bytes, scheme: str, pk: bytes, who: str
) -> None:
    if not isinstance(sig, dict) or set(sig) != {"scheme", "value"} or sig["scheme"] != scheme:
        raise _bad(f"{who} signature must be {{scheme, value}} for {scheme}")
    raw = decode_b64(sig["value"], "invalid_signature", f"{who} signature")
    if not verify_signature(signing_message(ace_id, ts, None, eb), "kel", raw, pk):
        raise ACEError("invalid_signature", f"{who} signature does not verify")


def create_inception(
    root: KeyProvider, next_digest: bytes, ts: int, fallback_digest: bytes | None = None
) -> dict:
    """``icp`` committing ``next_digest`` and, optionally, ``fallback_digest``."""
    ev = {
        "t": "icp",
        "seq": 0,
        "ts": ts,
        "root": {"scheme": root.scheme, "publicKey": to_base64(root.public_key())},
        "next": bytes(next_digest).hex(),
    }
    if fallback_digest is not None:
        ev["fallback"] = bytes(fallback_digest).hex()
    eb = event_bytes(ev)
    ev["sig"] = _sig(root, compute_ace_id(eb), ts, eb)
    return ev


def create_rotation(
    state: KelState,
    new_root: KeyProvider,
    next_digest: bytes,
    ts: int,
    fallback_digest: bytes | None = None,
) -> dict:
    """``rot`` revealing the committed next or fallback ``new_root``, signed by it alone
    (pre-rotation), committing ``next_digest`` and ``fallback_digest``. A commitment not revealed
    is kept only when passed again (``state.next`` / ``state.fallback``)."""
    if key_digest(new_root.scheme, new_root.public_key()).hex() not in (state.next, state.fallback):
        raise _bad("new root does not match a committed digest")
    ev = {
        "t": "rot",
        "seq": state.seq + 1,
        "ts": ts,
        "prev": state.last_hash,
        "root": {"scheme": new_root.scheme, "publicKey": to_base64(new_root.public_key())},
        "next": bytes(next_digest).hex(),
    }
    if fallback_digest is not None:
        ev["fallback"] = bytes(fallback_digest).hex()
    eb = event_bytes(ev)
    ev["sig"] = _sig(new_root, state.ace_id, ts, eb)
    return ev


def create_signing_delegation(
    state: KelState,
    root: KeyProvider,
    signing_public_key: bytes,
    ts: int,
    not_after: int | None = None,
) -> dict:
    """``dlg`` delegating a signing key, signed by the current root."""
    if not_after is not None and not (ts < not_after <= ts + MAX_SIGNING_KEY_LIFETIME):
        raise _bad(f"notAfter must be in (ts, ts + {MAX_SIGNING_KEY_LIFETIME}]")
    ev: dict = {
        "t": "dlg",
        "seq": state.seq + 1,
        "ts": ts,
        "prev": state.last_hash,
        "key": {"scheme": SCHEME, "publicKey": to_base64(bytes(signing_public_key))},
    }
    if not_after is not None:
        ev["notAfter"] = not_after
    eb = event_bytes(ev)
    ev["sig"] = _sig(root, state.ace_id, ts, eb)
    return ev


_VERIFIED_CACHE_SIZE = 256
_VERIFIED_CACHE_BYTES = 16 * 1024 * 1024  # canonical event bytes held, all entries together
_verified: dict[str, tuple[KelState, int, int]] = {}  # key -> (state, last ts, bytes)
_verified_bytes = 0
_verified_lock = threading.Lock()


def _prefix_keys(events: object) -> tuple[list[str], int]:
    """Chained content keys and the log's canonical size: ``keys[i]`` names the exact prefix
    ``events[:i+1]``, signatures included."""
    if not isinstance(events, list) or not 0 < len(events) <= MAX_KEL_EVENTS:
        raise _bad(f"kel must be an array of 1..{MAX_KEL_EVENTS} events")
    keys: list[str] = []
    size = 0
    try:
        for ev in events:
            eb = canonical_state_bytes(ev)
            size += len(eb)
            keys.append(sha256_hex(keys[-1] if keys else "", eb))
    except (TypeError, ValueError, RecursionError):
        raise _bad("kel is not JSON") from None
    return keys, size


def _cache_put(key: str, state: KelState, last_ts: int, size: int) -> None:
    """The oldest entries are evicted first; a log over the byte budget is not kept."""
    global _verified_bytes
    if size > _VERIFIED_CACHE_BYTES:
        return
    with _verified_lock:
        old = _verified.pop(key, None)
        if old is not None:
            _verified_bytes -= old[2]
        while _verified and (
            len(_verified) >= _VERIFIED_CACHE_SIZE or _verified_bytes + size > _VERIFIED_CACHE_BYTES
        ):
            _verified_bytes -= _verified.pop(next(iter(_verified)))[2]
        _verified[key] = (replace(state, events=copy.deepcopy(state.events)), last_ts, size)
        _verified_bytes += size


def verify_kel(events: list, now: int) -> KelState:
    """The state of a KEL verified at ``now``; ``invalid_kel`` or ``invalid_signature``.

    Verified logs are cached by content. Only the future bound on ``ts`` depends on ``now``, so a
    hit re-checks that bound alone. A log extending a cached one (a pin plus new events) re-checks
    the whole structure but verifies only the new events' signatures. Only a log usable at ``now``
    is cached, within a byte budget: a stranger's junk logs cannot crowd out the pins."""
    keys, size = _prefix_keys(events)
    with _verified_lock:
        hit = _verified.get(keys[-1])
        resume = next((_verified[k][0] for k in reversed(keys[:-1]) if k in _verified), None)
    if hit is not None and hit[1] <= now + TIMESTAMP_WINDOW_SECONDS:
        return replace(hit[0], events=copy.deepcopy(hit[0].events))
    state = _verify_kel(events, now, resume)
    if is_usable(state, now):
        _cache_put(keys[-1], state, wire_int(state.events[-1]["ts"]), size)
    return state


def _verify_kel(events: list, now: int, resume: KelState | None) -> KelState:
    """``resume``: a verified state of a prefix of ``events`` (same content, signatures
    included); its signatures are not checked again."""
    if not isinstance(events[0], dict) or events[0].get("t") != "icp":
        raise _bad("kel must start with icp")
    eb0 = event_bytes(events[0])
    ace_id = compute_ace_id(eb0)
    root_scheme, root_pk = _key_bytes(events[0]["root"], "root")
    # The whole log's structure before any signature, which is what costs.
    prev_ts, prev_hash, checked = -1, None, []
    for i, ev in enumerate(events):
        eb = event_bytes(ev)
        if not _KEYS[ev["t"]] <= set(ev):
            raise _bad(f"event {i}: missing signature")
        sig = ev["sig"]
        if (
            not isinstance(sig, dict)
            or set(sig) != {"scheme", "value"}
            or not isinstance(sig["scheme"], str)
        ):
            raise _bad(f"event {i}: sig must be {{scheme, value}}")
        decode_b64(sig["value"], "invalid_kel", f"event {i} sig.value")
        seq, ts = wire_int(ev["seq"]), wire_int(ev["ts"])
        if seq != i or ts < prev_ts or ts > now + TIMESTAMP_WINDOW_SECONDS:
            raise _bad(f"event {i}: bad seq or ts")
        if i > 0 and ev["t"] == "icp":
            raise _bad(f"event {i}: icp only at seq 0")
        if i > 0 and ev["prev"] != prev_hash:
            raise _bad(f"event {i}: prev does not match")
        prev_ts, prev_hash = ts, sha256_hex(eb)
        checked.append((eb, ts, prev_hash))
    if not is_signing_key(root_scheme, root_pk):
        raise _bad("root key invalid")
    if resume is not None:
        state, copies = resume, [copy.deepcopy(e) for e in resume.events]
    else:
        state = KelState(
            ace_id,
            0,
            checked[0][2],
            root_scheme,
            root_pk,
            events[0]["next"],
            events[0].get("fallback"),
            None,
            (),
            (),
        )
        copies = []
    for i in range(len(copies), len(events)):
        ev = events[i]
        eb, ts, h = checked[i]
        signing = state.signing
        if ev["t"] == "icp":
            _check_sig(ev["sig"], ace_id, ts, eb, root_scheme, root_pk, "icp")
            new_root = (root_scheme, root_pk, ev["next"], ev.get("fallback"))
        elif ev["t"] == "rot":
            scheme, pk = _key_bytes(ev["root"], "root")
            if not is_signing_key(scheme, pk):
                raise _bad(f"event {i}: root key invalid")
            if key_digest(scheme, pk).hex() not in (state.next, state.fallback):
                raise _bad(f"event {i}: revealed root does not match a commitment")
            _check_sig(ev["sig"], ace_id, ts, eb, scheme, pk, "rot")
            new_root, signing = (scheme, pk, ev["next"], ev.get("fallback")), None
        else:
            _check_sig(ev["sig"], ace_id, ts, eb, state.root_scheme, state.root_public_key, "dlg")
            scheme, pk = _key_bytes(ev["key"], "key")
            na = wire_int(ev["notAfter"]) if "notAfter" in ev else None
            if na is not None and not (ts < na <= ts + MAX_SIGNING_KEY_LIFETIME):
                raise _bad(f"event {i}: notAfter out of range")
            if not is_signing_key(scheme, pk):
                raise _bad(f"event {i}: signing key must be ml-dsa-65")
            signing = DelegatedKey(scheme, pk, i, na)
            new_root = (state.root_scheme, state.root_public_key, state.next, state.fallback)
        copies.append(copy.deepcopy(ev))
        state = KelState(ace_id, i, h, *new_root, signing, (), ())
    return replace(state, events=tuple(copies), event_hashes=tuple(c[2] for c in checked))


def tail_time(kel: object, now: int) -> int:
    """``max(now, ts of the log's last event)``: a held log is verified at its own tail."""
    tail = kel[-1] if isinstance(kel, list) and kel else None
    last = wire_int(tail.get("ts")) if isinstance(tail, dict) else None
    return now if last is None else max(now, last)


def is_usable(state: KelState, now: int) -> bool:
    """A signing key is delegated and ``now < notAfter`` (if any)."""
    s = state.signing
    return s is not None and (s.not_after is None or now < s.not_after)


def extend_kel(pinned: KelState | None, events: list, now: int) -> tuple[KelState, str]:
    """Verify ``events`` and adopt, extend, recover or keep the pin: the resulting state and
    ``adopted``, ``extended``, ``recovered`` or ``unchanged``. Any other fork is
    ``kel_conflict``."""
    return reconcile_kel(pinned, verify_kel(events, now))


def _root_digest(ev: dict) -> str:
    return key_digest(*_key_bytes(ev["root"], "root")).hex()


def _reclaims(pinned: tuple[dict, ...], cand: tuple[dict, ...], k: int) -> bool:
    """Whether the next root takes the identity back from a fallback ``rot`` at fork point ``k``
    (both logs verified, equal before ``k``): the candidate's ``rot`` reveals the ``next``
    committed before ``k``, the pinned event there is a ``rot``, and no pinned event from ``k`` on
    reveals that root."""
    if cand[k]["t"] != "rot" or pinned[k]["t"] != "rot":
        return False
    nxt = next(cand[j] for j in range(k - 1, -1, -1) if cand[j]["t"] != "dlg")["next"]
    return _root_digest(cand[k]) == nxt and all(
        e["t"] == "dlg" or _root_digest(e) != nxt for e in pinned[k:]
    )


def reconcile_kel(pinned: KelState | None, cand: KelState) -> tuple[KelState, str]:
    """``extend_kel`` for an already verified candidate."""
    if pinned is None:
        return cand, "adopted"
    if cand.ace_id != pinned.ace_id:
        raise ACEError("kel_conflict", "candidate names a different identity")
    ph, ch = pinned.event_hashes, cand.event_hashes
    for k, (a, b) in enumerate(zip(ph, ch)):
        if a != b:
            # A rot supersedes the pinned events from the fork point when none of them is a rot
            # (else a holder of a revealed root could re-reveal it), or when the next root
            # reclaims the identity from a fallback rot.
            if (
                cand.events[k]["t"] == "rot" and all(e["t"] != "rot" for e in pinned.events[k:])
            ) or _reclaims(pinned.events, cand.events, k):
                return cand, "recovered"
            raise ACEError("kel_conflict", f"conflicting event at seq {k}")
    if len(ch) > len(ph):
        return cand, "extended"
    return pinned, "unchanged"


def check_signature_shape(signature: object, code: ACEErrorCode) -> bytes:
    """The raw signature of a well-formed ``{scheme, seq, value}``, or ``code``."""
    if (
        not isinstance(signature, dict)
        or set(signature) != {"scheme", "seq", "value"}
        or signature["scheme"] != SCHEME
        or wire_int(signature["seq"]) is None
    ):
        raise ACEError(code, "signature must be {scheme: ml-dsa-65, seq, value}")
    return decode_fixed_b64(signature["value"], SIGNATURE_SIZE, code, "signature")


def verify_operational_signature(
    state: KelState,
    signature: object,
    payload: bytes,
    action: str,
    signed_at: int,
    now: int,
    code: ACEErrorCode = "invalid_signature",
) -> None:
    """Verify a ``{scheme, seq, value}`` signature over ``M(state.ace_id, signed_at, seq,
    payload)``. A malformed signature or one that does not verify is ``code``.
    ``stale_peer_binding``: ``seq`` is not the current signing delegation, ``signed_at`` is
    outside that delegation's life, or the signer is not usable at ``now``."""
    raw = check_signature_shape(signature, code)
    seq, signing = wire_int(signature["seq"]), state.signing
    if signing is None or seq != signing.seq:
        raise ACEError("stale_peer_binding", "seq is not the current signing delegation")
    if signed_at < wire_int(state.events[signing.seq]["ts"]):
        raise ACEError("stale_peer_binding", "signed before the delegating dlg's ts")
    if signing.not_after is not None and signed_at >= signing.not_after:
        raise ACEError("stale_peer_binding", "signed at or after the delegation's notAfter")
    message = signing_message(state.ace_id, signed_at, signing.seq, payload)
    if not verify_signature(message, action, raw, signing.public_key):
        raise ACEError(code, f"{action} signature does not verify")
    if not is_usable(state, now):
        raise ACEError("stale_peer_binding", "the signer is not usable now")
