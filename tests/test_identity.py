import time
from concurrent.futures import ThreadPoolExecutor

import pytest

import ace.identity as identity_mod
from ace import (
    FileStore,
    MemoryStore,
    SoftwareIdentity,
    check_usable,
    verify_kel,
)
from ace.keys import SoftwareKey, generate_software_key, key_digest
from tests.helpers import NOW, raises, with_fallback


def test_generate_export_round_trip_has_no_encryption_seed():
    a = SoftwareIdentity.generate(now=NOW)
    exp = a.export_private_key()
    assert set(exp) == {"rootSeed", "nextRootSeed", "signingSeed", "kel"}
    b = SoftwareIdentity.from_export(exp, now=NOW + 1)
    assert b.get_ace_id() == a.get_ace_id() and b.get_signing_seq() == 1
    assert [e["t"] for e in a.get_kel()] == ["icp", "dlg"]
    with raises("invalid_argument"):
        SoftwareIdentity.from_export({**exp, "encryptionSeed": exp["rootSeed"]}, now=NOW)


def test_rotate_delegate_and_recover():
    a = SoftwareIdentity.generate(now=NOW)
    a.rotate(now=NOW + 1)
    assert [e["t"] for e in a.get_kel()] == ["icp", "dlg", "rot", "dlg"]
    assert check_usable(a, NOW + 1).signing.seq == 3
    a.delegate(now=NOW + 2, not_after=NOW + 100)
    assert a.get_signing_seq() == 4
    with raises("identity_unavailable"):
        check_usable(a, NOW + 100)
    # recovery from the committed next root kept elsewhere
    nxt = generate_software_key()
    b = SoftwareIdentity.generate(
        now=NOW, next_root_digest=key_digest(nxt.scheme, nxt.public_key())
    )
    b.delegate(now=NOW + 1)
    r = SoftwareIdentity.recover(b.get_kel(), nxt, now=NOW + 2)
    assert r.get_ace_id() == b.get_ace_id()
    assert [e["t"] for e in r.get_kel()] == ["icp", "rot", "dlg"]
    verify_kel(r.get_kel(), NOW + 2)


def test_signer_refuses_mismatched_keys():
    a = SoftwareIdentity.generate(now=NOW)
    exp = a.export_private_key()
    other = SoftwareKey(bytes([4]) * 32)
    with raises("invalid_argument"):
        SoftwareIdentity.from_export(
            {**exp, "signingSeed": __import__("ace").to_base64(other.seed)}, now=NOW
        )


def test_next_root_committing_a_revealed_signing_key_is_refused():
    ident = SoftwareIdentity.generate(now=1000)
    signing = ident._signing
    with raises("invalid_argument"):
        ident.rotate(now=1001, next_root_digest=key_digest(signing.scheme, signing.public_key()))
    assert len(ident.get_kel()) == 2  # nothing appended


@pytest.mark.parametrize("which", ["_root", "_next_root"])
def test_delegating_the_current_or_next_root_is_refused(monkeypatch, which):
    ident = SoftwareIdentity.generate(now=1000)
    monkeypatch.setattr(identity_mod, "generate_software_key", lambda: getattr(ident, which))
    with raises("invalid_argument"):
        ident.delegate(now=1001)
    assert len(ident.get_kel()) == 2


def test_recovery_refuses_a_next_root_revealed_after_the_epoch_start():
    ident = SoftwareIdentity.generate(now=1000)
    ident.delegate(now=1001)  # its key is cut from the recovered log, yet revealed
    dropped = ident._signing
    with raises("invalid_argument"):
        SoftwareIdentity.recover(
            ident.get_kel(),
            ident._next_root,
            now=1002,
            next_root_digest=key_digest(dropped.scheme, dropped.public_key()),
        )


def test_rotate_and_recover_keep_the_fallback_root():
    ident, next_root, fallback = with_fallback(NOW)
    recovered = SoftwareIdentity.recover(ident.get_kel(), next_root, now=NOW)
    ident.rotate(now=NOW)
    for kept in (ident, recovered):
        assert verify_kel(kept.get_kel(), NOW).fallback == fallback
    ident.rotate(now=NOW, drop_fallback=True)
    assert verify_kel(ident.get_kel(), NOW).fallback is None


def test_the_fallback_root_can_be_promoted_to_the_next_root():
    ident, next_root, fallback = with_fallback(NOW)
    digest = bytes.fromhex(fallback)
    recovered = SoftwareIdentity.recover(ident.get_kel(), next_root, NOW, digest)
    ident.rotate(NOW, digest)
    for promoted in (ident, recovered):
        state = verify_kel(promoted.get_kel(), NOW)
        assert (state.next, state.fallback) == (fallback, None)


def test_a_clock_behind_the_log_dates_events_at_its_end():
    ident = SoftwareIdentity.generate(now=NOW)
    ident.rotate(now=NOW - 30)
    ident.delegate(now=NOW - 30)
    recovered = SoftwareIdentity.recover(ident.get_kel(), ident._next_root, now=NOW - 30)
    assert {e["ts"] for e in ident.get_kel() + recovered.get_kel()} == {NOW}


@pytest.mark.parametrize(
    ("limit", "value", "code"),
    [
        ("ace.kel.MAX_KEL_EVENTS", 3, "invalid_kel"),
        ("ace.identity.MAX_KEL_BYTES", 2**14, "limit_exceeded"),
    ],
)
def test_a_rotation_that_does_not_fit_the_log_changes_nothing(monkeypatch, limit, value, code):
    ident = SoftwareIdentity.generate(now=NOW)
    before = ident.export_private_key()
    monkeypatch.setattr(limit, value, raising=False)
    with raises(code):
        ident.rotate(now=NOW)
    assert ident.export_private_key() == before


def test_everyone_who_opens_a_store_gets_its_one_identity(tmp_path):
    def open_(_=None) -> SoftwareIdentity:
        return SoftwareIdentity.open(FileStore(tmp_path / "s"))  # its own lock, like a process

    with ThreadPoolExecutor(4) as pool:
        me, *others = pool.map(open_, range(4))
    assert {i.get_ace_id() for i in others} == {me.get_ace_id()}
    me.rotate()
    me.save(FileStore(tmp_path / "s"))
    assert open_().export_private_key() == me.export_private_key()
    with raises("invalid_argument"):  # it would lose the keys of the one it keeps
        SoftwareIdentity.generate().save(FileStore(tmp_path / "s"))
    assert open_().export_private_key() == me.export_private_key()
    FileStore(tmp_path / "s").write("identity.json", b"{")
    with raises("storage_failed"):  # never replaced by a new one
        open_()


def test_a_stale_copy_never_overwrites_newer_keys():
    store = MemoryStore()
    stale, me = SoftwareIdentity.open(store), SoftwareIdentity.open(store)
    me.rotate()
    me.save(store)
    with raises("invalid_argument"):  # it lacks the rotation
        stale.save(store)
    stale.delegate()
    with raises("invalid_argument"):  # now it forks the log
        stale.save(store)
    assert SoftwareIdentity.open(store).export_private_key() == me.export_private_key()
    recovered = SoftwareIdentity.recover(me.get_kel(), me._next_root)
    recovered.save(store)
    assert SoftwareIdentity.open(store).get_kel() == recovered.get_kel()


def test_a_clock_behind_the_log_opens_the_identity():
    store = MemoryStore()
    ident = SoftwareIdentity.generate(now=int(time.time()) + 864_000)
    ident.save(store)
    assert SoftwareIdentity.open(store).get_kel() == ident.get_kel()
    with raises("invalid_kel"):  # any other log is judged at the time given
        verify_kel(ident.get_kel(), int(time.time()))
