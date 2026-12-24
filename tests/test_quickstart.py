import os
import pathlib
import runpy
import subprocess
import sys
import time

from ace import TEXT, MemoryStore, NetworkClient, PrekeyVault, RelayClient, SoftwareIdentity

ROOT = pathlib.Path(__file__).parents[1]


def test_quickstart_runs(capsys):
    runpy.run_path(str(ROOT / "examples" / "quickstart.py"))
    assert "outbox status: delivered" in capsys.readouterr().out


def _until(done, step=lambda: None):
    deadline = time.monotonic() + 20
    while not done():
        assert time.monotonic() < deadline
        step()
        time.sleep(0.05)


def test_the_echo_agent_accepts_and_answers(relay, tmp_path):
    agent = subprocess.Popen(
        [sys.executable, ROOT / "examples" / "echo_agent.py", tmp_path / "echo", relay.url],
        env={**os.environ, "PYTHONPATH": str(ROOT)},
        stdout=subprocess.PIPE,
        text=True,
    )
    try:
        echo = agent.stdout.readline().split()[2]
        got = []
        me = NetworkClient.open(
            SoftwareIdentity.generate(),
            MemoryStore(),
            RelayClient(relay.url, allow_loopback=True),
            PrekeyVault(),
            on_message=got.append,
        )
        _until(lambda: echo in relay.descriptors)
        me.connect(echo, profile=TEXT.id)
        _until(lambda: me.peers.status(echo) == "admitted", me.pull)
        mid = me.send(echo, "ace:text:1", {"message": "hi"})
        _until(lambda: me.outbox.get(mid).status == "delivered", me.pull)
        _until(lambda: got[-1].thread_id == mid, me.pull)
        assert got[-1].body == {"message": "hi"}
    finally:
        agent.kill()
        agent.wait()
        agent.stdout.close()
