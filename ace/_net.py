"""SSRF-safe outbound connections: a host is resolved once and the connection goes to a vetted
address, so a second DNS answer cannot redirect it. TLS still checks the host name."""

from __future__ import annotations

import http.client
import ipaddress
import socket
import ssl
import threading
import time
from typing import Any, Callable

from .errors import ACEError

_V4_BLOCKED = [
    ipaddress.ip_network(n)
    for n in (
        "0.0.0.0/8",
        "10.0.0.0/8",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.0.0.0/24",
        "192.0.2.0/24",
        "192.168.0.0/16",
        "198.18.0.0/15",
        "198.51.100.0/24",
        "203.0.113.0/24",
        "224.0.0.0/4",
        "240.0.0.0/4",
    )
]
_V6_BLOCKED = [
    ipaddress.ip_network(n)
    for n in (
        "::/96",
        "::ffff:0:0:0/96",
        "64:ff9b:1::/48",
        "100::/64",
        "2001::/23",
        "2001:db8::/32",
        "2002::/16",
        "3fff::/20",
        "5f00::/16",
        "fc00::/7",
        "fe80::/10",
        "fec0::/10",
        "ff00::/8",
    )
]
_V6_EMBEDDED = [ipaddress.ip_network("::ffff:0:0/96"), ipaddress.ip_network("64:ff9b::/96")]


def _addr(ip: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    if ":" in ip:
        ip = ip.split("%", 1)[0]
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return None
    if isinstance(addr, ipaddress.IPv6Address):
        for net in _V6_EMBEDDED:
            if addr in net:
                return ipaddress.IPv4Address(int(addr) & 0xFFFFFFFF)
    return addr


def is_blocked_address(ip: object) -> bool:
    """A value that is not an IP literal is blocked (fail closed)."""
    addr = _addr(ip) if isinstance(ip, str) else None
    if addr is None:
        return True
    nets = _V4_BLOCKED if isinstance(addr, ipaddress.IPv4Address) else _V6_BLOCKED
    return any(addr in n for n in nets)


def is_loopback_address(ip: str) -> bool:
    addr = _addr(ip)
    return addr is not None and addr.is_loopback


_getaddrinfo = socket.getaddrinfo  # tests replace it
_ssl_context = ssl.create_default_context  # tests replace it


def resolve(host: str, port: int, *, allow_loopback: bool, timeout: float) -> list[str]:
    """The addresses of ``host``. One that is not public (nor, with ``allow_loopback``, loopback)
    refuses the host: ``blocked_address``. No answer in ``timeout`` is ``relay_unavailable``."""
    answer: list = []

    def query() -> None:
        try:
            answer.append(_getaddrinfo(host, port, proto=socket.IPPROTO_TCP))
        except (OSError, UnicodeError) as exc:
            answer.append(exc)

    lookup = threading.Thread(target=query, daemon=True)  # getaddrinfo takes no timeout
    lookup.start()
    lookup.join(timeout)
    found = answer[0] if answer else TimeoutError("no answer in time")
    if isinstance(found, Exception):
        raise ACEError("relay_unavailable", f"DNS resolution failed: {found}")
    ips = [str(sockaddr[0]) for *_, sockaddr in found]
    for ip in ips:
        if is_blocked_address(ip) and not (allow_loopback and is_loopback_address(ip)):
            raise ACEError("blocked_address", f"{host[:100]} resolves to a blocked address")
    if not ips:
        raise ACEError("relay_unavailable", "no addresses resolved")
    return ips


class _Deadline:
    """Arms the socket timeout with the time left before each I/O call."""

    _ace_deadline: float | None = None

    def _ace_arm(self) -> None:
        if self._ace_deadline is not None:
            left = self._ace_deadline - time.monotonic()
            if left <= 0:
                raise TimeoutError("request deadline exceeded")
            self.settimeout(left)


class _DeadlineSocket(_Deadline, socket.socket):
    def recv(self, *args: Any, **kwargs: Any) -> bytes:
        self._ace_arm()
        return super().recv(*args, **kwargs)

    def recv_into(self, *args: Any, **kwargs: Any) -> int:
        self._ace_arm()
        return super().recv_into(*args, **kwargs)

    def send(self, *args: Any, **kwargs: Any) -> int:
        self._ace_arm()
        return super().send(*args, **kwargs)

    def sendall(self, *args: Any, **kwargs: Any) -> None:
        self._ace_arm()
        return super().sendall(*args, **kwargs)


class _DeadlineSSLSocket(_Deadline, ssl.SSLSocket):
    # recv/recv_into go through read and sendall loops over send: arming these two arms each
    # TLS record operation once.
    def read(self, *args: Any, **kwargs: Any) -> Any:
        self._ace_arm()
        return super().read(*args, **kwargs)

    def send(self, *args: Any, **kwargs: Any) -> int:
        self._ace_arm()
        return super().send(*args, **kwargs)


_context: tuple[Callable[[], ssl.SSLContext], ssl.SSLContext] | None = None
_context_lock = threading.Lock()


def _shared_context() -> ssl.SSLContext:
    """One TLS context per ``_ssl_context`` factory (loading the trust store is costly)."""
    global _context
    factory = _ssl_context
    with _context_lock:
        if _context is None or _context[0] is not factory:
            ctx = factory()
            ctx.sslsocket_class = _DeadlineSSLSocket
            _context = (factory, ctx)
        return _context[1]


class PinnedHTTPConnection(http.client.HTTPConnection):
    """HTTP to a vetted address, for loopback only. With ``deadline`` the whole exchange, from
    resolution to response, is bounded by ``timeout``."""

    _plain = True

    def __init__(
        self, host: str, port: int, timeout: float, deadline: bool, allow_loopback: bool
    ) -> None:
        super().__init__(host, port, timeout=timeout)
        self._ace_deadline = time.monotonic() + timeout if deadline else None
        self._allow_loopback = allow_loopback

    def _left(self) -> float:
        if self._ace_deadline is None:
            return self.timeout
        left = self._ace_deadline - time.monotonic()
        if left <= 0:
            raise TimeoutError("request deadline exceeded")
        return left

    def _tcp(self) -> socket.socket:
        ips = resolve(
            self.host, self.port, allow_loopback=self._allow_loopback, timeout=self._left()
        )
        if self._plain and not all(map(is_loopback_address, ips)):
            raise ACEError("blocked_address", "plain HTTP is allowed only for loopback relays")
        while True:
            address = (ips.pop(0), self.port)
            try:  # one that never answers leaves time for the others
                return socket.create_connection(address, timeout=self._left() / (len(ips) + 1))
            except OSError:
                if not ips:
                    raise

    def connect(self) -> None:
        sock = _DeadlineSocket(fileno=self._tcp().detach())
        sock.settimeout(self._left())
        sock._ace_deadline = self._ace_deadline
        self.sock = sock


class PinnedHTTPSConnection(PinnedHTTPConnection):
    _plain = False

    def connect(self) -> None:
        raw = self._tcp()
        try:
            raw.settimeout(self._left())
            sock = _shared_context().wrap_socket(raw, server_hostname=self.host)
        except BaseException:
            raw.close()
            raise
        sock._ace_deadline = self._ace_deadline
        self.sock = sock
