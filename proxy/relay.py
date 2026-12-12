#!/usr/bin/env python3
"""A CONNECT relay that gives FlareSolverr's browser the proxy's own route.

A ``cf_clearance`` only counts from the address that won it, so the browser has
to leave through the same route as the requests that will carry its cookie.
Chrome cannot select a sticky session of the pool itself: it only sends proxy
credentials after a 407, and the pool never asks. So the browser is pointed at
this relay, and the relay opens each tunnel through whatever route is current.

It is deliberately narrow: CONNECT only, port 443 only, and only to the mirrors
and the hosts in RELAY_ALLOWED_HOSTS.
"""

from __future__ import annotations

import logging
import socket
import socketserver
import threading

from . import config
from .route import Router

log = logging.getLogger("relay")

IDLE_TIMEOUT = 300.0
CONNECT_TIMEOUT = 20.0


def host_allowed(host: str, allowed: list[str]) -> bool:
    host = host.lower().rstrip(".")
    for entry in allowed:
        entry = entry.lower().strip(".")
        if entry and (host == entry or host.endswith("." + entry)):
            return True
    return False


def allowed_hosts() -> list[str]:
    return list(dict.fromkeys(config.mirror_hosts() + config.RELAY_ALLOWED_HOSTS))


class RelayHandler(socketserver.StreamRequestHandler):
    # Unbuffered, so reading the request never swallows the first bytes of the tunnel.
    rbufsize = 0

    def handle(self) -> None:
        self.connection.settimeout(30)
        try:
            line = self.rfile.readline(4096).decode("latin-1", "replace").strip()
            for _ in range(100):
                header = self.rfile.readline(8192)
                if header in (b"\r\n", b"\n", b""):
                    break
        except OSError:
            return
        parts = line.split()
        if len(parts) != 3 or parts[0].upper() != "CONNECT":
            self._reply(405, "only CONNECT is relayed")
            return
        host, _, port_text = parts[1].rpartition(":")
        host = host.strip("[]")
        if not host or port_text != "443":
            self._reply(403, "only port 443 is relayed")
            return
        if not host_allowed(host, self.server.allowed):
            log.debug("refused CONNECT %s", host)
            self._reply(403, "host not allowed")
            return

        route = self.server.router.current()
        try:
            upstream = route.open_tunnel(host, 443, CONNECT_TIMEOUT)
        except Exception as exc:  # noqa: BLE001 - reported to the browser as 502
            log.warning("CONNECT %s through %s failed: %s", host, route.name, exc)
            self._reply(502, "upstream tunnel failed")
            return

        try:
            self.wfile.write(b"HTTP/1.1 200 Connection established\r\n\r\n")
            self.wfile.flush()
            pipe(self.connection, upstream)
        finally:
            upstream.close()

    def _reply(self, status: int, reason: str) -> None:
        body = reason.encode()
        try:
            self.wfile.write(
                f"HTTP/1.1 {status} {reason}\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode()
                + body
            )
        except OSError:
            pass


def pipe(left: socket.socket, right: socket.socket) -> None:
    """Copy both ways until either side closes or goes quiet for IDLE_TIMEOUT."""
    left.settimeout(IDLE_TIMEOUT)
    right.settimeout(IDLE_TIMEOUT)

    def copy(source: socket.socket, sink: socket.socket) -> None:
        try:
            while True:
                data = source.recv(65536)
                if not data:
                    break
                sink.sendall(data)
        except OSError:
            pass
        finally:
            for sock in (sink, source):
                try:
                    sock.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass

    other = threading.Thread(target=copy, args=(right, left), daemon=True)
    other.start()
    copy(left, right)
    other.join(IDLE_TIMEOUT)


class RelayServer(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, address, router: Router, allowed: list[str] | None = None):
        self.router = router
        self.allowed = allowed if allowed is not None else allowed_hosts()
        super().__init__(address, RelayHandler)


def start(router: Router) -> RelayServer | None:
    # Without a pool the browser can use SOCKS5 directly, as it always did.
    if config.RELAY_PORT <= 0 or not router.enabled:
        return None
    server = RelayServer((config.BIND, config.RELAY_PORT), router)
    threading.Thread(target=server.serve_forever, name="relay", daemon=True).start()
    log.info("CONNECT relay for FlareSolverr on %s:%s", config.BIND, config.RELAY_PORT)
    return server
