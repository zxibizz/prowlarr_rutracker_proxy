#!/usr/bin/env python3
"""Which way upstream traffic leaves: the SOCKS5 tunnel or a proxy pool's sticky session.

The tracker answers some address ranges (our VPN exits among them) about 20
seconds late on every page, while most other addresses get the same page in one
or two. A pool of public proxies offers many addresses; a *sticky* session of
the pool (``http://<name>@pool:port``) keeps one of them for as long as it
lives. So the router picks the fastest of a few fresh sticky sessions and sends
everything through it, with the SOCKS5 tunnel as the fallback.

Two rules keep the account out of it:

* **Probes are anonymous.** Choosing a route only ever sends requests with no
  cookies and no credentials (a trace and the guest front page), so the tracker
  sees guests, not the account, on every candidate address.
* **The route changes rarely.** The account's session only travels the route
  that was picked, the pick survives restarts (``route.json``), a good route is
  kept on re-checks, and there is a floor on the time between selections.

Traffic through a pool proxy is always a TLS tunnel to port 443 with the
certificate checked, so the proxy sees the hostname and nothing else.
"""

from __future__ import annotations

import base64
import http.cookiejar
import json
import logging
import os
import secrets
import socket
import threading
import time
import urllib.parse
from concurrent.futures import ThreadPoolExecutor
from typing import Callable

import requests

from . import config

log = logging.getLogger("route")

INDEX_PATH = "/forum/index.php"
TRACE_PATH = "/cdn-cgi/trace"


class TunnelError(OSError):
    """The route would not open a tunnel to the requested host."""


class Route:
    """One way out. ``session_name`` is None for the SOCKS5 tunnel."""

    def __init__(self, name: str, proxy_url: str | None, session_name: str | None = None) -> None:
        self.name = name
        self.proxy_url = proxy_url
        self.session_name = session_name
        # What the last probe saw; for /status and the logs.
        self.exit_ip: str | None = None
        self.colo: str | None = None
        self.latency: float | None = None
        self.error: str | None = None

    @classmethod
    def vpn(cls) -> "Route":
        return cls("vpn", config.SOCKS5_URL or None)

    @classmethod
    def pool(cls, session_name: str | None = None) -> "Route":
        session_name = session_name or "rt-" + secrets.token_hex(4)
        parts = urllib.parse.urlsplit(config.POOL_URL)
        # The pool ignores the password; the user name is the sticky session.
        url = f"{parts.scheme or 'http'}://{session_name}:x@{parts.netloc or parts.path}"
        return cls(f"pool:{session_name}", url, session_name)

    @property
    def is_pool(self) -> bool:
        return self.session_name is not None

    def describe(self) -> str:
        bits = [self.name]
        if self.exit_ip:
            bits.append(self.exit_ip)
        if self.colo:
            bits.append(self.colo)
        if self.latency is not None:
            bits.append(f"{self.latency:.1f}s")
        return " ".join(bits)

    def status(self) -> dict:
        return {
            "name": self.name,
            "exit_ip": self.exit_ip,
            "colo": self.colo,
            "latency": None if self.latency is None else round(self.latency, 2),
            "error": self.error,
        }

    # ------------------------------------------------------------------ tunnels
    def open_tunnel(self, host: str, port: int, timeout: float) -> socket.socket:
        """A connected socket to ``host:port`` through this route (for the relay)."""
        if self.is_pool:
            return _http_connect(self.proxy_url or "", host, port, timeout)
        if self.proxy_url:
            return _socks_connect(self.proxy_url, host, port, timeout)
        return socket.create_connection((host, port), timeout=timeout)


def _socks_connect(proxy_url: str, host: str, port: int, timeout: float) -> socket.socket:
    import socks  # PySocks, from requests[socks]

    parts = urllib.parse.urlsplit(proxy_url)
    scheme = parts.scheme.lower()
    kind = socks.SOCKS4 if scheme.startswith("socks4") else socks.SOCKS5
    return socks.create_connection(
        (host, port),
        timeout=timeout,
        proxy_type=kind,
        proxy_addr=parts.hostname,
        proxy_port=parts.port or 1080,
        # socks5:// with Chrome and socks5h:// with requests both resolve at the far end.
        proxy_rdns=True,
        proxy_username=urllib.parse.unquote(parts.username) if parts.username else None,
        proxy_password=urllib.parse.unquote(parts.password) if parts.password else None,
    )


def _http_connect(proxy_url: str, host: str, port: int, timeout: float) -> socket.socket:
    parts = urllib.parse.urlsplit(proxy_url)
    sock = socket.create_connection((parts.hostname, parts.port or 8080), timeout=timeout)
    try:
        request = f"CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n"
        if parts.username is not None:
            user = urllib.parse.unquote(parts.username)
            password = urllib.parse.unquote(parts.password or "")
            token = base64.b64encode(f"{user}:{password}".encode()).decode()
            request += f"Proxy-Authorization: Basic {token}\r\n"
        sock.sendall((request + "\r\n").encode())
        # Byte by byte: anything past the blank line already belongs to the tunnel.
        head = b""
        while not head.endswith(b"\r\n\r\n"):
            chunk = sock.recv(1)
            if not chunk:
                raise TunnelError("the pool closed the connection during CONNECT")
            head += chunk
            if len(head) > 16384:
                raise TunnelError("oversized CONNECT response")
        status = head.split(b"\r\n", 1)[0].decode("latin-1", "replace")
        fields = status.split(" ", 2)
        if len(fields) < 2 or fields[1] != "200":
            raise TunnelError(f"the pool refused CONNECT {host}:{port}: {status}")
        return sock
    except BaseException:
        sock.close()
        raise


# ---------------------------------------------------------------------- probing
def anonymous_session(route: Route) -> requests.Session:
    """A client that can never carry the account: no jar, no environment, no auth."""
    session = requests.Session()
    session.trust_env = False
    session.cookies.set_policy(http.cookiejar.DefaultCookiePolicy(allowed_domains=[]))
    if route.proxy_url:
        session.proxies = {"http": route.proxy_url, "https": route.proxy_url}
    return session


def probe(route: Route, mirror: str, session_factory: Callable[[Route], requests.Session] = anonymous_session) -> float:
    """Time the guest front page through ``route``; fills in exit_ip/colo/latency.

    The trace first opens the tunnel and TLS, so the timed request mostly
    measures the tracker itself. A challenged or non-200 answer fails the probe.
    """
    headers = {
        "User-Agent": config.DEFAULT_USER_AGENT,
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Language": "ru-RU,ru;q=0.9,en;q=0.8",
    }
    timeout = config.ROUTE_PROBE_TIMEOUT
    route.latency = None
    route.error = None
    with session_factory(route) as session:
        try:
            trace = session.get(mirror + TRACE_PATH, headers=headers, timeout=timeout, allow_redirects=False)
            fields = dict(
                line.split("=", 1) for line in trace.text.splitlines() if "=" in line
            )
            route.exit_ip = fields.get("ip") or route.exit_ip
            route.colo = fields.get("colo") or route.colo
            trace.close()

            started = time.monotonic()
            page = session.get(
                mirror + INDEX_PATH, headers=headers, timeout=timeout, allow_redirects=False, stream=True
            )
            elapsed = time.monotonic() - started
            mitigated = (page.headers.get("cf-mitigated") or "").lower()
            page.close()
        except requests.RequestException as exc:
            route.error = f"{type(exc).__name__}: {exc}"[:200]
            raise
    if page.status_code != 200 or "challenge" in mitigated:
        route.error = f"HTTP {page.status_code}{' challenge' if mitigated else ''}"
        raise TunnelError(route.error)
    route.latency = elapsed
    return elapsed


# ---------------------------------------------------------------------- router
class Router:
    """Holds the current route, notices when it degrades, and picks a better one."""

    def __init__(
        self,
        probe_fn: Callable[[Route, str], float] | None = None,
        clock: Callable[[], float] = time.monotonic,
        background: bool = True,
    ) -> None:
        self.vpn = Route.vpn()
        self.enabled = bool(config.POOL_URL)
        self._probe = probe_fn or probe
        self._clock = clock
        self._background = background
        self._lock = threading.Lock()
        self._current = self.vpn
        self._since = time.time()
        self._ready = threading.Event()
        self._selecting = False
        self._last_selection = float("-inf")
        self._slow = 0
        self._failures = 0
        self.switches = 0
        self.last_candidates: list[dict] = []
        self.last_reason = ""
        self._listeners: list[Callable[[Route, Route], None]] = []
        self.mirror = config.canonical_base()
        # Cleared only while the first pick is being made (see start()).
        self._ready.set()

    # ------------------------------------------------------------------ public
    def on_switch(self, listener: Callable[[Route, Route], None]) -> None:
        self._listeners.append(listener)

    def start(self) -> None:
        """Pick the first route in the background; requests wait for it briefly."""
        if not self.enabled:
            return
        saved = self._load()
        self._ready.clear()
        self._spawn("startup", saved)

    def current(self) -> Route:
        if not self._ready.is_set():
            # Long enough for one round of probes; after that, SOCKS5 it is.
            self._ready.wait(config.ROUTE_PROBE_TIMEOUT * 2 + 5)
        with self._lock:
            return self._current

    def note(self, route: Route, elapsed: float | None = None, failed: bool = False) -> bool:
        """Record how a real request through ``route`` went.

        Returns True when this switched the route away from ``route`` (the
        caller may retry on the new one).
        """
        if not self.enabled:
            return False
        reason = None
        switched = False
        with self._lock:
            if route is not self._current:
                return False
            if failed:
                self._failures += 1
                if route.is_pool and self._failures >= config.ROUTE_FAIL_STREAK:
                    log.warning("%s failed %d times in a row; falling back to SOCKS5", route.name, self._failures)
                    self._switch_locked(self.vpn, "failures")
                    switched = True
                    # Back on the account's usual address; look again after the short wait.
                    reason = "failures"
            else:
                self._failures = 0
                if elapsed is not None and elapsed > config.ROUTE_SLOW_SECONDS:
                    self._slow += 1
                    if self._slow >= config.ROUTE_SLOW_STREAK:
                        reason = "slow"
                elif elapsed is not None:
                    self._slow = 0
            if reason and not self._due_locked():
                reason = None
        if reason:
            self._spawn(reason, None if switched else route)
        return switched

    def status(self) -> dict:
        with self._lock:
            return {
                "enabled": self.enabled,
                "current": self._current.status(),
                "since": int(self._since),
                "switches": self.switches,
                "selecting": self._selecting,
                "slow_streak": self._slow,
                "failure_streak": self._failures,
                "last_reason": self.last_reason,
                "last_candidates": self.last_candidates,
            }

    # ------------------------------------------------------------------ selection
    def _due_locked(self) -> bool:
        wait = config.ROUTE_RESELECT_SECONDS if self._current.is_pool else config.ROUTE_RETRY_SECONDS
        return not self._selecting and self._clock() - self._last_selection >= wait

    def _spawn(self, reason: str, keep: Route | None) -> None:
        with self._lock:
            if self._selecting:
                return
            self._selecting = True
            self._last_selection = self._clock()
        if self._background:
            threading.Thread(target=self._run, args=(reason, keep), name="route-select", daemon=True).start()
        else:
            self._run(reason, keep)

    def _run(self, reason: str, keep: Route | None) -> None:
        try:
            self.select(reason, keep)
        except Exception as exc:  # noqa: BLE001 - the current route stays
            log.error("route selection failed: %s", exc)
        finally:
            with self._lock:
                self._selecting = False
                self._last_selection = self._clock()
            self._ready.set()

    def select(self, reason: str, keep: Route | None = None) -> Route:
        """Probe ``keep`` (if any), fresh sticky sessions and SOCKS5; switch to the best."""
        candidates: list[Route] = []
        if keep is not None and keep.is_pool:
            candidates.append(keep)
        candidates += [Route.pool() for _ in range(max(0, config.POOL_CANDIDATES))]
        candidates.append(self.vpn)
        log.info("choosing a route (%s): probing %d candidates anonymously", reason, len(candidates))

        def run(route: Route) -> Route:
            try:
                self._probe(route, self.mirror)
            except Exception as exc:  # noqa: BLE001 - a dead candidate is just out
                route.latency = None
                route.error = route.error or f"{type(exc).__name__}: {exc}"[:200]
            return route

        with ThreadPoolExecutor(max_workers=len(candidates)) as pool:
            probed = list(pool.map(run, candidates))

        best = self._choose(probed, keep)
        with self._lock:
            self.last_reason = reason
            self.last_candidates = [route.status() for route in probed]
            if best is not self._current:
                self._switch_locked(best, reason)
            else:
                log.info("keeping %s", best.describe())
            self._slow = 0
            self._failures = 0
        self._save(best)
        return best

    @staticmethod
    def _choose(probed: list[Route], keep: Route | None) -> Route:
        vpn = next(route for route in probed if not route.is_pool)
        alive = [route for route in probed if route.latency is not None]
        # Two session names can land on one exit; one of them is enough.
        by_exit: dict[str, Route] = {}
        for route in sorted(alive, key=lambda r: (r.latency, r is not keep)):
            key = route.exit_ip or route.name
            by_exit.setdefault(key, route)
        ranked = sorted(by_exit.values(), key=lambda r: r.latency)
        if not ranked:
            return vpn
        best = ranked[0]
        if keep is not None and keep.latency is not None and keep.latency <= best.latency + config.ROUTE_KEEP_MARGIN:
            return keep
        if best is vpn or not best.is_pool:
            return vpn
        if vpn.latency is not None and vpn.latency <= best.latency + config.ROUTE_KEEP_MARGIN:
            return vpn
        return best

    def _switch_locked(self, route: Route, reason: str) -> None:
        previous = self._current
        self._current = route
        self._since = time.time()
        self._slow = 0
        self._failures = 0
        self.switches += 1
        log.warning("route: %s -> %s (%s)", previous.describe(), route.describe(), reason)
        for listener in self._listeners:
            try:
                listener(previous, route)
            except Exception as exc:  # noqa: BLE001 - a listener must not block the switch
                log.error("route switch listener failed: %s", exc)

    # ------------------------------------------------------------------ persistence
    def _load(self) -> Route | None:
        try:
            with open(config.ROUTE_PATH, "r", encoding="utf-8") as handle:
                state = json.load(handle)
        except FileNotFoundError:
            return None
        except Exception as exc:  # noqa: BLE001 - a bad file just means a fresh pick
            log.warning("ignoring unreadable route file: %s", exc)
            return None
        name = state.get("session")
        if not name:
            return None
        route = Route.pool(name)
        route.exit_ip = state.get("exit_ip")
        route.colo = state.get("colo")
        log.info("last route was %s; checking it first", route.describe())
        return route

    def _save(self, route: Route) -> None:
        state = {
            "session": route.session_name,
            "exit_ip": route.exit_ip,
            "colo": route.colo,
            "at": int(time.time()),
        }
        try:
            os.makedirs(os.path.dirname(config.ROUTE_PATH), exist_ok=True)
            tmp = config.ROUTE_PATH + ".tmp"
            with open(tmp, "w", encoding="utf-8") as handle:
                json.dump(state, handle)
            os.replace(tmp, config.ROUTE_PATH)
        except OSError as exc:
            log.warning("could not save the route: %s", exc)
