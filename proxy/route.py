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
  kept on re-checks, and a new pool address is taken at most once per
  ROUTE_RESELECT_SECONDS.
* **The address is pinned.** Once picked, the session asks the pool for its
  exit address explicitly (password ``egress=<ip>``): the pool then refuses
  rather than quietly moving the session to another exit when that proxy dies,
  idles out or the pool restarts, and the router falls back to SOCKS5 - the
  account's usual address.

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

    def __init__(
        self, name: str, proxy_url: str | None, session_name: str | None = None, egress: str | None = None
    ) -> None:
        self.name = name
        self.proxy_url = proxy_url
        self.session_name = session_name
        # The exit address the pool must keep this session on; None while unpinned.
        self.egress = egress
        # What the last probe saw; for /status and the logs.
        self.exit_ip: str | None = None
        self.colo: str | None = None
        self.latency: float | None = None
        self.error: str | None = None

    @classmethod
    def vpn(cls) -> "Route":
        return cls("vpn", config.SOCKS5_URL or None)

    @classmethod
    def pool(cls, session_name: str | None = None, egress: str | None = None) -> "Route":
        session_name = session_name or "rt-" + secrets.token_hex(4)
        base = config.POOL_URL if "://" in config.POOL_URL else "http://" + config.POOL_URL
        parts = urllib.parse.urlsplit(base)
        hostport = parts.netloc.rpartition("@")[2]
        # The user name is the sticky session; "egress=<ip>" pins its exit, anything else is ignored.
        password = f"egress={egress}" if egress else "x"
        url = f"{parts.scheme}://{session_name}:{urllib.parse.quote(password, safe='=.')}@{hostport}"
        return cls(f"pool:{session_name}", url, session_name, egress)

    def pinned(self) -> "Route":
        """The same sticky session, held to the exit address the probe saw."""
        if not self.is_pool or not self.exit_ip or self.egress == self.exit_ip:
            return self
        route = Route.pool(self.session_name, egress=self.exit_ip)
        route.exit_ip, route.colo, route.latency = self.exit_ip, self.colo, self.latency
        return route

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


def trace_exit(route: Route, mirror: str, session_factory: Callable[[Route], requests.Session] = anonymous_session) -> str:
    """The exit address Cloudflare sees through ``route``, over a fresh connection."""
    with session_factory(route) as session:
        trace = session.get(
            mirror + TRACE_PATH,
            headers={"User-Agent": config.DEFAULT_USER_AGENT},
            timeout=config.ROUTE_PROBE_TIMEOUT,
            allow_redirects=False,
        )
        fields = dict(line.split("=", 1) for line in trace.text.splitlines() if "=" in line)
        trace.close()
    ip = fields.get("ip") or ""
    if not ip:
        raise TunnelError("the trace did not show the exit address")
    return ip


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
    route.exit_ip = None
    with session_factory(route) as session:
        try:
            trace = session.get(mirror + TRACE_PATH, headers=headers, timeout=timeout, allow_redirects=False)
            fields = dict(
                line.split("=", 1) for line in trace.text.splitlines() if "=" in line
            )
            route.exit_ip = fields.get("ip") or None
            route.colo = fields.get("colo") or route.colo
            trace.close()
            if not route.exit_ip:
                route.error = "the trace did not show the exit address"
                raise TunnelError(route.error)
            if route.egress and route.exit_ip != route.egress:
                # Pinned, yet another address: never send the account through it.
                route.error = f"exit is {route.exit_ip}, pinned to {route.egress}"
                raise TunnelError(route.error)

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
    if route.is_pool:
        # Some public gateways leave from another address on every connection; a
        # session pinned to one of them would not stay on it.
        try:
            again = trace_exit(route, mirror, session_factory)
        except (requests.RequestException, TunnelError) as exc:
            route.error = f"second trace: {exc}"[:200]
            raise
        if again != route.exit_ip:
            route.error = f"exit changed between connections: {route.exit_ip} -> {again}"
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
        trace_fn: Callable[[Route, str], str] | None = None,
    ) -> None:
        self.vpn = Route.vpn()
        self.enabled = bool(config.POOL_URL)
        self._probe = probe_fn or probe
        self._trace = trace_fn or trace_exit
        self._clock = clock
        self._background = background
        self._lock = threading.Lock()
        self._current = self.vpn
        self._since = time.time()
        self._ready = threading.Event()
        self._selecting = False
        self._last_selection = float("-inf")
        # When the account last moved to a new pool address.
        self._last_pool_switch = float("-inf")
        self._slow = 0
        self._failures = 0
        self.switches = 0
        self.last_candidates: list[dict] = []
        self.last_reason = ""
        self._listeners: list[Callable[[Route, Route], None]] = []
        # The mirror probes measure: the one requests actually go to (Upstream sets this).
        self.mirror_fn: Callable[[], str] = lambda: config.MIRRORS[0]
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
        if config.ROUTE_VERIFY_SECONDS > 0:
            threading.Thread(target=self._verify_loop, name="route-verify", daemon=True).start()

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
        switched = None
        with self._lock:
            if route is not self._current:
                return False
            if failed:
                self._failures += 1
                if route.is_pool and self._failures >= config.ROUTE_FAIL_STREAK:
                    log.warning("%s failed %d times in a row; falling back to SOCKS5", route.name, self._failures)
                    switched = self._switch_locked(self.vpn, "failures")
                    # Back on the account's usual address; a new pool address only once _due_locked allows.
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
        if switched:
            self._notify(*switched)
        if reason:
            self._spawn(reason, None if switched else route)
        return switched is not None

    def verify(self) -> None:
        """Re-check, anonymously, that the pool session still leaves from its pinned address."""
        with self._lock:
            route = self._current
        if not route.is_pool or not route.egress:
            return
        try:
            ip = self._trace(route, self.mirror_fn())
        except Exception as exc:  # noqa: BLE001 - counted like a failed request
            log.warning("%s: exit check failed: %s", route.name, exc)
            self.note(route, failed=True)
            return
        if ip == route.egress:
            return
        log.error("%s left from %s instead of %s; back to SOCKS5", route.name, ip, route.egress)
        with self._lock:
            if route is not self._current:
                return
            route.error = f"exit changed to {ip}"
            switched = self._switch_locked(self.vpn, "exit changed")
        self._notify(*switched)

    def _verify_loop(self) -> None:
        while True:
            time.sleep(config.ROUTE_VERIFY_SECONDS)
            try:
                self.verify()
            except Exception as exc:  # noqa: BLE001 - the loop must survive
                log.error("route verification failed: %s", exc)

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
        now = self._clock()
        if self._selecting:
            return False
        if self._current.is_pool:
            return now - self._last_selection >= config.ROUTE_RESELECT_SECONDS
        # On SOCKS5: look again soon, but a new pool address no more often than the floor.
        return (
            now - self._last_selection >= config.ROUTE_RETRY_SECONDS
            and now - self._last_pool_switch >= config.ROUTE_RESELECT_SECONDS
        )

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
        mirror = self.mirror_fn()
        log.info("choosing a route (%s): probing %d candidates anonymously on %s", reason, len(candidates), mirror)

        def run(route: Route) -> Route:
            try:
                self._probe(route, mirror)
            except Exception as exc:  # noqa: BLE001 - a dead candidate is just out
                route.latency = None
                route.error = route.error or f"{type(exc).__name__}: {exc}"[:200]
            return route

        with ThreadPoolExecutor(max_workers=len(candidates)) as pool:
            probed = list(pool.map(run, candidates))

        best = self._choose(probed, keep).pinned()
        switched = None
        with self._lock:
            self.last_reason = reason
            self.last_candidates = [route.status() for route in probed]
            if best is not self._current:
                switched = self._switch_locked(best, reason)
            else:
                log.info("keeping %s", best.describe())
            self._slow = 0
            self._failures = 0
        if switched:
            self._notify(*switched)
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
        # SOCKS5 is the account's usual address: it wins whenever it is about as fast.
        if vpn.latency is not None and vpn.latency <= best.latency + config.ROUTE_KEEP_MARGIN:
            return vpn
        if keep is not None and keep.latency is not None and keep.latency <= best.latency + config.ROUTE_KEEP_MARGIN:
            return keep
        return best

    def _switch_locked(self, route: Route, reason: str) -> tuple[Route, Route]:
        previous = self._current
        self._current = route
        self._since = time.time()
        self._slow = 0
        self._failures = 0
        self.switches += 1
        if route.is_pool:
            self._last_pool_switch = self._clock()
        log.warning("route: %s -> %s (%s)", previous.describe(), route.describe(), reason)
        return previous, route

    def _notify(self, previous: Route, route: Route) -> None:
        """Run the switch listeners outside the lock and off the request's thread.

        One of them talks to FlareSolverr, which can take a minute; meanwhile
        every request and relay tunnel needs current().
        """

        def run() -> None:
            for listener in self._listeners:
                try:
                    listener(previous, route)
                except Exception as exc:  # noqa: BLE001 - a listener must not break the switch
                    log.error("route switch listener failed: %s", exc)

        if self._background:
            threading.Thread(target=run, name="route-switch", daemon=True).start()
        else:
            run()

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
        egress = state.get("exit_ip")
        if not name or not egress:
            return None
        route = Route.pool(name, egress=egress)
        route.exit_ip = egress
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
