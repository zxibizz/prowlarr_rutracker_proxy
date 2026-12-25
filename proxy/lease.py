#!/usr/bin/env python3
"""Which way upstream traffic leaves: the SOCKS5 tunnel or the exit of a pool lease.

A proxy pool picks the exit: this client asks for one over the pool's API
(``PUT /sessions/<name>``), and the pool probes anonymously, chooses and holds
it. Traffic then goes through the pool proxy under the lease name, with the
SOCKS5 tunnel as the fallback.

The account must not show up from many addresses, so:

* **Traffic is strictly through the lease** (password ``lease``): it leaves by
  the lease's exit or the pool refuses it, after its restart, an expiry or a
  loss too, until the lease is taken again by a ``PUT``. An exit the pool moves
  is used at once and counted here at the next ``PUT``.
* **Changes of exit are counted here too.** The pool's own counter is lost when
  it restarts; this one is saved with the exit in ``lease.json``. Every move onto
  a lease counts, the way back from SOCKS5 to the same exit included. Exits are
  compared by address, never by the pool's generation number.
* **A failing exit is left alone longer every time**, so the route does not flap.
* **An unreachable API does not change the route.** The lease route stays in
  use for requests; its lease port is forgotten until a ``PUT`` succeeds again.
"""

from __future__ import annotations

import ipaddress
import json
import logging
import os
import tempfile
import threading
import time
import urllib.parse
from typing import Callable

import requests

from . import config

log = logging.getLogger("lease")

# A selection waits for probes; the pool answers 503 itself after 30 seconds.
API_TIMEOUT = 35.0
# The least time between two PUTs made out of schedule.
FORCED_PUT_SECONDS = 60.0
DAY_SECONDS = 86400.0
# A failing exit is blocked for LEASE_CHECK_SECONDS, twice as long each next time
# up to the maximum; a request that works after this long on it starts over.
# An exit Cloudflare holds back connects well and will not get better in minutes: its first block is longer.
CHALLENGE_BLOCK_SECONDS = 3600.0
BLOCK_MAX_SECONDS = 6 * 3600.0
BLOCK_FORGIVE_SECONDS = 3600.0
STATES = ("active", "lost", "unavailable", "deleted")


class ApiError(Exception):
    """The pool API gave no usable answer. The message is safe to log."""


class Route:
    """One way out. Compared by identity: the current one stays the same object until it changes."""

    def __init__(self, name: str, proxy_url: str | None, is_pool: bool = False, exit: str | None = None) -> None:
        self.name = name
        self.proxy_url = proxy_url
        self.is_pool = is_pool
        # The lease's exit address; None on SOCKS5.
        self.exit = exit
        # The pool's lease port for a browser; updated in place, a new port is not a switch.
        self.port: int | None = None

    @classmethod
    def vpn(cls) -> "Route":
        return cls("vpn", config.SOCKS5_URL or None)

    @classmethod
    def lease(cls, exit: str) -> "Route":
        base = config.POOL_URL if "://" in config.POOL_URL else "http://" + config.POOL_URL
        parts = urllib.parse.urlsplit(base)
        hostport = parts.netloc.rpartition("@")[2]
        user = urllib.parse.quote(config.LEASE_NAME, safe="")
        url = f"{parts.scheme}://{user}:lease@{hostport}"
        # The exit is part of the name: clients are pooled by it and must not outlive a change.
        return cls(f"pool:{config.LEASE_NAME}:{exit}", url, True, exit)


class Router:
    """Holds the current route and keeps the lease behind it."""

    def __init__(
        self,
        clock: Callable[[], float] = time.time,
        background: bool = True,
    ) -> None:
        self.vpn = Route.vpn()
        self.enabled = bool(config.POOL_API_URL and config.POOL_URL)
        if config.POOL_API_URL and not config.POOL_URL:
            log.warning("POOL_API_URL is set but POOL_URL is empty; using SOCKS5 only")
        # Kept for Upstream: the pool probes LEASE_PROBE_URLS, whatever mirror is active.
        self.mirror_fn: Callable[[], str] = lambda: config.MIRRORS[0]
        self._clock = clock
        self._background = background
        self._lock = threading.Lock()
        # One API call at a time, so replies are applied in the order they were made.
        self._api_lock = threading.Lock()
        self._listeners: list[Callable[[Route, Route], None]] = []
        self._http = requests.Session()
        self._http.trust_env = False

        self._current = self.vpn
        self._since = self._clock()
        # Cleared only while the first answer is awaited (see start()).
        self._ready = threading.Event()
        self._ready.set()

        # Saved: the exit last taken and when it changed.
        self._exit: str | None = None
        self._switches: list[float] = []
        # What the pool last said; for /status.
        self._state: str | None = None
        self._reason = ""
        self._generation: int | None = None
        self._route_reason = ""
        self._last_put: dict | None = None

        self._slow = 0
        self._failures = 0
        # Exits that failed: address -> (length of the last block, when it ends).
        self._blocks: dict[str, tuple[float, float]] = {}
        self._last_forced = float("-inf")
        self._last_slow = float("-inf")
        solver_used = bool(config.FLARESOLVERR_ENABLED and config.FLARESOLVERR_URL)
        # FlareSolverr's browser needs a lease port; only then is the pool asked for one.
        self._wants_port = solver_used and bool(config.FLARESOLVERR_LEASE_PROXY_HOST)
        if self.enabled and solver_used and not config.FLARESOLVERR_LEASE_PROXY_HOST:
            # The browser would win its clearance through SOCKS5 while the requests use the pool.
            self.enabled = False
            self._route_reason = "FLARESOLVERR_LEASE_PROXY_HOST is empty"
            log.warning("%s; not taking a lease, using SOCKS5 only", self._route_reason)
        if self.enabled:
            self._load()

    # ------------------------------------------------------------------ public
    def on_switch(self, listener: Callable[[Route, Route], None]) -> None:
        self._listeners.append(listener)

    def start(self) -> None:
        """Ask for the lease now and every LEASE_CHECK_SECONDS; requests wait for the first answer."""
        if not self.enabled:
            return
        with self._lock:
            if self._exit:
                # Where the account was before the restart. Not a switch: the answer decides.
                self._current = Route.lease(self._exit)
        self._ready.clear()
        if self._background:
            threading.Thread(target=self._loop, name="lease", daemon=True).start()
        else:
            self._check()

    def current(self) -> Route:
        if not self._ready.is_set():
            self._ready.wait(API_TIMEOUT + 5)
        with self._lock:
            return self._current

    def note(self, route: Route, elapsed: float | None = None, failed: bool = False) -> bool:
        """Record how a real request through ``route`` went.

        Returns True when this switched the route away from ``route`` (the
        caller may retry on the new one).
        """
        if not self.enabled:
            return False
        switched = None
        job = None
        with self._lock:
            if route is not self._current or not route.is_pool:
                return False
            now = self._clock()
            if failed:
                self._failures += 1
                if self._failures >= config.ROUTE_FAIL_STREAK:
                    log.warning("%s failed %d times in a row; falling back to SOCKS5", route.name, self._failures)
                    switched, job = self._give_up_locked(route, "requests through the exit failed")
            else:
                self._failures = 0
                if now - self._since >= BLOCK_FORGIVE_SECONDS:
                    self._blocks.pop(route.exit, None)
                if elapsed is not None:
                    self._slow = self._slow + 1 if elapsed > config.ROUTE_SLOW_SECONDS else 0
                    if (
                        self._slow >= config.ROUTE_SLOW_STREAK
                        and now - self._last_slow >= config.LEASE_MIN_SWITCH_SECONDS
                    ):
                        self._last_slow = now
                        self._slow = 0
                        job = self.report_slow
        if switched:
            self._notify(*switched)
        if job:
            self._spawn(job)
        return switched is not None

    def note_blocked(self, route: Route, reason: str) -> bool:
        """Give up on ``route``'s exit at once: it connects, but is of no use.

        Returns True when this switched the route away from ``route``.
        """
        if not self.enabled:
            return False
        with self._lock:
            if route is not self._current or not route.is_pool:
                return False
            log.warning("%s: %s; falling back to SOCKS5", route.name, reason)
            switched, job = self._give_up_locked(route, reason, CHALLENGE_BLOCK_SECONDS)
        self._notify(*switched)
        if job:
            self._spawn(job)
        return True

    def refresh(self) -> None:
        """PUT the lease and follow the answer."""
        with self._api_lock:
            with self._lock:
                prefer = self._exit or ""
            body = {
                "probe_url": config.LEASE_PROBE_URLS,
                "upstreams": config.LEASE_UPSTREAMS,
                "prefer_upstream_margin": config.LEASE_PREFER_UPSTREAM_MARGIN,
                "on_loss": "refuse",
                "prefer_egress": prefer,
                "min_switch_seconds": config.LEASE_MIN_SWITCH_SECONDS,
                "max_switches_per_day": config.LEASE_MAX_SWITCHES_PER_DAY,
                "ttl": config.LEASE_TTL,
            }
            if self._wants_port:
                body["port"] = True
            try:
                reply = self._call("PUT", "", body)
                self._apply(reply)
                result = "ok"
                self._refuse_blocked(reply)
            except ApiError as exc:
                result = str(exc)
                log.warning("lease request failed, the route stays: %s", exc)
                with self._lock:
                    # The lease may expire meanwhile and its port go to another one.
                    if self._current.is_pool:
                        self._current.port = None
            with self._lock:
                self._last_put = {"at": int(self._clock()), "result": result}

    def _refuse_blocked(self, reply: dict) -> None:
        """Ask for another exit when the pool holds one that is blocked here (_api_lock is held).

        The report made when it was given up may have been refused (min_switch_seconds);
        without another one the route would stay on SOCKS5 until the block ends.
        """
        with self._lock:
            if reply["state"] != "active" or not self._blocked_locked(reply["exit"]):
                return
            self._prune_locked()
            if len(self._switches) >= config.LEASE_MAX_SWITCHES_PER_DAY:
                return
        try:
            log.info("the pool holds an exit that failed; asking for another one")
            self._apply(self._call("POST", "/slow"))
        except ApiError as exc:
            log.warning("could not report a failing exit, the route stays: %s", exc)

    def report_slow(self) -> None:
        """Tell the pool the exit is slow and follow the answer.

        Not when the day's changes are used up: a new exit would be refused here,
        leaving the lease on an address this client will not take.
        """
        with self._api_lock:
            with self._lock:
                self._prune_locked()
                if len(self._switches) >= config.LEASE_MAX_SWITCHES_PER_DAY:
                    log.info("requests are slow, but no more changes of exit today; keeping this one")
                    return
            try:
                log.info("requests are slow; asking the pool for another exit")
                self._apply(self._call("POST", "/slow"))
            except ApiError as exc:
                log.warning("could not report a slow exit, the route stays: %s", exc)

    def report_failed(self) -> None:
        """Tell the pool requests through the exit fail and follow the answer.

        The pool's own probe may still pass, so a PUT would keep the same exit;
        its one way to hear from a client is ``POST /slow``.
        """
        with self._api_lock:
            with self._lock:
                # Another answer has moved the route onto a lease again: that exit has not failed.
                if self._current.is_pool:
                    return
                self._prune_locked()
                if len(self._switches) >= config.LEASE_MAX_SWITCHES_PER_DAY:
                    log.info("requests fail, but no more changes of exit today; staying on SOCKS5")
                    return
            try:
                log.info("requests through the exit fail; asking the pool for another one")
                reply = self._call("POST", "/slow")
                reason = str(reply.get("reason") or "")
                if reason.startswith("not switched"):
                    log.warning("the pool kept the exit: %s", reason)
                self._apply(reply)
                if reply.get("state") == "active":
                    return
            except ApiError as exc:
                log.warning("could not report a failing exit, asking for the lease again: %s", exc)
        # The pool may have lost the lease (a restart, or no exit left), which only a PUT takes again.
        # Outside the lock: refresh() takes it itself.
        self.refresh()

    def status(self) -> dict:
        with self._lock:
            self._prune_locked()
            return {
                "enabled": self.enabled,
                "route": self._current.name,
                "exit": self._current.exit,
                "since": int(self._since),
                "route_reason": self._route_reason,
                "state": self._state,
                "reason": self._reason,
                "generation": self._generation,
                "last_put": self._last_put,
                "switches_24h": len(self._switches),
                "slow_streak": self._slow,
                "failure_streak": self._failures,
            }

    # ------------------------------------------------------------------ the lease
    def _loop(self) -> None:
        while True:
            self._check()
            time.sleep(max(1.0, config.LEASE_CHECK_SECONDS))

    def _check(self) -> None:
        try:
            self.refresh()
        except Exception as exc:  # noqa: BLE001 - the loop must survive
            log.error("lease check failed: %s", type(exc).__name__)
        finally:
            self._ready.set()

    def _spawn(self, job: Callable[[], None]) -> None:
        if self._background:
            threading.Thread(target=job, name="lease-call", daemon=True).start()
        else:
            job()

    def _call(self, method: str, suffix: str, body: dict | None = None) -> dict:
        # Read every time, so a rotated token is picked up. It must not reach any message:
        # hence only the exception's type below.
        try:
            with open(config.API_TOKEN_FILE, "r", encoding="ascii") as handle:
                token = handle.read().strip()
        except (OSError, UnicodeError) as exc:
            raise ApiError(f"cannot read the token file: {type(exc).__name__}") from None
        if not token or not token.isprintable() or " " in token:
            raise ApiError("the token file is empty or malformed")
        url = f"{config.POOL_API_URL}/sessions/{urllib.parse.quote(config.LEASE_NAME, safe='')}{suffix}"
        try:
            response = self._http.request(
                method,
                url,
                json=body,
                headers={"Authorization": f"Bearer {token}"},
                timeout=API_TIMEOUT,
                allow_redirects=False,
            )
        except (requests.RequestException, ValueError) as exc:
            raise ApiError(type(exc).__name__) from None
        if response.status_code != 200:
            raise ApiError(f"HTTP {response.status_code}")
        try:
            reply = response.json()
        except ValueError:
            raise ApiError("the reply is not JSON") from None
        if not isinstance(reply, dict) or reply.get("state") not in STATES:
            raise ApiError("the reply is not a lease")
        if reply["state"] == "active":
            # It goes into the proxy URL, so nothing but an address will do.
            try:
                if not isinstance(reply.get("exit"), str):
                    raise ValueError
                ipaddress.ip_address(reply["exit"])
            except ValueError:
                raise ApiError("an active lease without a valid exit") from None
        return reply

    def _apply(self, reply: dict) -> None:
        with self._lock:
            self._state = reply["state"]
            self._reason = str(reply.get("reason") or "")
            self._generation = reply.get("generation")
            port = reply.get("port")
            if type(port) is not int or not 0 < port < 65536:
                port = None
            if self._state != "active":
                switched = self._fall_back_locked(f"lease {self._state}")
            elif self._wants_port and port is None:
                switched = self._fall_back_locked(f"pool gave no lease port: {self._reason}")
            else:
                switched = self._take_locked(reply["exit"], port)
        if switched:
            self._notify(*switched)

    def _take_locked(self, exit: str, port: int | None) -> tuple[Route, Route] | None:
        """Move to the lease's exit, unless it is blocked or the day's changes are used up."""
        if self._current.is_pool and self._current.exit == exit:
            self._current.port = port
            self._route_reason = ""
            return None
        if self._blocked_locked(exit):
            return self._fall_back_locked("requests through the exit failed")
        # Here the address the tracker sees changes: another exit, or back from
        # SOCKS5 to the same one. Only the first exit ever taken is free.
        if self._exit is not None:
            self._prune_locked()
            if len(self._switches) >= config.LEASE_MAX_SWITCHES_PER_DAY:
                return self._fall_back_locked(f"{exit} refused: {len(self._switches)} changes of exit in 24 hours")
            self._switches.append(self._clock())
        self._exit = exit
        self._save_locked()
        self._route_reason = ""
        route = Route.lease(exit)
        route.port = port
        return self._switch_locked(route, self._reason or "lease")

    def _give_up_locked(
        self, route: Route, reason: str, least: float = 0.0
    ) -> tuple[tuple[Route, Route], Callable[[], None] | None]:
        """Fall back to SOCKS5 and block the exit; returns the switch and the report to send."""
        now = self._clock()
        self._route_reason = reason
        switched = self._switch_locked(self.vpn, reason)
        self._block_locked(route.exit, now, least)
        if now - self._last_forced < FORCED_PUT_SECONDS:
            return switched, None
        self._last_forced = now
        return switched, self.report_failed

    def _blocked_locked(self, exit: str) -> bool:
        return exit in self._blocks and self._clock() < self._blocks[exit][1]

    def _block_locked(self, exit: str, now: float, least: float = 0.0) -> None:
        length = self._blocks[exit][0] * 2 if exit in self._blocks else config.LEASE_CHECK_SECONDS
        length = min(max(length, least), BLOCK_MAX_SECONDS)
        self._blocks[exit] = (length, now + length)

    def _fall_back_locked(self, reason: str) -> tuple[Route, Route] | None:
        if reason != self._route_reason:
            log.warning("lease not used: %s", reason)
        self._route_reason = reason
        if not self._current.is_pool:
            return None
        return self._switch_locked(self.vpn, reason)

    def _switch_locked(self, route: Route, reason: str) -> tuple[Route, Route]:
        previous = self._current
        self._current = route
        self._since = self._clock()
        self._slow = 0
        self._failures = 0
        log.warning("route: %s -> %s (%s)", previous.name, route.name, reason)
        return previous, route

    def _notify(self, previous: Route, route: Route) -> None:
        """Run the switch listeners outside the locks and off the request's thread.

        One of them talks to FlareSolverr, which can take a minute; meanwhile
        every request needs current().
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
    def _prune_locked(self) -> None:
        cutoff = self._clock() - DAY_SECONDS
        self._switches = [at for at in self._switches if at > cutoff]

    def _load(self) -> None:
        try:
            with open(config.LEASE_STATE_PATH, "r", encoding="utf-8") as handle:
                state = json.load(handle)
            exit = state["exit"]
            ipaddress.ip_address(str(exit))
            switches = [float(at) for at in state.get("switches") or []]
        except FileNotFoundError:
            return
        except Exception as exc:  # noqa: BLE001 - a bad file just means a fresh start
            log.warning("ignoring unreadable lease file: %s", exc)
            return
        self._exit, self._switches = str(exit), switches

    def _save_locked(self) -> None:
        directory = os.path.dirname(config.LEASE_STATE_PATH) or "."
        try:
            os.makedirs(directory, exist_ok=True)
            # mkstemp creates the file 0600.
            handle, tmp = tempfile.mkstemp(prefix="lease.", suffix=".tmp", dir=directory)
            try:
                with os.fdopen(handle, "w", encoding="utf-8") as out:
                    json.dump({"exit": self._exit, "switches": self._switches}, out)
                os.replace(tmp, config.LEASE_STATE_PATH)
            except BaseException:
                os.unlink(tmp)
                raise
        except OSError as exc:
            log.warning("could not save the lease state: %s", exc)
