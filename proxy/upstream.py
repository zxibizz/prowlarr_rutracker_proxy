#!/usr/bin/env python3
"""The upstream half: SOCKS5, mirror failover, and hostname rewriting.

Everything that leaves this container for the tracker goes through here. Three
things happen on the way:

1. **Route.** Requests go through the current route (see ``lease.py``): the
   exit of a proxy pool lease, otherwise SOCKS5 (``socks5h://``, so the
   tracker's name is resolved at the far end).
2. **Mirror failover.** ``rutracker.org`` is tried first; when it stops
   answering the next mirror takes over for a cooldown, then the preferred one
   is probed again.
3. **Rewriting.** Whatever mirror actually served the response, every mention of
   its hostname is rewritten back to the canonical one on the way out, so
   Prowlarr's parsed links, redirects and cookies all stay on rutracker.org and
   therefore keep coming back through this proxy.

The rewrite is done on raw bytes rather than decoded text on purpose: RuTracker
serves windows-1251, and hostnames are ASCII, so byte substitution is both
encoding-safe and cheaper than a decode/encode round trip.
"""

from __future__ import annotations

import http.cookiejar
import logging
import threading
import time
from typing import Callable

import requests

from . import config
from .flaresolverr import looks_like_challenge
from .lease import Route, Router

log = logging.getLogger("upstream")

HOP_BY_HOP = {
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "trailers",
    "transfer-encoding",
    "upgrade",
    # requests has already decoded the body, so the original framing headers are lies.
    "content-encoding",
    "content-length",
}


# Pages Cloudflare is known to challenge: only these prove that an exit gets past it.
CHALLENGED_PATHS = ("/forum/tracker.php", "/forum/login.php")


class UpstreamError(Exception):
    """No mirror could serve the request."""


class RouteFailed(UpstreamError):
    """The lease route failed: the route's fault, so no mirror is blamed for it."""


class UpstreamResponse:
    def __init__(self, status: int, headers: list[tuple[str, str]], content: bytes, url: str, mirror: str):
        self.status = status
        self.headers = headers
        self.content = content
        self.url = url
        self.mirror = mirror

    def header(self, name: str) -> str | None:
        name = name.lower()
        for key, value in self.headers:
            if key.lower() == name:
                return value
        return None

    @property
    def is_html(self) -> bool:
        return "html" in (self.header("Content-Type") or "").lower()


class Upstream:
    def __init__(self, router: Router | None = None) -> None:
        self.router = router or Router()
        self.router.mirror_fn = lambda: self.active
        self.mirrors = list(config.MIRRORS)
        self.canonical_host = config.canonical_host()
        self._foreign_hosts = [host for host in config.mirror_hosts() if host != self.canonical_host]
        self._index = 0
        self._failures = 0
        self._demoted_at = 0.0
        # The route whose unsolved challenge began the cooldown; None when connection failures did.
        self._demoted_on: Route | None = None
        # Bumped on every switch made by demote().
        self.demotions = 0
        # Mirrors whose challenge was not solved: mirror -> (route, when).
        self._unsolved: dict[str, tuple[Route, float]] = {}
        self._state_lock = threading.Lock()
        self._gate_lock = threading.Lock()
        self._last_request = 0.0
        self._probe_lock = threading.Lock()
        # monotonic() can start near 0, so 0.0 would read as a fresh result.
        self._probe_at = float("-inf")
        self._probe_error: str | None = None

        self._session_lock = threading.Lock()
        # One client per route, so a route's connections never carry another's traffic.
        self._sessions: dict[str, requests.Session] = {}
        if config.SOCKS5_URL:
            log.info("upstream traffic goes through %s", _redact(config.SOCKS5_URL))
        else:
            log.warning("SOCKS5_URL is empty; upstream traffic goes out directly")

    @property
    def session(self) -> requests.Session:
        """The client for the current route."""
        return self._session_for(self.router.current())

    def _session_for(self, route: Route) -> requests.Session:
        with self._session_lock:
            session = self._sessions.get(route.name)
            if session is None:
                session = self._new_session(route.proxy_url)
                # A request that took a route just before a switch must not bring its client back for good.
                if route is self.router.vpn or route is self.router.current():
                    self._sessions[route.name] = session
            return session

    @staticmethod
    def _new_session(proxy_url: str | None = None) -> requests.Session:
        session = requests.Session()
        session.trust_env = False
        # Cookies are owned by SessionState and passed explicitly on every request.
        # A jar that also keeps Set-Cookie values sends them first, so a stale
        # cf_clearance shadows every fresh one FlareSolverr hands over and the
        # challenge never clears until the process restarts.
        session.cookies.set_policy(http.cookiejar.DefaultCookiePolicy(allowed_domains=[]))
        if proxy_url:
            session.proxies = {"http": proxy_url, "https": proxy_url}
        return session

    def reset_connections(self) -> None:
        """Drop every pooled connection and start a clean requests.Session.

        A long-lived process once kept getting the challenge with a clearance that
        a fresh process in the same pod, sending the same cookies, passed with;
        only a restart helped. Whatever state it was, a new session drops it.
        """
        # The old session is not closed: another thread may still be reading from
        # it. Its pool goes away with the last reference.
        route = self.router.current()
        with self._session_lock:
            self._sessions[route.name] = self._new_session(route.proxy_url)
        log.info("upstream connections reset")

    def forget_route(self, route: Route) -> None:
        """Drop a route's client once traffic has moved off it."""
        with self._session_lock:
            self._sessions.pop(route.name, None)

    # ------------------------------------------------------------------ mirrors
    @property
    def active(self) -> str:
        with self._state_lock:
            self._maybe_restore_preferred()
            return self.mirrors[self._index]

    def _maybe_restore_preferred(self) -> None:
        if self._index == 0 or config.MIRROR_RECHECK_SECONDS <= 0:
            return
        if time.time() - self._demoted_at >= config.MIRROR_RECHECK_SECONDS:
            log.info("cooldown over, trying %s again", self.mirrors[0])
            self._index = 0
            self._failures = 0

    def _note_failure(self, mirror: str) -> None:
        with self._state_lock:
            if self.mirrors[self._index] != mirror:
                return
            self._failures += 1
            if self._failures < config.MIRROR_FAIL_THRESHOLD or len(self.mirrors) < 2:
                return
            self._index = (self._index + 1) % len(self.mirrors)
            self._failures = 0
            self._demoted_at = time.time()
            self._demoted_on = None
            log.warning("%s keeps failing, switching to %s", mirror, self.mirrors[self._index])

    def demote(self, mirror: str, route: Route | None = None) -> None:
        """Move off ``mirror`` now because its challenge cannot be solved.

        Such a mirror still answers, so the failure counter never sees it:
        index.php goes through while every search gets the interstitial. Waiting
        for it to recover would mean answering 502 for as long as it stays broken.
        The preferred mirror is not taken back before its cooldown is over, so
        two broken mirrors do not take turns on every request. A challenge that
        failed on another way out says nothing about ``route``, so when that began
        the cooldown and ``route`` is the pool exit in use, it is not waited out.
        """
        in_use = route is not None and route.is_pool and route is self.router.current()
        with self._state_lock:
            self._maybe_restore_preferred()
            if self.mirrors[self._index] != mirror or len(self.mirrors) < 2:
                return
            target = (self._index + 1) % len(self.mirrors)
            cooling = time.time() - self._demoted_at < config.MIRROR_RECHECK_SECONDS
            elsewhere = in_use and self._demoted_on is not None and self._demoted_on is not route
            if target == 0 and config.MIRROR_RECHECK_SECONDS > 0 and cooling and not elsewhere:
                log.warning("%s cannot get past the challenge either; staying until the cooldown is over", mirror)
                return
            if self._index == 0:
                self._demoted_at = time.time()
                self._demoted_on = route
            self._index = target
            self._failures = 0
            self.demotions += 1
            log.warning("%s cannot get past the challenge, switching to %s", mirror, self.mirrors[target])

    def challenge_failed(self, mirror: str, route: Route, blames_exit: bool = True) -> None:
        """The challenge of ``mirror`` could not be solved through ``route``.

        The mirror is demoted. When no mirror's challenge can be solved through
        a pool exit, the exit is at fault: it is given up and the mirrors start
        over, so the new way out is tried without waiting out a cooldown.
        Without ``blames_exit`` the mirror is only demoted.
        """
        self.demote(mirror, route)
        if not route.is_pool or not blames_exit:
            return
        with self._state_lock:
            now = time.time()
            self._unsolved[mirror] = (route, now)
            ttl = config.MIRROR_RECHECK_SECONDS
            for name in self.mirrors:
                failed_through, at = self._unsolved.get(name, (None, 0.0))
                if failed_through is not route or (ttl > 0 and now - at >= ttl):
                    return
        if not self.router.note_blocked(route, "Cloudflare challenge failed through the exit"):
            return
        with self._state_lock:
            self._unsolved.clear()
            self._index = 0
            self._failures = 0
            self._demoted_at = 0.0
            self._demoted_on = None
            self.demotions += 1

    def challenge_passed(self, route: Route | None = None) -> None:
        """A challenge was solved or not raised, so the way out can pass Cloudflare.

        ``route`` is given when that is certain, and its exit is remembered.
        """
        with self._state_lock:
            self._unsolved.clear()
        if route is not None:
            self.router.note_proven(route)

    def _note_success(self, mirror: str) -> None:
        with self._state_lock:
            if self.mirrors[self._index] == mirror:
                self._failures = 0

    def _order(self, prefer: str | None = None) -> list[str]:
        first = prefer if prefer in self.mirrors else self.active
        start = self.mirrors.index(first)
        return self.mirrors[start:] + self.mirrors[:start]

    # ------------------------------------------------------------------ requests
    def request(
        self,
        method: str,
        path_qs: str,
        headers: dict[str, str] | None = None,
        body: bytes | None = None,
        cookies: dict[str, str] | Callable[[str], dict[str, str]] | None = None,
        prefer: str | None = None,
    ) -> UpstreamResponse:
        """Issue one request against whichever mirror is healthy, and rewrite the answer.

        ``cookies`` may be a function of the mirror: a Cloudflare clearance only
        counts on the host it was won on. ``prefer`` tries that mirror first.
        """
        if not path_qs.startswith("/"):
            path_qs = "/" + path_qs

        last_error: Exception | None = None
        for mirror in self._order(prefer):
            url = mirror + path_qs
            jar = cookies(mirror) if callable(cookies) else cookies
            try:
                response = self._send(method, url, headers, body, jar)
            except requests.RequestException as exc:
                last_error = exc
                log.warning("%s %s failed: %s", method, url, exc)
                self._note_failure(mirror)
                continue

            if response.status_code >= 500 and len(self.mirrors) > 1:
                log.warning("%s answered HTTP %s for %s", mirror, response.status_code, path_qs)
                self._note_failure(mirror)
                last_error = UpstreamError(f"{mirror} answered HTTP {response.status_code}")
                continue

            self._note_success(mirror)
            # index.php is never challenged, so it says nothing about the way out.
            if (
                response.status_code == 200
                and path_qs.partition("?")[0] != "/forum/index.php"
                and not looks_like_challenge(response.status_code, list(response.headers.items()), response.content)
            ):
                proves = path_qs.partition("?")[0] in CHALLENGED_PATHS
                self.challenge_passed(getattr(response, "route", None) if proves else None)
            return self._project(response, mirror)

        raise UpstreamError(f"no mirror could serve {method} {path_qs}") from last_error

    def fetch(
        self,
        url: str,
        headers: dict[str, str] | None = None,
        cookies: dict[str, str] | None = None,
    ) -> UpstreamResponse:
        """Fetch one absolute URL as-is - used for off-mirror assets like the captcha image."""
        response = self._send("GET", url, headers, None, cookies)
        return self._project(response, url)

    def _send(
        self,
        method: str,
        url: str,
        headers: dict[str, str] | None,
        body: bytes | None,
        cookies: dict[str, str] | None,
    ) -> requests.Response:
        self._be_polite()
        route = self.router.current()
        log.debug("%s %s via %s", method, url, route.name)
        try:
            response = self._session_for(route).request(
                method,
                url,
                headers=headers or {},
                data=body,
                cookies=cookies or {},
                timeout=config.HTTP_TIMEOUT,
                allow_redirects=False,
            )
        except requests.RequestException as exc:
            switched = self.router.note(route, failed=True)
            if not route.is_pool:
                raise
            # Moved off it by this failure or meanwhile by another request: either way not this route.
            if (switched or route is not self.router.current()) and method in ("GET", "HEAD"):
                # The lease route gave out and the router fell back: try once more there.
                log.warning("%s %s failed through %s (%s); retrying on %s", method, url, route.name, exc, self.router.current().name)
                return self._send(method, url, headers, body, cookies)
            # Not the mirror's fault, so not counted against it; a POST (a login) is not resent
            # from a second address seconds later.
            raise RouteFailed(f"{route.name}: {exc}") from exc
        self.router.note(route, elapsed=response.elapsed.total_seconds())
        # The one that really carried it: a retry above may have taken another.
        response.route = route
        return response

    def _be_polite(self) -> None:
        if config.REQUEST_DELAY <= 0:
            return
        with self._gate_lock:
            wait = self._last_request + config.REQUEST_DELAY - time.monotonic()
            if wait > 0:
                time.sleep(wait)
            self._last_request = time.monotonic()

    # ------------------------------------------------------------------ rewriting
    def _project(self, response: requests.Response, mirror: str) -> UpstreamResponse:
        headers: list[tuple[str, str]] = []
        for name, value in response.raw.headers.items() if response.raw else response.headers.items():
            if name.lower() in HOP_BY_HOP:
                continue
            headers.append((name, self.rewrite_text(value)))
        return UpstreamResponse(
            response.status_code, headers, self.rewrite_bytes(response.content), response.url, mirror
        )

    def rewrite_bytes(self, data: bytes) -> bytes:
        """Every mirror hostname becomes the canonical one."""
        if not data:
            return data
        canonical = self.canonical_host.encode("ascii")
        for host in self._foreign_hosts:
            data = data.replace(host.encode("ascii"), canonical)
        return data

    def rewrite_text(self, value: str) -> str:
        for host in self._foreign_hosts:
            value = value.replace(host, self.canonical_host)
        return value

    def probe_socks(self) -> str | None:
        """Check the SOCKS5 tunnel actually carries traffic; returns an error or None."""
        if not config.SOCKS5_URL or not config.HEALTH_PROBE_URL:
            return None
        with self._probe_lock:
            if time.monotonic() - self._probe_at < config.HEALTH_PROBE_CACHE_SECONDS:
                return self._probe_error
            previous = self._probe_error
            try:
                self._session_for(self.router.vpn).get(
                    config.HEALTH_PROBE_URL, timeout=config.HEALTH_PROBE_TIMEOUT, allow_redirects=False
                ).close()
                self._probe_error = None
                if previous:
                    log.info("SOCKS5 probe recovered")
            except requests.RequestException as exc:
                self._probe_error = f"SOCKS5 probe failed: {exc}"
                if not previous:
                    log.warning("%s", self._probe_error)
            self._probe_at = time.monotonic()
            return self._probe_error

    def status(self) -> dict:
        with self._state_lock:
            return {
                "active_mirror": self.mirrors[self._index],
                "mirrors": self.mirrors,
                "consecutive_failures": self._failures,
                "socks5": bool(config.SOCKS5_URL),
            }


def _redact(url: str) -> str:
    if "@" not in url:
        return url
    scheme, _, rest = url.partition("://")
    return f"{scheme}://***@{rest.rpartition('@')[2]}"
