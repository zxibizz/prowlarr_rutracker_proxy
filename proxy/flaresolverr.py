#!/usr/bin/env python3
"""FlareSolverr client and challenge detection.

FlareSolverr drives a real browser, so it is what gets past a Cloudflare or
DDoS-Guard interstitial. Two properties of it shape how it is used here:

* It returns **text**, never bytes. A ``.torrent`` file can therefore never be
  fetched through it, which is why it only ever solves the challenge and hands
  back cookies - the actual requests stay on the proxy's own client.
* The ``cf_clearance`` cookie it wins is bound to the User-Agent the browser
  presented. The two must travel together or the challenge simply comes back.

So the flow is always: request directly, notice an interstitial, solve once,
re-request directly with the cookie *and* the matching UA.

The clearance also only counts from the address that won it, so the browser
leaves through the same way out as the requests: on a pool lease, the pool's
lease port (no login, the lease's current exit); otherwise SOCKS5.
"""

from __future__ import annotations

import logging
import uuid
from typing import Any, Callable

import requests

from . import config

log = logging.getLogger("flaresolverr")

# What passing a challenge earns: Cloudflare's cookie or DDoS-Guard's.
CLEARANCE_PREFIXES = ("cf_clearance", "__ddg")

_CURRENT = object()  # "ask route_fn" - None is a valid route (no route at all)

CHALLENGE_STATUSES = {403, 429, 503}
CHALLENGE_MARKERS = (
    b"cf_chl_opt",
    b"cf-browser-verification",
    b"Just a moment",
    b"Checking your browser",
    b"Attention Required",
    b"ddos-guard",
    b"DDoS-Guard",
    b"__ddg_",
)


class FlareSolverrError(Exception):
    pass


class ChallengeUnsolved(FlareSolverrError):
    """FlareSolverr reached the page but could not get past the challenge in time."""

    @property
    def blames_exit(self) -> bool:
        """Whether Cloudflare held the browser back, not a fault of the browser itself."""
        message = str(self).lower()
        return any(sign in message for sign in ("timeout after", "cloudflare", "blocked"))


def _raise_if_unsolved(message: str) -> None:
    # "net::ERR_TUNNEL_CONNECTION_FAILED" and friends come wrapped in the same
    # words, but the browser never reached the page: the way out failed, not the
    # mirror's challenge.
    if "solving the challenge" in message.lower() and "net::err_" not in message.lower():
        raise ChallengeUnsolved(message)


def looks_like_challenge(status: int, headers: list[tuple[str, str]], body: bytes) -> bool:
    """Is this an interstitial rather than the page we asked for?"""
    for name, value in headers:
        if name.lower() == "cf-mitigated" and "challenge" in value.lower():
            return True
    if status not in CHALLENGE_STATUSES:
        return False
    head = body[:8192]
    return any(marker in head for marker in CHALLENGE_MARKERS)


class FlareSolverr:
    """``route_fn`` returns the proxy's current route (``is_pool``, ``exit``); without
    it the browser always leaves through SOCKS5_URL, as before routes existed."""

    def __init__(self, route_fn: Callable[[], Any] | None = None) -> None:
        self.url = config.FLARESOLVERR_URL
        self.enabled = config.FLARESOLVERR_ENABLED and bool(self.url)
        self.route_fn = route_fn
        self._session_id: str | None = None
        # The lease exit the browser session was created on: a clearance only
        # counts from the address that won it, so a new exit needs a new browser.
        self._session_exit: str | None = None
        # The proxy that session was created with; the pool may hand out another lease port.
        self._session_proxy: dict | None = None
        self._http = requests.Session()
        self._http.trust_env = False

    def _route(self) -> Any:
        if self.route_fn is None:
            return None
        try:
            return self.route_fn()
        except Exception as exc:  # noqa: BLE001 - fall back to SOCKS5 rather than fail the solve
            log.warning("could not read the current route: %s", exc)
            return None

    @staticmethod
    def _lease_exit(route: Any) -> str | None:
        """The exit address of a lease route; None for SOCKS5 or no route at all."""
        if route is None or not getattr(route, "is_pool", False):
            return None
        return getattr(route, "exit", None) or None

    # FlareSolverr itself is a neighbour on the compose network; only the browser
    # it drives needs a way out, which is what this block asks for.
    def _proxy_block(self, route: Any = _CURRENT) -> dict | None:
        if route is _CURRENT:
            route = self._route()
        if route is not None and getattr(route, "is_pool", False):
            # No way round the lease: a clearance won from another address is
            # useless and may overwrite the one that works.
            port = getattr(route, "port", None)
            if not port or not config.FLARESOLVERR_LEASE_PROXY_HOST:
                raise FlareSolverrError("pool lease has no browser port yet")
            # The pool's lease port asks for no login and leaves through the
            # lease's current exit or refuses. Chrome under FlareSolverr cannot
            # log in to a proxy: it would silently go direct.
            return {"url": f"http://{config.FLARESOLVERR_LEASE_PROXY_HOST}:{port}"}
        if not config.SOCKS5_URL:
            return None
        # Chrome's --proxy-server has no socks5h scheme and fails the whole
        # connection with ERR_INTERNET_DISCONNECTED; its socks5 already resolves
        # DNS at the far end, which is exactly what socks5h means to requests.
        url = config.SOCKS5_URL
        if url.startswith("socks5h://"):
            url = "socks5://" + url[len("socks5h://") :]
        return {"url": url}

    def _post(self, payload: dict) -> dict:
        timeout = config.FLARESOLVERR_TIMEOUT_MS / 1000.0 + 30.0
        response = self._http.post(f"{self.url}/v1", json=payload, timeout=timeout)
        if response.status_code >= 400:
            # A challenge it cannot pass comes back as HTTP 500 with a JSON message.
            try:
                _raise_if_unsolved(str(response.json().get("message") or ""))
            except (ValueError, AttributeError):
                pass
        response.raise_for_status()
        body = response.json()
        if body.get("status") != "ok":
            message = body.get("message") or "FlareSolverr returned a non-ok status"
            _raise_if_unsolved(message)
            raise FlareSolverrError(message)
        return body

    def _ensure_session(self, route: Any = _CURRENT) -> str | None:
        """A reused browser session turns 'launch Chrome per solve' into 'reuse a tab'.

        The session is bound to the lease exit and proxy it was created with; when
        either has changed since (a switch raced the solve), it is replaced.
        """
        if config.FLARESOLVERR_SESSION_TTL_MINUTES <= 0:
            return None
        if route is _CURRENT:
            route = self._route()
        exit_ip = self._lease_exit(route)
        proxy = self._proxy_block(route)
        if self._session_id and self.route_fn is not None:
            if exit_ip != self._session_exit:
                log.info("the exit changed (%s -> %s); replacing the FlareSolverr session", self._session_exit, exit_ip)
                self.destroy()
            elif proxy != self._session_proxy:
                log.info("the browser's proxy changed; replacing the FlareSolverr session")
                self.destroy()
        if self._session_id:
            return self._session_id

        session_id = f"rutracker-{uuid.uuid4().hex[:8]}"
        payload: dict = {"cmd": "sessions.create", "session": session_id}
        if proxy:
            payload["proxy"] = proxy
        try:
            self._post(payload)
        except Exception as exc:  # noqa: BLE001 - sessionless solving still works
            log.warning("could not create a FlareSolverr session: %s", exc)
            return None
        self._session_id = session_id
        self._session_exit = exit_ip
        self._session_proxy = proxy
        log.info("created FlareSolverr session %s", session_id)
        return session_id

    def solve(self, url: str) -> tuple[dict[str, str], str]:
        """Return the cookies that clear the challenge, plus the UA they belong to."""
        if not self.enabled:
            raise FlareSolverrError("FlareSolverr is disabled")

        payload: dict = {
            "cmd": "request.get",
            "url": url,
            "maxTimeout": config.FLARESOLVERR_TIMEOUT_MS,
            "returnOnlyCookies": True,
        }
        route = self._route()
        session_id = self._ensure_session(route)
        if session_id:
            payload["session"] = session_id
            payload["session_ttl_minutes"] = config.FLARESOLVERR_SESSION_TTL_MINUTES
        else:
            proxy = self._proxy_block(route)
            if proxy:
                payload["proxy"] = proxy

        log.info("asking FlareSolverr to solve %s", url)
        try:
            body = self._post(payload)
        except ChallengeUnsolved:
            # Retrying would take as long again, but a wedged browser must not
            # be reused: the next solve starts with a fresh session.
            if session_id:
                self.destroy()
            raise
        except FlareSolverrError:
            if not session_id:
                raise
            # A stale session id is the usual cause; drop it and try once without.
            log.warning("retrying without the FlareSolverr session")
            self._session_id = None
            self._session_exit = None
            payload.pop("session", None)
            payload.pop("session_ttl_minutes", None)
            proxy = self._proxy_block(route)
            if proxy:
                payload["proxy"] = proxy
            body = self._post(payload)

        solution = body.get("solution") or {}
        cookies = {
            cookie["name"]: cookie["value"]
            for cookie in solution.get("cookies") or []
            if cookie.get("name")
        }
        # When the way out dies in the middle of a solve, the interstitial gives way to
        # the browser's own error page, which FlareSolverr takes for a pass.
        solved = "challenge solved" in str(body.get("message") or "").lower()
        if solved and not any(name.startswith(CLEARANCE_PREFIXES) for name in cookies):
            if session_id:
                self.destroy()
            raise ChallengeUnsolved("Cloudflare challenge reported solved, but without a clearance cookie")
        user_agent = solution.get("userAgent") or config.DEFAULT_USER_AGENT
        log.info("FlareSolverr returned %d cookie(s)", len(cookies))
        return cookies, user_agent

    def destroy(self) -> None:
        if not self._session_id:
            return
        try:
            self._post({"cmd": "sessions.destroy", "session": self._session_id})
        except Exception as exc:  # noqa: BLE001 - shutdown path, nothing to recover
            log.debug("could not destroy FlareSolverr session: %s", exc)
        self._session_id = None
        self._session_exit = None
