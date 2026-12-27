#!/usr/bin/env python3
"""The RuTracker login session - owned here rather than by Prowlarr.

Prowlarr's RuTracker indexer would happily log in itself, but then the session
lives in Prowlarr's cookie jar where nothing can help it: a Cloudflare challenge
on ``login.php`` cannot be solved, a captcha cannot be answered, and every
restart starts over.

So this module owns it instead. It logs in once with the credentials in the
proxy's environment, persists ``bb_session`` to a volume, and injects it into
every upstream request. Prowlarr's own ``login.php`` calls never reach the
tracker at all - the handler answers them with a synthetic success - which means
**the username and password configured on the Prowlarr indexer are ignored**.

Two things can invalidate the session, and both are recovered from here:
a Cloudflare interstitial (solved via FlareSolverr, which yields a
``cf_clearance`` cookie plus the User-Agent it belongs to) and an expired
``bb_session`` (detected by the absence of ``id="logged-in-username"`` on a page
that should have it).
"""

from __future__ import annotations

import json
import logging
import os
import re
import tempfile
import threading
import time
import urllib.parse
from http.cookies import SimpleCookie

from . import config
from .flaresolverr import CLEARANCE_PREFIXES, ChallengeUnsolved, FlareSolverr, FlareSolverrError, looks_like_challenge
from .lease import Route
from .upstream import Upstream, UpstreamResponse

log = logging.getLogger("session")

LOGIN_PATH = "/forum/login.php"
INDEX_PATH = "/forum/index.php"
SEARCH_PATH = "/forum/tracker.php"

# A challenge that survives this many solves is not going to clear by retrying.
MAX_LOGIN_ATTEMPTS = 3

# The marker Prowlarr's own indexer uses to decide whether it is logged in.
LOGGED_IN_MARKER = b'id="logged-in-username"'

CAPTCHA_IMG_RE = re.compile(rb'<img[^>]+src="(https://static\.rutracker\.[a-z]+/captcha/[^"]+)"', re.I)
CAP_CODE_RE = re.compile(rb'name="(cap_code_[^"]+)"', re.I)
CAP_SID_RE = re.compile(rb'name="cap_sid"[^>]*value="([^"]*)"', re.I)
ERROR_RE = re.compile(
    rb'<h4 class="warnColor1[^"]*">(.*?)</h4>|<div class="msg-main">(.*?)</div>', re.I | re.S
)
TAG_RE = re.compile(rb"<[^>]+>")


class LoginFailed(Exception):
    pass


class CaptchaRequired(Exception):
    """The tracker wants a captcha solved; a human has to finish the login."""


class RuTrackerSession:
    def __init__(self, upstream: Upstream, solver: FlareSolverr) -> None:
        self.upstream = upstream
        self.solver = solver
        self.bb_session = ""
        # The latest clearance, and the one won on each mirror: a cf_clearance
        # only counts on the host that issued it.
        self.cf_cookies: dict[str, str] = {}
        self.cf_by_mirror: dict[str, dict[str, str]] = {}
        self.user_agent = config.DEFAULT_USER_AGENT
        self.updated_at = 0.0
        self.last_error = ""
        self.pending_captcha: dict | None = None

        self._login_lock = threading.Lock()
        self._clearance_lock = threading.Lock()
        self._generation = 0
        self._clearance_generation = 0
        # Wall-clock time of the last login attempt, successful or not; 0 = none yet.
        # Persisted, so LOGIN_MIN_INTERVAL_SECONDS also holds across restarts.
        self._last_login_attempt = 0.0
        self._last_login_failure = ""
        # The mirror the current clearance was won on.
        self.clearance_mirror: str | None = None

        self._load()

    # ------------------------------------------------------------------ state
    def _load(self) -> None:
        try:
            with open(config.STATE_PATH, "r", encoding="utf-8") as handle:
                state = json.load(handle)
        except FileNotFoundError:
            return
        except Exception as exc:  # noqa: BLE001 - a bad state file just means a fresh login
            log.warning("ignoring unreadable state file: %s", exc)
            return

        self.bb_session = state.get("bb_session") or ""
        self.cf_cookies = state.get("cf_cookies") or {}
        self.cf_by_mirror = state.get("cf_by_mirror") or {}
        self.user_agent = state.get("user_agent") or config.DEFAULT_USER_AGENT
        self.updated_at = state.get("updated_at") or 0.0
        try:
            last_attempt = float(state.get("last_login_attempt") or 0.0)
        except (TypeError, ValueError):
            last_attempt = 0.0
        # An attempt "from the future" (a clock that was ahead) counts as just now.
        self._last_login_attempt = min(last_attempt, time.time()) if last_attempt > 0 else 0.0
        if self.cf_cookies:
            self.clearance_mirror = state.get("clearance_mirror") or None
            if not self.cf_by_mirror:
                # A state file from before per-mirror clearances: keep using it.
                owner = self.clearance_mirror or state.get("mirror") or self.upstream.active
                self.cf_by_mirror[owner] = dict(self.cf_cookies)
        if self.bb_session:
            age = (time.time() - self.updated_at) / 3600.0
            log.info("restored a session from %s (%.1fh old)", config.STATE_PATH, age)

    def _save(self) -> None:
        state = {
            "bb_session": self.bb_session,
            "cf_cookies": self.cf_cookies,
            "cf_by_mirror": self.cf_by_mirror,
            "user_agent": self.user_agent,
            "updated_at": self.updated_at,
            "mirror": self.upstream.active,
            "clearance_mirror": self.clearance_mirror,
            "last_login_attempt": self._last_login_attempt,
        }
        directory = os.path.dirname(config.STATE_PATH) or "."
        os.makedirs(directory, exist_ok=True)
        # Its own temporary file per call: saves run concurrently. mkstemp creates it 0600.
        descriptor, tmp = tempfile.mkstemp(prefix="session.", suffix=".tmp", dir=directory)
        try:
            with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
                json.dump(state, handle)
            os.replace(tmp, config.STATE_PATH)
        except BaseException:
            os.unlink(tmp)
            raise

    # ------------------------------------------------------------------ cookies
    def cookies(self, mirror: str | None = None) -> dict[str, str]:
        """Cookies for ``mirror``: its own clearance, or the latest one if it has none."""
        jar = dict(self.cf_by_mirror.get(mirror or self.upstream.active) or self.cf_cookies)
        if self.bb_session:
            jar["bb_session"] = self.bb_session
        return jar

    def headers(self, extra: dict[str, str] | None = None) -> dict[str, str]:
        base = {
            "User-Agent": self.user_agent,
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Language": "ru-RU,ru;q=0.9,en;q=0.8",
            "Accept-Encoding": "gzip, deflate",
        }
        if extra:
            base.update(extra)
        return base

    @property
    def generation(self) -> int:
        return self._generation

    @property
    def clearance_generation(self) -> int:
        return self._clearance_generation

    # ------------------------------------------------------------------ challenge
    def refresh_clearance(
        self,
        seen_generation: int | None = None,
        path: str | None = None,
        stubborn: bool = False,
        mirror: str | None = None,
        demote: bool = False,
        seen_demotions: int | None = None,
    ) -> str | None:
        """Solve the interstitial once, however many callers noticed it at the same time.

        The clearance is scoped to the Cloudflare rule that issued the challenge,
        so it has to be won on the path that was actually blocked: a clearance
        earned on index.php is rejected by login.php, which is protected harder.
        Solving an unchallenged page yields "Challenge not detected" and a cookie
        that clears nothing.

        ``stubborn`` means the clearance just won did not help. Then the browser
        session is thrown away (its Chrome may pass on an old cookie of its own
        and never be challenged, so it never earns a new one) and so are the
        upstream connections, before solving again from scratch.

        ``mirror`` is the one that served the challenge (the active one by
        default); ``clearance_mirror`` remembers where the current clearance was
        won. With ``demote``, a challenge FlareSolverr cannot pass takes that
        mirror out of rotation so the caller can retry on the next one; a caller
        that queued behind such a switch (``seen_demotions`` is stale) gets None
        straight away instead of waiting out another solve.

        Returns the mirror the current clearance belongs to, or None on failure.
        """
        with self._clearance_lock:
            if seen_generation is not None and seen_generation != self._clearance_generation:
                return self.clearance_mirror or mirror or self.upstream.active
            if (
                demote
                and seen_demotions is not None
                and seen_demotions != self.upstream.demotions
                and mirror is not None
                and mirror != self.upstream.active
            ):
                return None
            if stubborn:
                log.warning("the fresh clearance did not help; resetting the browser session and connections")
                self.solver.destroy()
                self.upstream.reset_connections()
            # A browser pointed at dl.php downloads a torrent instead of rendering.
            if not path or path.startswith("/forum/dl.php"):
                path = INDEX_PATH
            mirror = mirror or self.upstream.active
            # Read before the solve: a failure counts against the route it started on.
            route = self.upstream.router.current()
            try:
                cookies, user_agent = self.solver.solve(mirror + path)
            except (FlareSolverrError, Exception) as exc:  # noqa: BLE001 - surfaced to the caller
                self.last_error = f"FlareSolverr: {exc}"
                log.error("could not solve the challenge on %s: %s", mirror, exc)
                if demote and isinstance(exc, ChallengeUnsolved):
                    self.upstream.challenge_failed(mirror, route, exc.blames_exit)
                return None

            # Without a clearance the page may not have been challenged at all, which proves nothing.
            won = any(name.startswith(CLEARANCE_PREFIXES) for name in cookies)
            self.upstream.challenge_passed(route if won else None)
            # bb_session may come back too if the browser was already logged in.
            self.cf_cookies = {name: value for name, value in cookies.items() if name != "bb_session"}
            self.cf_by_mirror[mirror] = dict(self.cf_cookies)
            if cookies.get("bb_session"):
                self.bb_session = cookies["bb_session"]
            self.user_agent = user_agent
            self.updated_at = time.time()
            self.clearance_mirror = mirror
            self._clearance_generation += 1
            self._save()
            return mirror

    def forget_clearance(self) -> None:
        """Drop every clearance: they only count from the address that won them.

        Called when the way out changes (another lease exit, or lease <-> SOCKS5).
        The login (``bb_session``) and the User-Agent stay - logging in again from
        the new address would only show the account to the tracker once more.
        """
        with self._clearance_lock:
            if not self.cf_cookies and not self.cf_by_mirror and self.clearance_mirror is None:
                return
            self.cf_cookies = {}
            self.cf_by_mirror = {}
            self.clearance_mirror = None
            self._save()
        log.info("the exit changed; dropped the Cloudflare clearance")

    @property
    def solving(self) -> bool:
        """Whether a challenge is being solved for real traffic right now."""
        return self._clearance_lock.locked()

    def prepare_clearance(self, route: Route) -> None:
        """Win the clearance of a new exit before a search needs it.

        Only on an exit that passed before: on any other a failure would give it
        up and take the next, burning the day's changes with nobody searching.
        """
        router = self.upstream.router
        if not self.solver.enabled or not route.is_pool or not router.is_proven(route.exit):
            return
        generation = self._clearance_generation
        for _ in config.MIRRORS:
            if route is not router.current():
                return
            if self.refresh_clearance(generation, SEARCH_PATH, demote=True):
                return

    # ------------------------------------------------------------------ login
    def ensure(self) -> None:
        if self.bb_session:
            return
        if not config.USERNAME or not config.PASSWORD:
            log.warning("no RUTRACKER_USERNAME/RUTRACKER_PASSWORD set; browsing anonymously")
            return
        self.relogin()

    def relogin(self, seen_generation: int | None = None, captcha_code: str | None = None) -> None:
        """Log in once, however many concurrent searches noticed the session was gone.

        One Prowlarr search fans out into several ``f=`` chunk requests, so without
        this the first expiry would start a login per chunk.

        Every attempt, whatever its outcome, moves the generation on, so callers that
        queued behind a failed one do not repeat it; and two attempts are at least
        LOGIN_MIN_INTERVAL_SECONDS apart - a burst of logins, failed ones above all,
        is what gets an account noticed. The answer to a pending captcha is the
        owner's own attempt and is not limited; a code sent when none is pending is.
        """
        with self._login_lock:
            if seen_generation is not None and seen_generation != self._generation:
                return
            answering = bool(captcha_code and self.pending_captcha)
            if not answering and self._last_login_attempt:
                now = time.time()
                if self._last_login_attempt > now:
                    self._last_login_attempt = now  # the clock went back
                since = now - self._last_login_attempt
                wait = config.LOGIN_MIN_INTERVAL_SECONDS - since
                if wait > 0:
                    if self.pending_captcha:
                        # Still waiting for the owner; keep pointing at the captcha.
                        raise CaptchaRequired(
                            "RuTracker is asking for a captcha; open /captcha and POST the code to /login"
                        )
                    self.last_error = (
                        f"login held back: the last attempt was {since:.0f}s ago, "
                        f"the next one is allowed in {wait:.0f}s (LOGIN_MIN_INTERVAL_SECONDS)"
                    )
                    if self._last_login_failure:
                        self.last_error += f"; it failed with: {self._last_login_failure}"
                    log.warning("%s", self.last_error)
                    raise LoginFailed(self.last_error)
            self._last_login_attempt = time.time()
            try:
                # Before the attempt: a crash halfway through it still counts.
                self._save()
            except OSError as exc:
                log.warning("could not record the login attempt: %s", exc)
            try:
                self._login(captcha_code)
            except Exception as exc:
                self._last_login_failure = str(exc) or type(exc).__name__
                raise
            else:
                self._last_login_failure = ""
            finally:
                self._generation += 1

    def _login(self, captcha_code: str | None = None, attempt: int = 1) -> None:
        if not config.USERNAME or not config.PASSWORD:
            raise LoginFailed("no credentials configured")

        log.info("logging in as %s", config.USERNAME)
        form = self._login_form()

        fields = {
            "login_username": config.USERNAME,
            "login_password": config.PASSWORD,
            "login": "Login",
        }
        if not form.get("cap_sid"):
            # No longer asked for: nothing is waiting for an answer.
            self.pending_captcha = None
        else:
            if not captcha_code:
                self.pending_captcha = form
                raise CaptchaRequired(
                    "RuTracker is asking for a captcha; open /captcha and POST the code to /login"
                )
            fields["cap_sid"] = form["cap_sid"]
            fields[form["cap_code_field"]] = captcha_code

        body = urllib.parse.urlencode(fields, encoding="windows-1251", errors="replace").encode("ascii")
        response = self.upstream.request(
            "POST",
            LOGIN_PATH,
            headers=self.headers(
                {
                    "Content-Type": "application/x-www-form-urlencoded",
                    "Referer": self.upstream.active + LOGIN_PATH,
                    "Origin": self.upstream.active,
                }
            ),
            body=body,
            cookies=self.cookies,
        )
        self._absorb_cookies(response)

        if looks_like_challenge(response.status, response.headers, response.content):
            if attempt >= MAX_LOGIN_ATTEMPTS:
                self.last_error = "login.php keeps returning a challenge"
                raise LoginFailed(self.last_error)
            # Demoting lets the next request log in on another mirror.
            if not self.refresh_clearance(path=LOGIN_PATH, mirror=response.mirror, demote=True):
                raise LoginFailed("a challenge blocks login.php and it could not be solved")
            return self._login(captcha_code, attempt + 1)

        # A successful login answers 302; only the follow-up page carries the marker.
        if LOGGED_IN_MARKER not in response.content:
            probe = self.upstream.request(
                "GET", INDEX_PATH, headers=self.headers(), cookies=self.cookies
            )
            self._absorb_cookies(probe)
            if LOGGED_IN_MARKER not in probe.content:
                message = _error_message(response.content) or _error_message(probe.content)
                self.last_error = message or "login rejected"
                raise LoginFailed(self.last_error)

        if not self.bb_session:
            raise LoginFailed("login looked successful but no bb_session cookie was issued")

        self.pending_captcha = None
        self.last_error = ""
        self.updated_at = time.time()
        self._save()
        log.info("logged in; bb_session stored")

    def _login_form(self) -> dict:
        """GET the login page, clear any challenge, and read the captcha fields if present."""
        response = self.upstream.request("GET", LOGIN_PATH, headers=self.headers(), cookies=self.cookies)
        self._absorb_cookies(response)

        if looks_like_challenge(response.status, response.headers, response.content):
            if not self.refresh_clearance(path=LOGIN_PATH, mirror=response.mirror, demote=True):
                raise LoginFailed("a challenge blocks login.php and it could not be solved")
            response = self.upstream.request(
                "GET", LOGIN_PATH, headers=self.headers(), cookies=self.cookies
            )
            self._absorb_cookies(response)

        image = CAPTCHA_IMG_RE.search(response.content)
        if not image:
            return {}

        code_field = CAP_CODE_RE.search(response.content)
        sid = CAP_SID_RE.search(response.content)
        if not code_field or not sid:
            log.warning("a captcha image is present but its fields could not be read")
            return {}

        form = {
            "image_url": image.group(1).decode("ascii", "replace"),
            "cap_code_field": code_field.group(1).decode("ascii", "replace"),
            "cap_sid": sid.group(1).decode("ascii", "replace"),
        }
        log.error("RuTracker is asking for a login captcha: %s", form["image_url"])
        return form

    def captcha_image(self) -> tuple[bytes, str]:
        if not self.pending_captcha:
            raise CaptchaRequired("no captcha is pending")
        response = self.upstream.fetch(
            self.pending_captcha["image_url"],
            headers=self.headers({"Referer": self.upstream.active + LOGIN_PATH}),
            cookies=self.cookies(),
        )
        return response.content, response.header("Content-Type") or "image/jpeg"

    # ------------------------------------------------------------------ helpers
    def _absorb_cookies(self, response: UpstreamResponse) -> None:
        for name, value in response.headers:
            if name.lower() != "set-cookie":
                continue
            jar = SimpleCookie()
            try:
                jar.load(value)
            except Exception:  # noqa: BLE001 - a malformed cookie is not fatal
                continue
            for key, morsel in jar.items():
                if key == "bb_session" and morsel.value:
                    self.bb_session = morsel.value
                elif key.startswith("cf_") or key.startswith("__ddg"):
                    self.cf_cookies[key] = morsel.value
                    if response.mirror in self.upstream.mirrors:
                        self.cf_by_mirror.setdefault(response.mirror, {})[key] = morsel.value

    def status(self) -> dict:
        return {
            "logged_in": bool(self.bb_session),
            "session_age_seconds": int(time.time() - self.updated_at) if self.updated_at else None,
            "user_agent": self.user_agent,
            "clearance_cookies": sorted(self.cf_cookies),
            "captcha_pending": bool(self.pending_captcha),
            "last_error": self.last_error,
        }


def _error_message(body: bytes) -> str:
    match = ERROR_RE.search(body)
    if not match:
        return ""
    raw = match.group(1) or match.group(2) or b""
    return TAG_RE.sub(b" ", raw).decode("windows-1251", "replace").strip()
