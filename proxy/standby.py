#!/usr/bin/env python3
"""Finds a spare exit that gets past Cloudflare before one is needed.

The pool can tell whether an exit connects, not whether Cloudflare lets it
through, and each try takes FlareSolverr a minute or more. So the search runs
in the background on a lease of its own: solve the challenge of the search page
through a candidate and fetch the page with the clearance won. Candidates turned
down are remembered across restarts, so the search goes on instead of starting
over. The account takes no part: no login, no ``bb_session``.

Once found, the spare stays leased, so the pool's own probes notice when it
goes away, and it is put to the test again every STANDBY_RECHECK_SECONDS.
"""

from __future__ import annotations

import ipaddress
import json
import logging
import os
import tempfile
import threading
import time
from typing import Callable

import requests

from . import config
from .flaresolverr import ChallengeUnsolved, FlareSolverr, FlareSolverrError, looks_like_challenge
from .lease import ApiError, Route, Router

log = logging.getLogger("standby")

PATH = "/forum/tracker.php"
# How long to stand aside while a challenge is solved for real traffic.
BUSY_SECONDS = 60.0
# How long a candidate is passed over: Cloudflare held it back, or it could not be told.
REJECT_SECONDS = 3 * 86400.0
UNSURE_SECONDS = 6 * 3600.0
# Its neighbours (the same /24, or /48 of IPv6) likely share its fate and are passed over for this long.
NEIGHBOUR_SECONDS = 86400.0
# This many refusals in a row to move the lease mean the same as nobody new.
MAX_REFUSALS = 3
# The wait once the pool has nobody new. Within LEASE_TTL by default: an expired
# lease forgets which exits were turned down.
ROUND_SECONDS = 1500.0
# A spare the pool could not give is not asked for by name again sooner.
ASK_SECONDS = 1800.0
# The pool makes one selection a minute per lease: the least wait to pass over an exit.
SKIP_SECONDS = 65.0


class Standby:
    def __init__(
        self,
        router: Router,
        busy: Callable[[], bool] = lambda: False,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self.router = router
        self.busy = busy
        self.name = config.LEASE_NAME + "-standby"
        self.route: Route | None = None
        self.solver = FlareSolverr(route_fn=lambda: self.route)
        self.enabled = bool(
            config.STANDBY_ENABLED
            and router.enabled
            and self.solver.enabled
            and config.FLARESOLVERR_LEASE_PROXY_HOST
        )
        self._clock = clock
        # The spare: its address and when it last passed.
        self._ready: str | None = None
        self._passed_at = 0.0
        # Saved: exits turned down -> (when, whether Cloudflare was to blame).
        self._rejected: dict[str, tuple[float, bool]] = {}
        # Exits passed over since the last try; one seen twice ends the round.
        self._skipped: set[str] = set()
        self._refusals = 0
        self._tried = 0
        self._asked: dict[str, float] = {}
        self._result = ""
        if self.enabled:
            self._load()

    def start(self) -> None:
        if self.enabled:
            threading.Thread(target=self._loop, name="standby", daemon=True).start()

    def status(self) -> dict:
        return {
            "enabled": self.enabled,
            "exit": self._ready,
            "passed_at": int(self._passed_at) or None,
            "tried": self._tried,
            "rejected": sum(self._turned_down(exit) for exit in list(self._rejected)),
            "last_result": self._result,
        }

    def _loop(self) -> None:
        while True:
            try:
                pause = self.step()
            except ApiError as exc:
                self._result = f"pool: {exc}"
                pause = config.LEASE_CHECK_SECONDS
            except Exception as exc:  # noqa: BLE001 - the loop must survive
                self._result = f"error: {type(exc).__name__}"
                log.error("standby search failed: %s", type(exc).__name__)
                pause = config.LEASE_CHECK_SECONDS
            time.sleep(max(1.0, pause))

    # ------------------------------------------------------------------ one round
    def step(self) -> float:
        """Renew the spare or try one candidate; returns the seconds to wait."""
        if self.busy():
            return BUSY_SECONDS
        reply = self._hold()
        exit = reply["exit"] if reply["state"] == "active" else None
        if exit != self._ready:
            self._ready = None
        if exit is None:
            self._result = f"no candidate: {reply.get('reason') or reply['state']}"
            return self._pause()
        if self._unwanted(exit):
            self._ready = None
            reply = self._next()
            exit = reply["exit"] if reply["state"] == "active" else None
            if exit is None or self._unwanted(exit):
                return self._pass_over(exit, str(reply.get("reason") or reply["state"]))
        if exit == self._ready and self._clock() - self._passed_at < config.STANDBY_RECHECK_SECONDS:
            return config.LEASE_CHECK_SECONDS
        return self._try(exit, reply.get("port"))

    def _hold(self) -> dict:
        """PUT the lease, on the proven spare if there is one."""
        spare = self.router.spare()
        if spare is not None and self._unwanted(spare):
            spare = None  # it could not be told a moment ago; do not go back to it yet
        reply = self._put(spare)
        held = reply["exit"] if reply["state"] == "active" else None
        if spare is None or held is None or held == spare or held == self._ready:
            return reply
        if self._clock() - self._asked.get(spare, float("-inf")) < ASK_SECONDS:
            return reply
        self._asked[spare] = self._clock()
        if not self.router.can_have(spare, self.name + "-check"):
            return reply
        # The pool keeps the exit of a live lease whatever is preferred.
        self.router._call("DELETE", "", name=self.name)
        return self._put(spare)

    def _put(self, prefer: str | None) -> dict:
        body = self.router.lease_body(prefer or "")
        # The account never leaves through this lease, so its exits may change freely.
        body.update(min_switch_seconds=0, max_switches_per_day=1000)
        return self.router._call("PUT", "", body, name=self.name)

    def _next(self) -> dict:
        return self.router._call("POST", "/slow", name=self.name)

    def _unwanted(self, exit: str) -> bool:
        if exit == self.router.current().exit or self.router.is_blocked(exit):
            return True
        if self.router.is_remembered(exit):
            # Retested on the router's terms, but not over and over while it cannot be told.
            return self._clock() - self._rejected.get(exit, (float("-inf"), False))[0] < ASK_SECONDS
        return self._is_rejected(exit)

    def _turned_down(self, exit: str) -> bool:
        at, blamed = self._rejected.get(exit, (float("-inf"), False))
        return self._clock() - at < (REJECT_SECONDS if blamed else UNSURE_SECONDS)

    def _is_rejected(self, exit: str) -> bool:
        if self._turned_down(exit):
            return True
        now = self._clock()
        network = _network(exit)
        return any(
            blamed and now - at < NEIGHBOUR_SECONDS and _network(other) == network
            for other, (at, blamed) in self._rejected.items()
        )

    def _pass_over(self, exit: str | None, reason: str) -> float:
        """Nothing to try this time; returns how long until the pool may have another one."""
        self._result = f"no new candidate: {reason}"
        if "rate limited" in reason or "probe budget" in reason:
            return SKIP_SECONDS  # nobody was offered
        if reason.startswith("not switched"):
            # None of the few it probed answered; the next ones may.
            self._refusals += 1
            if self._refusals < MAX_REFUSALS:
                return config.LEASE_CHECK_SECONDS
        elif exit is not None and exit not in self._skipped:
            self._skipped.add(exit)
            self._refusals = 0
            return SKIP_SECONDS
        log.info("no new candidates in the pool (%d turned down); looking again later", len(self._rejected))
        self._skipped.clear()
        self._refusals = 0
        return ROUND_SECONDS

    def _reject(self, exit: str, blamed: bool) -> None:
        now = self._clock()
        self._rejected[exit] = (now, blamed)
        self._rejected = {name: item for name, item in self._rejected.items() if now - item[0] < REJECT_SECONDS}
        self._save()

    def _pause(self) -> float:
        return config.STANDBY_INTERVAL_SECONDS

    def _try(self, exit: str, port: object) -> float:
        route = Route.lease(exit, self.name)
        route.port = port if type(port) is int and 0 < port < 65536 else None
        if route.port is None:
            self._ready = None
            self._result = "the pool gave no lease port"
            return config.LEASE_CHECK_SECONDS
        self.route = route
        self._tried += 1
        self._skipped.clear()
        self._refusals = 0
        log.info("trying %s against Cloudflare", exit)
        known = self.router.is_remembered(exit)
        passed, why = self._check(route, thorough=known)
        view = self.router._call("GET", "", name=self.name)
        if view["state"] != "active" or view["exit"] != exit:
            self._ready = None
            self._result = f"{exit}: the lease moved during the check"
            return self._pause()
        if passed:
            self._ready, self._passed_at = exit, self._clock()
            self._result = f"{exit}: passed"
            if self._rejected.pop(exit, None):
                self._save()
            log.info("%s passes Cloudflare; keeping it as the spare", exit)
            self.router.prove(exit)
            return config.LEASE_CHECK_SECONDS
        self._ready = None
        self._result = f"{exit}: {why}"[:200]
        log.info("%s will not do: %s", exit, why)
        if known and passed is False:
            self.router.block(exit)
        else:
            self._reject(exit, passed is False)
        return self._pause()

    def _check(self, route: Route, thorough: bool = True) -> tuple[bool | None, str]:
        """Whether a mirror lets ``route`` through; None when that could not be told.

        ``thorough`` turns an exit down on the terms real traffic does: only when
        every mirror's challenge fails. A mere candidate gets one failed
        challenge, on the mirror in use; the time is better spent on the next one.
        """
        verdict, why = False, ""
        active = self.router.mirror_fn()
        for mirror in sorted(config.MIRRORS, key=lambda name: name != active):
            try:
                if self._passes(route, mirror):
                    return True, ""
                why = "still challenged with the clearance"
                if not thorough:
                    return False, why
            except ChallengeUnsolved as exc:
                why = str(exc)
                if not exc.blames_exit:
                    verdict = None
                elif not thorough:
                    return False, why
            except FlareSolverrError as exc:
                verdict, why = None, str(exc)
            except requests.ConnectionError:
                raise  # FlareSolverr is down: no candidate's fault
            except requests.RequestException as exc:
                verdict, why = None, f"FlareSolverr: {type(exc).__name__}"
            finally:
                self.solver.destroy()
        return verdict, why

    def _passes(self, route: Route, mirror: str) -> bool:
        """Solve through ``route`` and see whether the clearance works for plain requests too."""
        url = mirror + PATH
        cookies, user_agent = self.solver.solve(url)
        cookies = {name: value for name, value in cookies.items() if name != "bb_session"}
        with requests.Session() as http:
            http.trust_env = False
            try:
                response = http.get(
                    url,
                    headers={"User-Agent": user_agent, "Accept-Encoding": "gzip, deflate"},
                    cookies=cookies,
                    proxies={"http": route.proxy_url, "https": route.proxy_url},
                    timeout=config.HTTP_TIMEOUT,
                    allow_redirects=False,
                )
            except requests.RequestException as exc:
                # The text of the exception may hold the proxy URL.
                raise FlareSolverrError(f"the page did not load: {type(exc).__name__}") from None
        if response.status_code >= 500 and not looks_like_challenge(
            response.status_code, list(response.headers.items()), response.content
        ):
            raise FlareSolverrError(f"the tracker answered HTTP {response.status_code}")
        # An anonymous search is sent on to the login page; Cloudflare has let it through by then.
        return response.status_code < 400 and not looks_like_challenge(
            response.status_code, list(response.headers.items()), response.content
        )

    # ------------------------------------------------------------------ persistence
    def _load(self) -> None:
        try:
            with open(config.STANDBY_STATE_PATH, "r", encoding="utf-8") as handle:
                saved = json.load(handle)["rejected"]
            # A time "from the future" (a clock that was ahead) counts as just now.
            self._rejected = {
                str(ipaddress.ip_address(name)): (min(float(at), self._clock()), bool(blamed))
                for name, (at, blamed) in saved.items()
            }
        except FileNotFoundError:
            return
        except Exception as exc:  # noqa: BLE001 - a bad file just means a fresh start
            log.warning("ignoring unreadable standby file: %s", type(exc).__name__)

    def _save(self) -> None:
        directory = os.path.dirname(config.STANDBY_STATE_PATH) or "."
        try:
            os.makedirs(directory, exist_ok=True)
            handle, tmp = tempfile.mkstemp(prefix="standby.", suffix=".tmp", dir=directory)
            try:
                with os.fdopen(handle, "w", encoding="utf-8") as out:
                    json.dump({"rejected": self._rejected}, out)
                os.replace(tmp, config.STANDBY_STATE_PATH)
            except BaseException:
                os.unlink(tmp)
                raise
        except OSError as exc:
            log.warning("could not save the standby state: %s", exc)


def _network(exit: str) -> object:
    address = ipaddress.ip_address(exit)
    return ipaddress.ip_network((address, 24 if address.version == 4 else 48), strict=False)
