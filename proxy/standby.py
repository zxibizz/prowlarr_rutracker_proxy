#!/usr/bin/env python3
"""Finds a spare exit that gets past Cloudflare before one is needed.

The pool can tell whether an exit connects, not whether Cloudflare lets it
through, and each try takes FlareSolverr a minute or more. So the search runs
in the background on a lease of its own: solve the challenge of the search page
through a candidate, fetch the page with the clearance won, and tell the router
either way. The account takes no part: no login, no ``bb_session``.

Once found, the spare stays leased, so the pool's own probes notice when it
goes away, and it is put to the test again every STANDBY_RECHECK_SECONDS.
"""

from __future__ import annotations

import logging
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
# After this many candidates in a row without luck the search slows down.
PATIENCE = 24
# Still within LEASE_TTL by default: an expired lease forgets which exits were turned down.
SLOW_FACTOR = 5
# A spare the pool could not give is not asked for by name again sooner.
ASK_SECONDS = 1800.0
# The pool makes one selection a minute per lease: the least wait to pass over an exit.
SKIP_SECONDS = 65.0
# After this many in a row there is nobody else to try: each selection costs the pool a round of probes.
MAX_SKIPS = 10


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
        self._misses = 0
        self._skips = 0
        self._tried = 0
        self._asked: dict[str, float] = {}
        self._result = ""

    def start(self) -> None:
        if self.enabled:
            threading.Thread(target=self._loop, name="standby", daemon=True).start()

    def status(self) -> dict:
        return {
            "enabled": self.enabled,
            "exit": self._ready,
            "passed_at": int(self._passed_at) or None,
            "tried": self._tried,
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
                self._result = f"no other candidate: {reply.get('reason') or reply['state']}"
                self._skips += 1
                return min(SKIP_SECONDS, self._pause()) if self._skips <= MAX_SKIPS else self._pause()
        if exit == self._ready and self._clock() - self._passed_at < config.STANDBY_RECHECK_SECONDS:
            return config.LEASE_CHECK_SECONDS
        return self._try(exit, reply.get("port"))

    def _hold(self) -> dict:
        """PUT the lease, on the proven spare if there is one."""
        spare = self.router.spare()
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
        return exit == self.router.current().exit or self.router.is_blocked(exit)

    def _pause(self) -> float:
        return config.STANDBY_INTERVAL_SECONDS * (SLOW_FACTOR if self._misses >= PATIENCE else 1)

    def _try(self, exit: str, port: object) -> float:
        route = Route.lease(exit, self.name)
        route.port = port if type(port) is int and 0 < port < 65536 else None
        self.route = route
        self._tried += 1
        self._skips = 0
        log.info("trying %s against Cloudflare", exit)
        passed, why = self._check(route)
        view = self.router._call("GET", "", name=self.name)
        if view["state"] != "active" or view["exit"] != exit:
            self._ready = None
            self._result = f"{exit}: the lease moved during the check"
            return self._pause()
        if passed:
            self._ready, self._passed_at = exit, self._clock()
            self._misses = 0
            self._result = f"{exit}: passed"
            log.info("%s passes Cloudflare; keeping it as the spare", exit)
            self.router.prove(exit)
            return config.LEASE_CHECK_SECONDS
        self._ready = None
        self._misses += 1
        self._result = f"{exit}: {why}"[:200]
        log.info("%s will not do: %s", exit, why)
        if passed is False:
            self.router.block(exit)
        else:
            self._next()
        return self._pause()

    def _check(self, route: Route) -> tuple[bool | None, str]:
        """Whether any mirror lets ``route`` through; None when that could not be told.

        Real traffic gives an exit up only when every mirror's challenge fails, so
        the search turns one down on the same terms.
        """
        verdict, why = False, ""
        for mirror in config.MIRRORS:
            try:
                if self._passes(route, mirror):
                    return True, ""
                why = "still challenged with the clearance"
            except ChallengeUnsolved as exc:
                why = str(exc)
                if not exc.blames_exit:
                    verdict = None
            except FlareSolverrError as exc:
                verdict, why = None, str(exc)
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
