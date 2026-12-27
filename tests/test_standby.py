"""Exits that passed Cloudflare are remembered, returned to, and looked for ahead of time."""

from __future__ import annotations

import json
import os
import unittest
from types import SimpleNamespace
from unittest import mock

from proxy import config
import requests

from proxy.flaresolverr import ChallengeUnsolved, FlareSolverrError
from proxy.lease import ApiError, Router
from proxy.session import RuTrackerSession
from proxy.standby import REJECT_SECONDS, ROUND_SECONDS, SKIP_SECONDS, Standby
from proxy.upstream import Upstream
from test_lease import _Configured, lease

# Each in a network of its own.
A, B, C = "203.0.113.1", "203.0.114.2", "203.0.115.3"
D = "203.0.116.4"
MAIN, SPARE = "rutracker", "rutracker-standby"


class Pool:
    """The pool's rules that matter here: a PUT keeps a live exit, /slow bans it within the lease."""

    def __init__(self, *exits: str) -> None:
        self.exits = list(exits)
        self.leases: dict[str, dict] = {}
        self.calls: list[tuple[str, str, str]] = []

    def __call__(self, method: str, suffix: str, body: dict | None = None, name: str | None = None) -> dict:
        name = name or MAIN
        self.calls.append((name, method + suffix, (body or {}).get("prefer_egress", "")))
        if method == "DELETE":
            self.leases.pop(name, None)
            return {"state": "deleted"}
        held = self.leases.get(name)
        if method == "PUT":
            if held is None:
                held = self.leases[name] = {"exit": None, "slow": []}
            if held["exit"] not in self.exits:
                self.pick(held, body["prefer_egress"])
        elif held is None:
            raise ApiError("HTTP 404")
        elif suffix == "/slow":
            held["slow"].append(held["exit"])
            self.pick(held, "")
        return lease(held["exit"], "active" if held["exit"] else "unavailable")

    def pick(self, held: dict, prefer: str) -> None:
        free = [exit for exit in self.exits if exit not in held["slow"]] or self.exits
        held["exit"] = prefer if prefer in free else next(iter(free), None)

    def of(self, name: str) -> list[tuple[str, str]]:
        return [(call, prefer) for lease_name, call, prefer in self.calls if lease_name == name]


class _Pooled(_Configured):
    overrides = {"LEASE_MAX_SWITCHES_PER_DAY": 100}

    def setUp(self) -> None:
        super().setUp()
        self.override(
            STANDBY_STATE_PATH=os.path.join(os.path.dirname(config.LEASE_STATE_PATH), "standby.json"),
            MIRRORS=["https://rutracker.org", "https://rutracker.net"],
        )

    def pooled(self, *exits: str) -> Router:
        self.pool = Pool(*exits)
        router = self.router()
        router._call = self.pool
        router.start()
        return router


class ProvenTest(_Pooled):
    def test_a_proven_exit_survives_a_restart(self) -> None:
        router = self.pooled(A)
        router.note_proven(router.current())
        self.assertEqual(self.saved()["proven"], {A: self.now})
        again = self.router()
        self.assertTrue(again.is_proven(A))
        self.now += 15 * 86400
        self.assertFalse(again.is_proven(A))

    def test_a_file_without_proven_exits_or_without_an_exit_is_read(self) -> None:
        for state, exit, proven in (
            ({"exit": A, "switches": [5.0]}, A, {}),
            ({"exit": None, "switches": [], "proven": {B: 7.0}}, None, {B: 7.0}),
        ):
            with open(config.LEASE_STATE_PATH, "w", encoding="utf-8") as handle:
                json.dump(state, handle)
            router = self.router()
            self.assertEqual((router._exit, router._proven), (exit, proven))

    def test_a_route_no_longer_in_use_proves_nothing(self) -> None:
        router = self.pooled(A)
        router.note_proven(router.vpn)
        old = router.current()
        self.pool.exits = [B]
        router.refresh()
        router.note_proven(old)
        self.assertEqual(router._proven, {})

    def test_a_lost_proven_exit_is_returned_to(self) -> None:
        router = self.pooled(A, B)
        router.note_proven(router.current())
        self.pool.exits = [B]
        router.refresh()
        self.assertEqual(router.current().exit, B)
        # Asked for in vain, so not again until RETURN_SECONDS are over.
        self.pool.exits = [B, A]
        router.refresh()
        self.assertEqual(router.current().exit, B)
        self.now += 1801
        router.refresh()
        self.assertEqual(router.current().exit, A)
        self.assertEqual(self.pool.of(MAIN)[-2:], [("DELETE", ""), ("PUT", A)])

    def test_a_failing_exit_gives_way_to_a_proven_one_at_once(self) -> None:
        router = self.pooled(A, B, C)
        router.prove(C)
        self.assertEqual(router.current().exit, C)
        router.prove(B)
        self.assertEqual(router.current().exit, C)
        router._last_forced = self.now  # the pause between forced calls does not apply
        self.assertTrue(router.note_blocked(router.current(), "challenge"))
        self.assertEqual(router.current().exit, B)
        self.assertNotIn(("POST/slow", ""), self.pool.of(MAIN))

    def test_a_proven_exit_that_failed_is_taken_back_once_it_passes_again(self) -> None:
        router = self.pooled(A, B)
        router.note_proven(router.current())
        router.note_blocked(router.current(), "challenge")
        self.assertEqual(router.current().exit, B)
        self.assertIsNone(router.spare())
        self.now += config.LEASE_CHECK_SECONDS + 1
        router.refresh()
        self.assertEqual((router.current().exit, router.spare()), (B, A))
        self.assertFalse(self.router().is_proven(A))  # not after a restart either
        router.prove(A)
        self.assertEqual(router.current().exit, A)
        self.assertTrue(self.router().is_proven(A))

    def test_without_the_search_it_is_taken_back_after_the_block(self) -> None:
        self.override(STANDBY_ENABLED=False)
        router = self.pooled(A, B)
        router.note_proven(router.current())
        router.note_blocked(router.current(), "challenge")
        self.now += config.LEASE_CHECK_SECONDS + 1
        router.refresh()
        self.assertEqual(router.current().exit, A)

    def test_a_working_exit_is_not_dropped_for_one_the_pool_lacks(self) -> None:
        router = self.pooled(B, C)
        router.refresh()
        self.pool.exits = [C, B]
        router.prove(A)
        self.assertEqual(router.current().exit, B)
        self.assertNotIn(("DELETE", ""), self.pool.of(MAIN))

    def test_a_failure_with_no_proven_exit_at_hand_is_reported_as_before(self) -> None:
        router = self.pooled(B, C)
        router.prove(A)
        self.now += 1801
        router.note_blocked(router.current(), "challenge")
        self.assertEqual(router.current().exit, C)
        self.assertIn(("POST/slow", ""), self.pool.of(MAIN))

    def test_refusals_during_a_move_do_not_count(self) -> None:
        router = self.pooled(B, A)
        inner = self.pool

        def call(method, suffix, body=None, name=None):
            reply = inner(method, suffix, body, name)
            if method == "DELETE" and name is None:
                for _ in range(config.ROUTE_FAIL_STREAK):
                    self.assertFalse(router.note(router._current, failed=True))
            return reply

        router._call = call
        router.prove(A)
        self.assertEqual(router.current().exit, A)
        self.assertFalse(router.is_blocked(B))

    def test_past_the_limit_the_last_exit_is_asked_for(self) -> None:
        self.override(LEASE_MAX_SWITCHES_PER_DAY=0)
        router = self.pooled(B, A)
        router.prove(A)
        self.pool.leases.clear()
        router.refresh()
        self.assertEqual(router.current().exit, B)

    def test_an_unproven_exit_is_still_blocked_for_an_hour(self) -> None:
        router = self.pooled(A, B)
        router.note_blocked(router.current(), "challenge")
        self.now += 3599
        self.assertTrue(router.is_blocked(A))

    def test_a_proven_exit_is_not_given_up_for_being_slow(self) -> None:
        router = self.pooled(A, B)
        router.note_proven(router.current())
        for _ in range(config.ROUTE_SLOW_STREAK + 1):
            router.note(router.current(), elapsed=99.0)
        self.assertEqual(router.current().exit, A)

    def test_the_daily_limit_holds_for_returns_too(self) -> None:
        self.override(LEASE_MAX_SWITCHES_PER_DAY=0)
        router = self.pooled(A, B)
        router.prove(B)
        self.assertEqual(router.current().exit, A)
        self.assertNotIn(("DELETE", ""), self.pool.of(MAIN))

    def test_status_lists_proven_exits(self) -> None:
        router = self.pooled(A)
        router.note_proven(router.current())
        self.assertEqual(router.status()["proven"], [{"exit": A, "passed_at": int(self.now), "blocked": False}])

    def test_delete_takes_an_empty_answer(self) -> None:
        router = self.router()
        with mock.patch.object(router._http, "request", return_value=SimpleNamespace(status_code=204)) as request:
            self.assertEqual(router._call("DELETE", "", name=SPARE), {"state": "deleted"})
        self.assertTrue(request.call_args.args[1].endswith("/sessions/" + SPARE))


class StandbyTest(_Pooled):
    def standby(self, router: Router, good: set[str]) -> Standby:
        standby = Standby(router, clock=lambda: self.now)
        self.tried: list[str] = []

        def passes(route, mirror) -> bool:
            if mirror != config.MIRRORS[0]:
                raise ChallengeUnsolved("Error solving the challenge. Timeout after 90.0 seconds.")
            self.tried.append(route.exit)
            self.assertIn(SPARE, route.proxy_url)
            self.assertEqual(route.port, 8090)
            if route.exit not in good:
                raise ChallengeUnsolved("Error solving the challenge. Timeout after 90.0 seconds.")
            return True

        standby._passes = passes
        return standby

    def test_it_searches_until_an_exit_passes_and_then_keeps_it(self) -> None:
        router = self.pooled(A, B, C, D)
        router.note_proven(router.current())
        standby = self.standby(router, {D})
        pauses = [standby.step() for _ in range(3)]
        self.assertEqual(self.tried, [B, C, D])
        self.assertEqual(pauses, [config.STANDBY_INTERVAL_SECONDS] * 2 + [config.LEASE_CHECK_SECONDS])
        self.assertEqual((router.spare(), standby.status()["exit"]), (D, D))
        self.assertEqual(router.current().exit, A)
        self.assertFalse(router.is_blocked(B))

        standby.step()
        self.assertEqual(self.tried, [B, C, D])
        self.now += config.STANDBY_RECHECK_SECONDS
        standby.step()
        self.assertEqual(self.tried, [B, C, D, D])

    def test_the_spare_is_used_and_a_new_one_is_sought(self) -> None:
        router = self.pooled(A, B, C)
        router.note_proven(router.current())
        standby = self.standby(router, {B, C})
        standby.step()
        router.note_blocked(router.current(), "challenge")
        self.assertEqual(router.current().exit, B)
        standby.step()
        self.assertEqual(self.tried, [B, C])
        self.assertEqual(standby.status()["exit"], C)

    def test_a_found_exit_is_taken_at_once_when_the_route_is_not_proven(self) -> None:
        router = self.pooled(A, B)
        self.standby(router, {B}).step()
        self.assertEqual(router.current().exit, B)

    def test_a_dead_proven_exit_does_not_restart_the_search(self) -> None:
        exits = [f"198.51.{n}.1" for n in range(1, 13)]
        router = self.pooled(*exits)
        router.note_proven(router.current())
        router.prove(A)  # gone from the pool
        standby = self.standby(router, {exits[-1]})
        for _ in range(40):
            self.now += standby.step()
        self.assertEqual(standby.status()["exit"], exits[-1])

    def test_a_browser_fault_blocks_nothing(self) -> None:
        router = self.pooled(A, B, C)
        standby = self.standby(router, set())
        standby._passes = mock.Mock(side_effect=FlareSolverrError("net::ERR_TIMED_OUT"))
        standby.step()
        self.assertFalse(router.is_blocked(B))
        self.assertTrue(standby._is_rejected(B))
        self.assertFalse(standby._is_rejected("203.0.114.99"))  # says nothing of its neighbours
        self.now += 6 * 3600
        self.assertFalse(standby._is_rejected(B))

    def test_flaresolverr_down_is_no_candidates_fault(self) -> None:
        standby = self.standby(self.pooled(A, B), set())
        standby._passes = mock.Mock(side_effect=requests.ConnectionError())
        with self.assertRaises(requests.ConnectionError):
            standby.step()
        self.assertEqual(standby._rejected, {})

    def test_the_turned_down_are_remembered_with_their_neighbours(self) -> None:
        near, far, near6, far6 = "198.51.100.7", "198.51.101.7", "2001:db8:1:2::1", "2001:db8:2::1"
        standby = self.standby(self.pooled(A), set())
        standby._reject("198.51.100.1", True)
        standby._reject("2001:db8:1::1", True)
        again = Standby(self.router(), clock=lambda: self.now)
        self.assertEqual([again._is_rejected(x) for x in (near, far, near6, far6)], [True, False, True, False])
        self.now += 86400
        self.assertFalse(again._is_rejected(near))
        self.assertTrue(again._is_rejected("198.51.100.1"))
        self.now += REJECT_SECONDS
        self.assertFalse(again._is_rejected("198.51.100.1"))

    def test_a_candidate_gets_one_failed_challenge_and_a_known_exit_all(self) -> None:
        router = self.pooled(A, B)
        standby = Standby(router, clock=lambda: self.now)
        standby._passes = mock.Mock(side_effect=ChallengeUnsolved("Timeout after 90.0 seconds."))
        route = router.current()
        self.assertIs(standby._check(route, thorough=False)[0], False)
        self.assertEqual(standby._passes.call_count, 1)
        self.assertIs(standby._check(route, thorough=True)[0], False)
        self.assertEqual(standby._passes.call_count, 3)

    def test_a_known_exit_that_cannot_be_told_does_not_hold_up_the_search(self) -> None:
        router = self.pooled(A, B, C)
        router.note_proven(router.current())
        router.prove(B)
        tried = []

        def passes(route, mirror):
            tried.append(route.exit)
            raise FlareSolverrError("net::ERR_TUNNEL_CONNECTION_FAILED")

        standby = Standby(router, clock=lambda: self.now)
        standby._passes = passes
        for _ in range(3):
            self.now += standby.step()
        self.assertEqual(sorted(set(tried)), [B, C])
        self.assertTrue(router.is_proven(B))

    def test_the_mirror_in_use_is_tried_first(self) -> None:
        router = self.pooled(A)
        router.mirror_fn = lambda: config.MIRRORS[1]
        standby = Standby(router)
        standby._passes = mock.Mock(return_value=True)
        standby._check(router.current(), thorough=False)
        self.assertEqual(standby._passes.call_args.args[1], config.MIRRORS[1])

    def test_no_lease_port_turns_nobody_down(self) -> None:
        router = self.pooled(A, B)
        standby = self.standby(router, set())
        self.assertEqual(standby._try(B, None), config.LEASE_CHECK_SECONDS)
        self.assertEqual((self.tried, standby._rejected), ([], {}))

    def test_a_refusal_to_move_does_not_end_the_round_at_once(self) -> None:
        standby = self.standby(self.pooled(A), set())
        pauses = [standby._pass_over(A, "not switched: no other exit passed the probe") for _ in range(3)]
        self.assertEqual(pauses, [config.LEASE_CHECK_SECONDS] * 2 + [ROUND_SECONDS])

    def test_a_known_exit_that_fails_is_blocked_not_turned_down(self) -> None:
        router = self.pooled(A, B)
        router.note_proven(router.current())
        router.prove(B)
        standby = self.standby(router, set())
        standby.step()
        self.assertTrue(router.is_blocked(B))
        self.assertFalse(router.is_proven(B))
        self.assertEqual(standby._rejected, {})

    def test_it_stands_aside_for_real_traffic(self) -> None:
        router = self.pooled(A, B)
        standby = self.standby(router, set())
        standby.busy = lambda: True
        standby.step()
        self.assertEqual(self.tried, [])

    def test_with_nobody_to_try_it_stops_hurrying(self) -> None:
        standby = self.standby(self.pooled(A), set())
        self.assertEqual([standby.step() for _ in range(2)], [SKIP_SECONDS, ROUND_SECONDS])
        for reason in ("not switched: selection rate limited, retry in 9 s", "not switched: probe budget exhausted"):
            for _ in range(3):
                self.assertEqual(standby._pass_over(A, reason), SKIP_SECONDS)

    def test_it_can_be_switched_off(self) -> None:
        self.override(STANDBY_ENABLED=False)
        self.assertFalse(Standby(self.router()).enabled)

    def test_the_page_is_fetched_without_the_account(self) -> None:
        router = self.pooled(A, B)
        standby = Standby(router)
        cookies = {"cf_clearance": "x", "bb_session": "secret"}
        standby.solver.solve = lambda url: (cookies, "UA")
        route = router.current()
        for status, headers, body, passed in (
            (302, {"Location": "login.php"}, b"", True),
            (403, {"cf-mitigated": "challenge"}, b"", False),
        ):
            answer = SimpleNamespace(status_code=status, headers=headers, content=body)
            with mock.patch("proxy.standby.requests.Session.get", return_value=answer) as get:
                self.assertIs(standby._passes(route, config.MIRRORS[0]), passed)
            self.assertEqual(get.call_args.kwargs["cookies"], {"cf_clearance": "x"})
            self.assertEqual(get.call_args.kwargs["proxies"]["https"], route.proxy_url)
        answer = SimpleNamespace(status_code=503, headers={}, content=b"maintenance")
        with mock.patch("proxy.standby.requests.Session.get", return_value=answer):
            self.assertIsNone(standby._check(route)[0])


class PrepareTest(_Pooled):
    def session(self, router: Router, solve) -> RuTrackerSession:
        self.override(STATE_PATH=config.LEASE_STATE_PATH + ".session")
        return RuTrackerSession(
            Upstream(router), SimpleNamespace(enabled=True, solve=solve, destroy=lambda: None)
        )

    def test_the_clearance_of_a_proven_exit_is_won_ahead(self) -> None:
        router = self.pooled(A)
        solved: list[str] = []

        def solve(url: str):
            solved.append(url)
            return {"cf_clearance": "x"}, "UA"

        session = self.session(router, solve)
        session.prepare_clearance(router.current())
        self.assertEqual(solved, [])
        router.note_proven(router.current())
        session.prepare_clearance(router.current())
        self.assertEqual(solved, [config.MIRRORS[0] + "/forum/tracker.php"])

    def test_only_a_clearance_proves_the_exit(self) -> None:
        router = self.pooled(A)
        cookies: dict = {}
        session = self.session(router, lambda url: (dict(cookies), "UA"))
        session.refresh_clearance(path="/forum/tracker.php")
        self.assertFalse(router.is_proven(A))
        cookies["cf_clearance"] = "x"
        session.refresh_clearance(path="/forum/tracker.php")
        self.assertTrue(router.is_proven(A))

    def test_only_a_challenged_page_proves_the_exit(self) -> None:
        router = self.pooled(A)
        up = Upstream(router)

        def send(method, url, headers, body, cookies):
            return SimpleNamespace(
                status_code=200, headers={}, content=b"ok", url=url, raw=None, route=router.current()
            )

        up._send = send
        for path in ("/forum/index.php", "/forum/viewtopic.php?t=1"):
            up.request("GET", path)
        self.assertFalse(router.is_proven(A))
        up.request("GET", "/forum/tracker.php?nm=x")
        self.assertTrue(router.is_proven(A))


if __name__ == "__main__":
    unittest.main()
