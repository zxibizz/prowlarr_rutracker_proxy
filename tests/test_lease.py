"""Offline checks of the lease router against a fake pool API on the loopback."""

from __future__ import annotations

import json
import logging
import os
import stat
import tempfile
import threading
import unittest
from unittest import mock
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

os.environ.setdefault("RUTRACKER_MIRRORS", "https://rutracker.org,https://rutracker.net")
os.environ.setdefault("SOCKS5_URL", "")

import requests  # noqa: E402
from requests.adapters import BaseAdapter  # noqa: E402

from proxy import config  # noqa: E402
from proxy.flaresolverr import ChallengeUnsolved, FlareSolverr, FlareSolverrError  # noqa: E402
from proxy.lease import Route, Router  # noqa: E402
from proxy.session import RuTrackerSession  # noqa: E402
from proxy.upstream import RouteFailed, Upstream  # noqa: E402

TOKEN = "test-token-1234567890"
A, B, C = "203.0.113.1", "203.0.113.2", "203.0.113.3"
ORG, NET = "https://rutracker.org", "https://rutracker.net"


class _PoolApi(ThreadingHTTPServer):
    """Answers every call with ``reply``: a dict (the lease), a status code or raw bytes."""

    daemon_threads = True

    def __init__(self) -> None:
        self.calls: list[tuple[str, str, str | None, dict | None]] = []
        self.reply: object = None
        api = self

        class Handler(BaseHTTPRequestHandler):
            def do_PUT(self) -> None:
                length = int(self.headers.get("Content-Length") or 0)
                body = json.loads(self.rfile.read(length)) if length else None
                api.calls.append((self.command, self.path, self.headers.get("Authorization"), body))
                status, data = 200, api.reply
                if isinstance(data, int):
                    status, data = data, {"error": "no"}
                if not isinstance(data, bytes):
                    data = json.dumps(data).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            do_POST = do_PUT

            def log_message(self, fmt: str, *args: object) -> None:
                pass

        super().__init__(("127.0.0.1", 0), Handler)


def lease(exit: str | None = A, state: str = "active", reason: str = "", generation: int = 1) -> dict:
    return {
        "name": "rutracker", "state": state, "exit": exit, "reason": reason, "generation": generation, "port": 8090,
    }


class _Configured(unittest.TestCase):
    overrides: dict = {}

    def override(self, **values) -> None:
        for name, value in values.items():
            self.addCleanup(setattr, config, name, getattr(config, name))
            setattr(config, name, value)

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        token = os.path.join(tmp.name, "token")
        with open(token, "w", encoding="ascii") as handle:
            handle.write(TOKEN + "\n")
        self.api = _PoolApi()
        threading.Thread(target=self.api.serve_forever, args=(0.05,), daemon=True).start()
        self.addCleanup(self.api.server_close)
        self.addCleanup(self.api.shutdown)
        settings = dict(
            POOL_URL="http://pool.test:8080",
            FLARESOLVERR_LEASE_PROXY_HOST="pool.test",
            FLARESOLVERR_ENABLED=True,
            FLARESOLVERR_URL="http://flaresolverr.test:8191",
            POOL_API_URL=f"http://127.0.0.1:{self.api.server_address[1]}",
            API_TOKEN_FILE=token,
            LEASE_STATE_PATH=os.path.join(tmp.name, "lease.json"),
            LEASE_NAME="rutracker",
            LEASE_UPSTREAMS=["awg-nl"],
            LEASE_MIN_SWITCH_SECONDS=1800,
            LEASE_MAX_SWITCHES_PER_DAY=4,
            LEASE_CHECK_SECONDS=300.0,
            ROUTE_FAIL_STREAK=2,
            ROUTE_SLOW_SECONDS=8.0,
            ROUTE_SLOW_STREAK=3,
            REQUEST_DELAY=0,
        )
        self.override(**{**settings, **self.overrides})
        self.now = 1_000_000.0
        self.events: list[tuple[str | None, str | None]] = []

    def router(self) -> Router:
        router = Router(clock=lambda: self.now, background=False)
        router.on_switch(lambda previous, current: self.events.append((previous.exit, current.exit)))
        return router

    def started(self, exit: str = A) -> Router:
        self.api.reply = lease(exit)
        router = self.router()
        router.start()
        return router

    def saved(self) -> dict:
        with open(config.LEASE_STATE_PATH, encoding="utf-8") as handle:
            return json.load(handle)


class PutTest(_Configured):
    def test_put_body_token_and_route(self) -> None:
        router = self.started()
        method, path, auth, body = self.api.calls[0]
        self.assertEqual((method, path, auth), ("PUT", "/sessions/rutracker", f"Bearer {TOKEN}"))
        self.assertEqual(body, {
            "probe_url": [
                "https://rutracker.org/forum/index.php",
                "https://rutracker.net/forum/index.php",
            ],
            "upstreams": ["awg-nl"],
            "prefer_upstream_margin": 1.5,
            "on_loss": "refuse",
            "prefer_egress": "",
            "min_switch_seconds": 1800,
            "max_switches_per_day": 4,
            "ttl": 1800,
            "port": True,
        })
        route = router.current()
        self.assertTrue(route.is_pool)
        self.assertEqual(route.exit, A)
        self.assertEqual(route.proxy_url, "http://rutracker:lease@pool.test:8080")
        self.assertEqual(self.events, [(None, A)])
        self.assertEqual(self.saved(), {"exit": A, "switches": [], "proven": {}, "doubted": []})
        self.assertEqual(stat.S_IMODE(os.stat(config.LEASE_STATE_PATH).st_mode), 0o600)
        status = router.status()
        self.assertEqual((status["exit"], status["state"], status["generation"]), (A, "active", 1))
        self.assertEqual(status["last_put"], {"at": int(self.now), "result": "ok"})

    def test_put_body_without_upstreams(self) -> None:
        self.override(LEASE_UPSTREAMS=[])
        self.started()
        self.assertEqual(self.api.calls[0][3]["upstreams"], [])

    def test_upstreams_setting(self) -> None:
        for value, expected in (
            ("none", []),
            ("None", []),
            (" none ", []),
            ("awg-nl, awg-de", ["awg-nl", "awg-de"]),
            ("", ["awg-nl"]),
        ):
            with mock.patch.dict(os.environ, {"LEASE_UPSTREAMS": value}):
                self.assertEqual(config._upstreams("LEASE_UPSTREAMS", "awg-nl"), expected, value)

    def test_same_exit_is_no_event_whatever_the_generation(self) -> None:
        router = self.started()
        route = router.current()
        self.api.reply = lease(A, generation=7)
        router.refresh()
        self.assertIs(router.current(), route)
        self.assertEqual(len(self.events), 1)
        self.assertEqual(router.status()["switches_24h"], 0)

    def test_new_exit_is_an_event_and_counted(self) -> None:
        router = self.started()
        self.api.reply = lease(B, generation=1)
        router.refresh()
        self.assertEqual(router.current().exit, B)
        self.assertEqual(self.events[-1], (A, B))
        self.assertEqual(router.status()["switches_24h"], 1)
        self.assertEqual(self.saved(), {"exit": B, "switches": [self.now], "proven": {}, "doubted": []})

    def test_switch_limit_means_socks5_until_the_day_passes(self) -> None:
        self.override(LEASE_MAX_SWITCHES_PER_DAY=1)
        router = self.started()
        self.api.reply = lease(B)
        router.refresh()
        self.api.reply = lease(C)
        router.refresh()
        self.assertIs(router.current(), router.vpn)
        self.assertEqual(self.events[-1], (B, None))
        self.assertIn("24 hours", router.status()["route_reason"])
        router.refresh()
        self.assertEqual(len(self.events), 3, "staying on SOCKS5 is not another event")
        # Going back to the exit already taken shows the account to another address too.
        self.api.reply = lease(B)
        router.refresh()
        self.assertIs(router.current(), router.vpn)
        self.now += 86401
        self.api.reply = lease(C)
        router.refresh()
        self.assertEqual(router.current().exit, C)

    def test_lost_unavailable_and_deleted_mean_socks5(self) -> None:
        for count, state in enumerate(("lost", "unavailable", "deleted"), 1):
            with self.subTest(state):
                router = self.started()
                self.events.clear()
                self.api.reply = lease(None, state=state, reason="gone")
                router.refresh()
                self.assertIs(router.current(), router.vpn)
                self.assertEqual(self.events, [(A, None)])
                status = router.status()
                self.assertEqual((status["state"], status["reason"], status["exit"]), (state, "gone", None))
                # The same exit again: back, and that is a change.
                self.api.reply = lease(A)
                router.refresh()
                self.assertEqual(router.current().exit, A)
                self.assertEqual(router.status()["switches_24h"], count)

    def test_flapping_between_lost_and_active_stops_at_the_limit(self) -> None:
        router = self.started()
        self.events.clear()
        for _ in range(20):
            for reply in (lease(None, state="lost"), lease(A), lease(None, state="unavailable"), lease(A)):
                self.api.reply = reply
                router.refresh()
        self.assertEqual(self.events.count((None, A)), 4)
        self.assertIs(router.current(), router.vpn)
        self.assertEqual(self.saved()["switches"], [self.now] * 4)

    def test_api_errors_keep_the_route_and_hide_the_token(self) -> None:
        router = self.started()
        route = router.current()
        bad = [500, 401, 409, 503, b"not json", b"[]", lease(None), lease("evil@host"), lease(state="odd")]
        with self.assertLogs(level=logging.DEBUG) as logs:
            for reply in bad:
                with self.subTest(reply=reply):
                    self.api.reply = reply
                    router.refresh()
                    self.assertIs(router.current(), route)
                    self.assertNotEqual(router.status()["last_put"]["result"], "ok")
            config.POOL_API_URL = "http://127.0.0.1:1"
            router.refresh()
            self.assertIs(router.current(), route)
            self.assertEqual(router.status()["last_put"]["result"], "ConnectionError")
            # A broken token must not be quoted back by the HTTP library either.
            with open(config.API_TOKEN_FILE, "w", encoding="ascii") as handle:
                handle.write(TOKEN + "\nsecond-line\n")
            router.refresh()
            os.remove(config.API_TOKEN_FILE)
            router.refresh()
        self.assertEqual(len(self.events), 1)
        self.assertNotIn(TOKEN, "\n".join(logs.output) + json.dumps(router.status()))

    def test_token_is_read_on_every_request(self) -> None:
        router = self.started()
        with open(config.API_TOKEN_FILE, "w", encoding="ascii") as handle:
            handle.write("rotated")
        router.refresh()
        self.assertEqual(self.api.calls[-1][2], "Bearer rotated")


class ProbeUrlsTest(unittest.TestCase):
    MIRRORS = ["https://b.test", "https://a.test"]

    def urls(self, value: str, mirrors: list[str] = MIRRORS) -> list[str]:
        with mock.patch.dict(os.environ, {"LEASE_PROBE_URL": value}):
            return config._probe_urls("LEASE_PROBE_URL", mirrors)

    def test_default_is_every_mirror_in_order(self) -> None:
        expected = ["https://b.test/forum/index.php", "https://a.test/forum/index.php"]
        for value in ("", "  ", " , ,"):
            self.assertEqual(self.urls(value), expected)

    def test_explicit_list_replaces_the_default(self) -> None:
        self.assertEqual(self.urls(" https://x.test/1 , ,https://y.test/2,"), ["https://x.test/1", "https://y.test/2"])

    def test_more_than_five_stops_the_start(self) -> None:
        five = [f"https://x.test/{n}" for n in range(5)]
        self.assertEqual(self.urls(",".join(five)), five)
        with self.assertRaisesRegex(SystemExit, "LEASE_PROBE_URL has 6 addresses"):
            self.urls(",".join(five + ["https://x.test/5"]))
        with self.assertRaisesRegex(SystemExit, "RUTRACKER_MIRRORS"):
            self.urls("", [f"https://m{n}.test" for n in range(6)])


class RouteTest(_Configured):
    def test_name_follows_the_exit_while_the_url_does_not(self) -> None:
        first, second = Route.lease(A), Route.lease(B)
        self.assertEqual(first.proxy_url, "http://rutracker:lease@pool.test:8080")
        self.assertEqual(second.proxy_url, first.proxy_url)
        # Clients are pooled by the name: a new exit must get a new one.
        self.assertNotEqual(first.name, second.name)


class RestartTest(_Configured):
    def test_saved_exit_is_preferred_and_not_a_switch(self) -> None:
        self.started()
        self.events.clear()
        router = self.started()
        self.assertEqual(self.api.calls[-1][3]["prefer_egress"], A)
        self.assertEqual(router.current().exit, A)
        self.assertEqual(self.events, [])
        self.assertEqual(router.status()["switches_24h"], 0)

    def test_switches_survive_a_restart(self) -> None:
        self.override(LEASE_MAX_SWITCHES_PER_DAY=1)
        router = self.started()
        self.api.reply = lease(B)
        router.refresh()
        router = self.started(C)
        self.assertEqual(self.api.calls[-1][3]["prefer_egress"], B)
        self.assertIs(router.current(), router.vpn)

    def test_saved_exit_stays_pinned_while_the_api_is_down(self) -> None:
        self.started()
        self.events.clear()
        self.api.reply = 500
        router = self.router()
        router.start()
        self.assertEqual(router.current().exit, A)
        self.assertEqual(self.events, [])

    def test_bad_state_file_is_ignored(self) -> None:
        with open(config.LEASE_STATE_PATH, "w", encoding="utf-8") as handle:
            handle.write('{"exit": "not an address"}')
        self.started()
        self.assertEqual(self.api.calls[0][3]["prefer_egress"], "")


class NoteTest(_Configured):
    def test_fail_streak_falls_back_when_the_pool_keeps_the_exit(self) -> None:
        router = self.started()
        route = router.current()
        self.api.reply = lease(A, reason="not switched: min_switch_seconds, 90 s left")
        self.assertFalse(router.note(route, failed=True))
        with self.assertLogs("lease", "WARNING") as logs:
            self.assertTrue(router.note(route, failed=True))
        self.assertTrue(any("min_switch_seconds, 90 s left" in line for line in logs.output))
        self.assertIs(router.current(), router.vpn)
        self.assertEqual([call[0] for call in self.api.calls], ["PUT", "POST"])
        self.assertEqual(self.api.calls[-1][1], "/sessions/rutracker/slow")
        # The pool still names the exit that just failed: not taken back yet.
        self.assertEqual(self.events[-1], (A, None))
        self.now += 301
        router.refresh()
        self.assertEqual(router.current().exit, A)

    def test_failures_take_a_new_exit_at_once_and_are_reported_rate_limited(self) -> None:
        router = self.started()
        self.api.reply = lease(B)
        route = router.current()
        router.note(route, failed=True)
        self.assertTrue(router.note(route, failed=True))
        self.assertEqual(self.api.calls[-1][:2], ("POST", "/sessions/rutracker/slow"))
        self.assertEqual(router.current().exit, B)
        self.assertEqual(router.status()["switches_24h"], 1)
        self.now += 59
        route = router.current()
        router.note(route, failed=True)
        self.assertTrue(router.note(route, failed=True))
        self.assertEqual(len(self.api.calls), 2)
        self.assertIs(router.current(), router.vpn)

    def test_a_failed_report_asks_for_the_lease_again(self) -> None:
        router = self.started()
        # As a restarted pool does: it has no lease to report until a PUT.
        replies = {"POST": 404, "PUT": lease(B)}
        call = router._call

        def restarted(method: str, suffix: str, body: dict | None = None) -> dict:
            self.api.reply = replies[method]
            return call(method, suffix, body)

        router._call = restarted
        route = router.current()
        router.note(route, failed=True)
        self.assertTrue(router.note(route, failed=True))
        self.assertEqual([call[0] for call in self.api.calls], ["PUT", "POST", "PUT"])
        self.assertEqual(router.current().exit, B)

    def test_a_report_on_a_lost_lease_takes_it_again(self) -> None:
        router = self.started()
        # /slow does not pick an exit for a lost lease: only a PUT does, with on_loss=refuse.
        replies = {"POST": lease(None, state="lost", reason="not switched: put it again"), "PUT": lease(B)}
        call = router._call

        def lost(method: str, suffix: str, body: dict | None = None) -> dict:
            self.api.reply = replies[method]
            return call(method, suffix, body)

        router._call = lost
        route = router.current()
        router.note(route, failed=True)
        self.assertTrue(router.note(route, failed=True))
        self.assertEqual([call[0] for call in self.api.calls], ["PUT", "POST", "PUT"])
        self.assertEqual(router.current().exit, B)

    def test_failures_are_not_reported_once_the_limit_is_used_up(self) -> None:
        self.override(LEASE_MAX_SWITCHES_PER_DAY=1)
        router = self.started()
        self.api.reply = lease(B)
        router.refresh()
        calls = len(self.api.calls)
        route = router.current()
        router.note(route, failed=True)
        self.assertTrue(router.note(route, failed=True))
        self.assertEqual(len(self.api.calls), calls)

    def test_a_success_resets_the_streak(self) -> None:
        router = self.started()
        route = router.current()
        for _ in range(3):
            router.note(route, failed=True)
            router.note(route, elapsed=1.0)
        self.assertIs(router.current(), route)

    def test_stale_and_socks5_routes_are_ignored(self) -> None:
        router = self.started()
        for route in (Route.lease(A), router.vpn):
            router.note(route, failed=True)
            self.assertFalse(router.note(route, failed=True))
        self.assertTrue(router.current().is_pool)

    def test_slow_requests_are_reported_no_more_than_the_floor(self) -> None:
        router = self.started()
        self.api.reply = lease(B)
        for _ in range(2):
            router.note(router.current(), elapsed=9.0)
        self.assertEqual(len(self.api.calls), 1)
        router.note(router.current(), elapsed=9.0)
        self.assertEqual(self.api.calls[-1][:2], ("POST", "/sessions/rutracker/slow"))
        self.assertEqual(router.current().exit, B)
        self.assertEqual(router.status()["switches_24h"], 1)
        for _ in range(3):
            router.note(router.current(), elapsed=9.0)
        self.assertEqual(len(self.api.calls), 2)
        self.now += 1800
        router.note(router.current(), elapsed=9.0)
        self.assertEqual(len(self.api.calls), 3)


class FlappingTest(_Configured):
    def fail(self, router: Router) -> None:
        route = router.current()
        router.note(route, failed=True)
        router.note(route, failed=True)

    def test_an_exit_that_always_fails_is_taken_back_within_the_limit_only(self) -> None:
        router = self.started()
        returns: list[float] = []
        router.on_switch(lambda previous, current: returns.append(self.now) if current.is_pool else None)
        start = self.now
        failed_at: list[float] = []
        # A day of checks every 5 minutes; whatever goes through the exit fails.
        while self.now < start + 86400:
            if router.current().is_pool:
                failed_at.append(self.now)
                self.fail(router)
            self.now += 300
            router.refresh()
        self.assertEqual(len(returns), 4)
        self.assertEqual([back - failed for failed, back in zip(failed_at, returns)], [300, 600, 1200, 2400])
        self.assertIs(router.current(), router.vpn)

    def test_a_blocked_exit_the_pool_holds_is_reported_again(self) -> None:
        router = self.started()
        self.api.reply = lease(A, reason="not switched: min_switch_seconds, 47 s left")
        self.fail(router)
        self.assertIs(router.current(), router.vpn)
        calls = len(self.api.calls)
        self.now += 100
        original = router._call

        def call(method: str, suffix: str, body: dict | None = None) -> dict:
            if method == "POST":
                self.api.reply = lease(B)
            return original(method, suffix, body)

        with mock.patch.object(router, "_call", side_effect=call):
            router.refresh()
        self.assertEqual([c[0] for c in self.api.calls[calls:]], ["PUT", "POST"])
        self.assertEqual(router.current().exit, B)

    def test_the_block_doubles_up_to_six_hours(self) -> None:
        self.override(LEASE_MAX_SWITCHES_PER_DAY=100)
        router = self.started()
        lengths = []
        for _ in range(9):
            self.fail(router)
            failed_at = self.now
            while not router.current().is_pool:
                self.now += 300
                router.refresh()
            lengths.append(self.now - failed_at)
        self.assertEqual(lengths, [300, 600, 1200, 2400, 4800, 9600, 19200, 21600, 21600])

    def test_each_exit_keeps_its_own_block(self) -> None:
        router = self.started()
        self.api.reply = lease(B)
        self.fail(router)  # A is blocked, the report takes B
        self.now += 100
        self.fail(router)  # and B
        self.api.reply = lease(A)
        router.refresh()
        self.assertIs(router.current(), router.vpn)

    def test_an_hour_of_work_on_the_exit_starts_the_block_over(self) -> None:
        for worked, expected in ((3599, 600), (3600, 300)):
            with self.subTest(worked=worked):
                if os.path.exists(config.LEASE_STATE_PATH):
                    os.remove(config.LEASE_STATE_PATH)
                router = self.started()
                self.fail(router)
                self.now += 300
                router.refresh()
                self.now += worked
                router.note(router.current(), elapsed=1.0)
                self.fail(router)
                self.assertEqual(router._blocks[A][0], expected)

    def test_an_idle_hour_does_not_start_the_block_over(self) -> None:
        router = self.started()
        self.fail(router)
        self.now += 300
        router.refresh()
        self.now += 7200
        self.fail(router)
        self.assertEqual(router._blocks[A][0], 600)

    def test_slow_is_not_reported_once_the_limit_is_used_up(self) -> None:
        self.override(LEASE_MAX_SWITCHES_PER_DAY=1)
        router = self.started()
        self.api.reply = lease(B)
        router.refresh()
        calls = len(self.api.calls)
        for _ in range(3):
            router.note(router.current(), elapsed=9.0)
        self.assertEqual(len(self.api.calls), calls)
        self.now += 86401
        for _ in range(3):
            router.note(router.current(), elapsed=9.0)
        self.assertEqual(self.api.calls[-1][:2], ("POST", "/sessions/rutracker/slow"))


class BrowserProxyRequiredTest(_Configured):
    overrides = {"FLARESOLVERR_LEASE_PROXY_HOST": ""}

    def test_no_lease_without_a_proxy_for_the_browser(self) -> None:
        with open(config.LEASE_STATE_PATH, "w", encoding="utf-8") as handle:
            json.dump({"exit": A, "switches": []}, handle)
        self.api.reply = lease(A)
        with self.assertLogs("lease", level="WARNING") as logs:
            router = self.router()
            router.start()
        self.assertEqual(len(logs.output), 1)
        self.assertIs(router.current(), router.vpn)
        status = router.status()
        self.assertFalse(status["enabled"])
        self.assertIn("FLARESOLVERR_LEASE_PROXY_HOST", status["route_reason"])
        self.assertEqual(self.api.calls, [])

    def test_without_flaresolverr_there_is_no_browser_to_worry_about(self) -> None:
        self.override(FLARESOLVERR_ENABLED=False)
        self.assertEqual(self.started().current().exit, A)
        self.assertNotIn("port", self.api.calls[0][3])


class LeasePortTest(_Configured):
    def browser_proxy(self, router: Router) -> dict | None:
        return FlareSolverr(route_fn=router.current)._proxy_block()

    def test_the_port_of_the_reply_is_the_browsers_proxy(self) -> None:
        router = self.started()
        self.assertEqual(self.browser_proxy(router), {"url": "http://pool.test:8090"})

    def test_a_new_port_is_not_a_change_of_exit(self) -> None:
        router = self.started()
        route = router.current()
        self.api.reply = {**lease(A), "port": 8091}
        router.refresh()
        self.assertIs(router.current(), route)
        self.assertEqual(self.browser_proxy(router), {"url": "http://pool.test:8091"})
        self.assertEqual(self.events, [(None, A)])
        self.assertEqual(self.saved(), {"exit": A, "switches": [], "proven": {}, "doubted": []})

    def test_no_port_means_socks5_with_the_pools_reason(self) -> None:
        self.api.reply = {**lease(A, reason="no free lease port"), "port": None}
        router = self.router()
        router.start()
        self.assertIs(router.current(), router.vpn)
        self.assertEqual(router.status()["route_reason"], "pool gave no lease port: no free lease port")
        self.assertFalse(os.path.exists(config.LEASE_STATE_PATH))

    def test_a_port_that_goes_away_drops_the_lease_route(self) -> None:
        router = self.started()
        self.api.reply = {**lease(A), "port": None}
        router.refresh()
        self.assertIs(router.current(), router.vpn)

    def test_a_restored_route_keeps_its_exit_and_has_no_port_until_an_answer(self) -> None:
        with open(config.LEASE_STATE_PATH, "w", encoding="utf-8") as handle:
            json.dump({"exit": A, "switches": []}, handle)
        self.api.reply = 503
        router = self.router()
        router.start()
        self.assertEqual(router.current().exit, A)
        with self.assertRaises(FlareSolverrError):
            self.browser_proxy(router)
        self.api.reply = lease(A)
        router.refresh()
        self.assertEqual(self.browser_proxy(router), {"url": "http://pool.test:8090"})
        self.assertEqual(self.events, [])

    def test_a_failed_put_forgets_the_port_until_one_succeeds(self) -> None:
        router = self.started()
        route = router.current()
        for reply in (503, 400):
            with self.subTest(reply=reply):
                self.api.reply = reply
                router.refresh()
                self.assertIs(router.current(), route)
                self.assertIsNone(route.port)
                with self.assertRaisesRegex(FlareSolverrError, "no browser port"):
                    self.browser_proxy(router)
                self.api.reply = {**lease(A), "port": 8091}
                router.refresh()
                self.assertEqual(self.browser_proxy(router), {"url": "http://pool.test:8091"})
        self.assertEqual(self.events, [(None, A)])


class LeaseHostTest(unittest.TestCase):
    def test_a_bare_host_is_accepted(self) -> None:
        for value in ("", "pool", " pool.test ", "10.0.0.1"):
            with mock.patch.dict(os.environ, {"FLARESOLVERR_LEASE_PROXY_HOST": value}):
                self.assertEqual(config._host("FLARESOLVERR_LEASE_PROXY_HOST"), value.strip())

    def test_a_scheme_or_a_port_stops_the_start(self) -> None:
        for value in ("http://pool", "pool:8090", "pool/", "user@pool"):
            with mock.patch.dict(os.environ, {"FLARESOLVERR_LEASE_PROXY_HOST": value}):
                with self.assertRaises(SystemExit) as caught:
                    config._host("FLARESOLVERR_LEASE_PROXY_HOST")
            self.assertIn("without a scheme or a port", str(caught.exception))


class SaveTest(_Configured):
    def test_a_failed_save_leaves_no_temporary_file(self) -> None:
        directory = os.path.dirname(config.LEASE_STATE_PATH)
        os.mkdir(config.LEASE_STATE_PATH)  # os.replace cannot put a file over it
        with self.assertLogs("lease", level="WARNING"):
            self.started()
        self.assertEqual([name for name in os.listdir(directory) if name.endswith(".tmp")], [])


class NoPoolTest(_Configured):
    def test_empty_api_url_is_socks5_only(self) -> None:
        self.override(POOL_API_URL="")
        router = self.router()
        router.start()
        self.assertIs(router.current(), router.vpn)
        self.assertFalse(router.note(router.vpn, failed=True))
        self.assertFalse(router.status()["enabled"])
        self.assertEqual(self.api.calls, [])


class _Fail(BaseAdapter):
    def __init__(self, calls: list) -> None:
        super().__init__()
        self.calls = calls

    def send(self, request, **kwargs):
        self.calls.append("pool")
        raise requests.ConnectionError("pool gone")

    def close(self) -> None:
        pass


class _Ok(_Fail):
    def send(self, request, **kwargs):
        self.calls.append("vpn")
        response = requests.Response()
        response.status_code = 200
        response.url = request.url
        response._content = b"ok"
        return response


class UpstreamOnRouteTest(_Configured):
    overrides = {"ROUTE_FAIL_STREAK": 1}

    def setUp(self) -> None:
        super().setUp()
        self.route_router = self.started()
        self.up = Upstream(self.route_router)
        self.calls: list[str] = []
        route = self.route_router.current()
        self.assertEqual(self.up.session.proxies["https"], "http://rutracker:lease@pool.test:8080")
        self.up._session_for(route).mount("https://", _Fail(self.calls))
        self.up._session_for(self.route_router.vpn).mount("https://", _Ok(self.calls))

    def test_get_is_retried_on_socks5(self) -> None:
        self.assertEqual(self.up.request("GET", "/forum/index.php").status, 200)
        self.assertEqual(self.calls, ["pool", "vpn"])
        self.assertIs(self.route_router.current(), self.route_router.vpn)
        # A route failure is not the mirror's fault.
        self.assertEqual(self.up.active, "https://rutracker.org")

    def test_post_is_not_resent_and_no_mirror_is_blamed(self) -> None:
        with self.assertRaises(RouteFailed):
            self.up.request("POST", "/forum/login.php", body=b"x=1")
        self.assertEqual(self.calls, ["pool"], "neither resent through SOCKS5 nor tried on the other mirror")
        self.assertEqual(self.up.active, "https://rutracker.org")
        self.assertEqual(self.up._failures, 0)


class ChallengeThroughExitTest(_Configured):
    def setUp(self) -> None:
        super().setUp()
        self.override(STATE_PATH=os.path.join(os.path.dirname(config.LEASE_STATE_PATH), "session.json"))
        self.solvable: set[str] = set()
        self.solved: list[str] = []
        self.error = "Timeout after 60.0 seconds"
        self.route_router = self.started()
        self.api.reply = lease(B)
        self.up = Upstream(self.route_router)
        self.session = RuTrackerSession(self.up, self)

    def solve(self, url: str) -> tuple[dict[str, str], str]:
        mirror = url.split("/forum/")[0]
        self.solved.append(mirror)
        if mirror not in self.solvable:
            raise ChallengeUnsolved(self.error)
        return {"cf_clearance": "C"}, "UA"

    def destroy(self) -> None:
        pass

    def refresh(self) -> str | None:
        return self.session.refresh_clearance(path="/forum/tracker.php", demote=True)

    def posts(self) -> list[str]:
        return [path for method, path, _, _ in self.api.calls if method == "POST"]

    def test_no_mirror_passing_gives_up_the_exit(self) -> None:
        self.assertIsNone(self.refresh())
        self.assertEqual(self.route_router.current().exit, A)
        self.assertEqual(self.posts(), [])
        self.assertIsNone(self.refresh())
        self.assertEqual(self.solved, [ORG, NET])
        # the pool answered the report with another exit
        self.assertEqual(self.posts(), ["/sessions/rutracker/slow"])
        self.assertEqual(self.events[1:], [(A, None), (None, B)])
        self.assertIn(A, self.route_router._blocks)
        # no cooldown is left: the new exit starts with the preferred mirror
        self.assertEqual(self.up.active, ORG)
        self.assertEqual(self.up._demoted_at, 0.0)

    def test_a_cooldown_begun_on_another_exit_does_not_keep_a_bad_one(self) -> None:
        self.assertIsNone(self.refresh())  # ORG fails through A, its cooldown begins
        self.route_router.refresh()  # the pool moves the lease to B
        self.assertEqual(self.route_router.current().exit, B)
        self.assertIsNone(self.refresh())  # NET fails through B
        self.assertEqual(self.route_router.current().exit, B, "ORG has not been tried through B")
        self.assertEqual(self.up.active, ORG)
        self.api.reply = lease(A)
        self.assertIsNone(self.refresh())
        self.assertEqual(self.solved, [ORG, NET, ORG])
        self.assertEqual(self.posts(), ["/sessions/rutracker/slow"])
        self.assertIn(B, self.route_router._blocks)
        self.assertEqual(self.route_router.current().exit, A)

    def test_a_cooldown_begun_on_the_same_exit_is_kept(self) -> None:
        self.refresh()  # ORG fails through A
        self.answer("/forum/tracker.php?nm=x")  # NET serves searches
        self.refresh()  # NET fails once
        self.assertEqual(self.up.active, NET)

    def test_a_cooldown_begun_by_connection_failures_is_kept(self) -> None:
        for _ in range(config.MIRROR_FAIL_THRESHOLD):
            self.up._note_failure(ORG)
        self.refresh()
        self.assertEqual(self.solved, [NET])
        self.assertEqual(self.up.active, NET)

    def test_a_solve_begun_on_a_left_exit_does_not_end_the_cooldown(self) -> None:
        old = self.route_router.current()
        self.route_router.refresh()
        self.assertEqual(self.route_router.current().exit, B)
        self.refresh()  # ORG fails through B
        self.up.challenge_failed(NET, old)
        self.assertEqual(self.up.active, NET)

    def test_an_exit_cloudflare_holds_back_is_blocked_for_an_hour(self) -> None:
        self.api.reply = lease(A)
        self.refresh()
        self.refresh()
        self.assertEqual(self.route_router._blocks[A][0], 3600)
        self.now += 3599
        self.route_router.refresh()
        self.assertFalse(self.route_router.current().is_pool)
        self.now += 1
        self.route_router.refresh()
        self.assertEqual(self.route_router.current().exit, A)

    def test_the_fallback_is_socks5_while_the_pool_keeps_the_exit(self) -> None:
        self.api.reply = lease(A)
        self.refresh()
        self.refresh()
        self.assertIs(self.route_router.current(), self.route_router.vpn)
        self.assertEqual(self.posts(), ["/sessions/rutracker/slow"])

    def test_one_mirror_passing_keeps_the_exit(self) -> None:
        self.solvable = {NET}
        self.assertIsNone(self.refresh())
        self.assertEqual(self.refresh(), NET)
        self.solvable = set()
        # the pass cleared the earlier failure of ORG, so NET alone is not enough
        self.assertIsNone(self.refresh())
        self.assertEqual(self.route_router.current().exit, A)
        self.assertEqual(self.posts(), [])

    def answer(self, path: str, status: int = 200) -> None:
        response = requests.Response()
        response.status_code = status
        response._content = b"<html></html>"
        with mock.patch.object(self.up, "_send", return_value=response):
            self.up.request("GET", path)

    def test_a_page_served_by_a_mirror_clears_earlier_failures(self) -> None:
        self.refresh()  # ORG fails
        self.answer("/forum/tracker.php?nm=x")  # NET serves searches
        self.refresh()  # one failure on NET
        self.assertEqual(self.solved, [ORG, NET])
        self.assertEqual(self.route_router.current().exit, A)
        self.assertEqual(self.posts(), [])

    def test_index_page_and_errors_do_not_clear_failures(self) -> None:
        self.refresh()
        self.answer("/forum/index.php")
        self.answer("/forum/tracker.php", status=403)
        self.refresh()
        self.assertEqual(self.posts(), ["/sessions/rutracker/slow"])

    def test_a_browser_fault_only_demotes_the_mirror(self) -> None:
        self.error = "Error solving the challenge. Message: invalid session id"
        self.refresh()
        self.assertEqual(self.up.active, NET)
        self.refresh()
        self.assertEqual(self.route_router.current().exit, A)
        self.assertEqual(self.posts(), [])

    def test_a_cloudflare_block_gives_up_the_exit(self) -> None:
        self.error = "Error solving the challenge. Cloudflare has BLOCKED this request."
        self.refresh()
        self.refresh()
        self.assertEqual(self.posts(), ["/sessions/rutracker/slow"])

    def test_through_socks5_only_the_mirror_is_demoted(self) -> None:
        self.api.reply = lease(A, state="lost")
        self.route_router.refresh()
        self.refresh()
        self.refresh()
        self.assertEqual(self.solved, [ORG, NET])
        self.assertEqual(self.up.active, NET)
        self.assertGreater(self.up._demoted_at, 0.0)
        self.assertEqual(self.posts(), [])
        self.assertEqual(self.route_router._blocks, {})


if __name__ == "__main__":
    unittest.main()
