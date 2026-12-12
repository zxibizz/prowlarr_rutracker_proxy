"""Offline checks of the lease router against a fake pool API on the loopback."""

from __future__ import annotations

import json
import logging
import os
import stat
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

os.environ.setdefault("RUTRACKER_MIRRORS", "https://rutracker.org,https://rutracker.net")
os.environ.setdefault("SOCKS5_URL", "")

import requests  # noqa: E402
from requests.adapters import BaseAdapter  # noqa: E402

from proxy import config  # noqa: E402
from proxy.lease import Route, Router  # noqa: E402
from proxy.upstream import RouteFailed, Upstream  # noqa: E402

TOKEN = "test-token-1234567890"
A, B, C = "203.0.113.1", "203.0.113.2", "203.0.113.3"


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
    return {"name": "rutracker", "state": state, "exit": exit, "reason": reason, "generation": generation}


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
            "probe_url": "https://rutracker.net/forum/index.php",
            "upstreams": ["awg-nl"],
            "prefer_upstream_margin": 1.5,
            "on_loss": "refuse",
            "prefer_egress": "",
            "min_switch_seconds": 1800,
            "max_switches_per_day": 4,
            "ttl": 1800,
        })
        route = router.current()
        self.assertTrue(route.is_pool)
        self.assertEqual(route.exit, A)
        self.assertEqual(route.proxy_url, f"http://rutracker:egress={A}@pool.test:8080")
        self.assertEqual(self.events, [(None, A)])
        self.assertEqual(self.saved(), {"exit": A, "switches": []})
        self.assertEqual(stat.S_IMODE(os.stat(config.LEASE_STATE_PATH).st_mode), 0o600)
        status = router.status()
        self.assertEqual((status["exit"], status["state"], status["generation"]), (A, "active", 1))
        self.assertEqual(status["last_put"], {"at": int(self.now), "result": "ok"})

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
        self.assertEqual(self.saved(), {"exit": B, "switches": [self.now]})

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
        # The exit already taken is not a change.
        self.api.reply = lease(B)
        router.refresh()
        self.assertEqual(router.current().exit, B)
        self.now += 86401
        self.api.reply = lease(C)
        router.refresh()
        self.assertEqual(router.current().exit, C)

    def test_lost_unavailable_and_deleted_mean_socks5(self) -> None:
        for state in ("lost", "unavailable", "deleted"):
            with self.subTest(state):
                router = self.started()
                self.events.clear()
                self.api.reply = lease(None, state=state, reason="gone")
                router.refresh()
                self.assertIs(router.current(), router.vpn)
                self.assertEqual(self.events, [(A, None)])
                status = router.status()
                self.assertEqual((status["state"], status["reason"], status["exit"]), (state, "gone", None))
                # The same exit again: back, and not a change.
                self.api.reply = lease(A)
                router.refresh()
                self.assertEqual(router.current().exit, A)
                self.assertEqual(router.status()["switches_24h"], 0)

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
    def test_fail_streak_falls_back_and_asks_again(self) -> None:
        router = self.started()
        route = router.current()
        self.assertFalse(router.note(route, failed=True))
        self.assertTrue(router.note(route, failed=True))
        self.assertIs(router.current(), router.vpn)
        self.assertEqual([call[0] for call in self.api.calls], ["PUT", "PUT"])
        # The pool still names the exit that just failed: not taken back yet.
        self.assertEqual(self.events[-1], (A, None))
        self.now += 301
        router.refresh()
        self.assertEqual(router.current().exit, A)

    def test_extra_put_takes_a_new_exit_and_is_rate_limited(self) -> None:
        router = self.started()
        self.api.reply = lease(B)
        route = router.current()
        router.note(route, failed=True)
        self.assertTrue(router.note(route, failed=True))
        self.assertEqual(router.current().exit, B)
        self.now += 59
        route = router.current()
        router.note(route, failed=True)
        self.assertTrue(router.note(route, failed=True))
        self.assertEqual(len(self.api.calls), 2)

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
        self.assertEqual(self.up.session.proxies["https"], f"http://rutracker:egress={A}@pool.test:8080")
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


if __name__ == "__main__":
    unittest.main()
