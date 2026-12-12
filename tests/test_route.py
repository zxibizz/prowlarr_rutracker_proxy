"""Offline checks for route selection, the anonymous probes and the FlareSolverr relay."""

from __future__ import annotations

import base64
import io
import json
import os
import socket
import tempfile
import threading
import unittest

os.environ.setdefault("RUTRACKER_MIRRORS", "https://rutracker.org,https://rutracker.net")
os.environ.setdefault("SOCKS5_URL", "")

import requests  # noqa: E402
from requests.adapters import BaseAdapter  # noqa: E402

from proxy import config, relay  # noqa: E402
from proxy.route import Route, Router, anonymous_session, probe  # noqa: E402
from proxy.upstream import Upstream  # noqa: E402

POOL = "http://pool.test:8080"


class _Configured(unittest.TestCase):
    """Turn the pool on and keep route.json in a temporary directory."""

    overrides: dict = {}

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        values = {
            "POOL_URL": POOL,
            "POOL_CANDIDATES": 3,
            "ROUTE_PATH": os.path.join(tmp.name, "route.json"),
            "ROUTE_SLOW_STREAK": 3,
            "ROUTE_SLOW_SECONDS": 8.0,
            "ROUTE_FAIL_STREAK": 2,
            "ROUTE_RESELECT_SECONDS": 1800.0,
            "ROUTE_RETRY_SECONDS": 600.0,
            "ROUTE_KEEP_MARGIN": 1.5,
        }
        values.update(self.overrides)
        for name, value in values.items():
            self.addCleanup(setattr, config, name, getattr(config, name))
            setattr(config, name, value)
        self.now = 10_000.0

    def clock(self) -> float:
        return self.now


class _Recorder(BaseAdapter):
    """Answers like the tracker and keeps every request it was sent."""

    def __init__(self, sent: list, proxies: list) -> None:
        super().__init__()
        self.sent = sent
        self.proxies_seen = proxies

    def send(self, request, stream=False, timeout=None, verify=True, cert=None, proxies=None):
        self.sent.append(request)
        self.proxies_seen.append(proxies)
        response = requests.Response()
        response.request = request
        response.url = request.url
        response.status_code = 200
        response.headers["Set-Cookie"] = "bb_guid=GUEST; path=/"
        if request.url.endswith("/cdn-cgi/trace"):
            response._content = b"fl=1\nip=203.0.113.7\ncolo=FRA\nloc=DE\n"
        else:
            response._content = b"<html>guest</html>"
        response.raw = io.BytesIO(response._content)
        return response

    def close(self) -> None:
        pass


class ProbeIsAnonymousTest(_Configured):
    """Choosing a route must never show the account to the tracker."""

    def test_probe_sends_no_cookies_or_credentials(self) -> None:
        sent, proxies = [], []

        def factory(route):
            session = anonymous_session(route)
            session.mount("https://", _Recorder(sent, proxies))
            return session

        route = Route.pool("rt-test")
        latency = probe(route, "https://rutracker.org", session_factory=factory)

        self.assertGreaterEqual(latency, 0)
        self.assertEqual(route.exit_ip, "203.0.113.7")
        self.assertEqual(route.colo, "FRA")
        self.assertEqual(
            [request.url for request in sent],
            [
                "https://rutracker.org/cdn-cgi/trace",
                "https://rutracker.org/forum/index.php",
                # again over a new connection: the exit must not change
                "https://rutracker.org/cdn-cgi/trace",
            ],
        )
        for request in sent:
            # The trace answered with Set-Cookie; the jar must not hand it on.
            self.assertNotIn("Cookie", request.headers)
            self.assertNotIn("Authorization", request.headers)
            self.assertEqual(request.method, "GET")
            self.assertIsNone(request.body)
        # Through the sticky session, i.e. the address being measured.
        self.assertEqual(proxies[0]["https"], "http://rt-test:x@pool.test:8080")

    def _pinned_probe(self, trace: bytes) -> Route:
        def factory(route):
            session = anonymous_session(route)
            recorder = _Recorder([], [])
            original = recorder.send

            def send(request, **kwargs):
                response = original(request, **kwargs)
                if request.url.endswith("/cdn-cgi/trace"):
                    response._content = trace
                    response.raw = io.BytesIO(trace)
                return response

            recorder.send = send
            session.mount("https://", recorder)
            return session

        route = Route.pool("rt-pin", egress="203.0.113.7")
        self.assertEqual(route.proxy_url, "http://rt-pin:egress=203.0.113.7@pool.test:8080")
        probe(route, "https://rutracker.org", session_factory=factory)
        return route

    def test_pinned_session_on_its_address_passes(self) -> None:
        self.assertEqual(self._pinned_probe(b"ip=203.0.113.7\ncolo=FRA\n").exit_ip, "203.0.113.7")

    def test_pinned_session_on_another_address_fails(self) -> None:
        with self.assertRaises(OSError):
            self._pinned_probe(b"ip=198.51.100.1\ncolo=AMS\n")

    def test_rotating_gateway_fails(self) -> None:
        exits = iter([b"ip=203.0.113.7\n", b"ip=203.0.113.99\n"])

        def factory(route):
            session = anonymous_session(route)
            recorder = _Recorder([], [])
            trace = next(exits)
            original = recorder.send

            def send(request, **kwargs):
                response = original(request, **kwargs)
                if request.url.endswith("/cdn-cgi/trace"):
                    response._content = trace
                    response.raw = io.BytesIO(trace)
                return response

            recorder.send = send
            session.mount("https://", recorder)
            return session

        with self.assertRaises(OSError):
            probe(Route.pool("rt-rot"), "https://rutracker.org", session_factory=factory)

    def test_trace_without_address_fails(self) -> None:
        with self.assertRaises(OSError):
            self._pinned_probe(b"colo=AMS\n")

    def test_selection_never_uses_the_account_session(self) -> None:
        up = Upstream(Router(probe_fn=lambda route, mirror: 1.0, background=False))
        before = dict(up.session.cookies)
        up.router.select("test")
        self.assertEqual(dict(up.session.cookies), before)


class _FakeProbe:
    """Latency per candidate in creation order: pool candidates, then the VPN."""

    def __init__(self, pool: list, vpn=None, keep=None, exits=None) -> None:
        self.pool = list(pool)
        self.vpn = vpn
        self.keep = keep
        self.exits = list(exits or [])
        self.seen: list[Route] = []
        self.lock = threading.Lock()

    def __call__(self, route: Route, mirror: str) -> float:
        with self.lock:
            self.seen.append(route)
        if not route.is_pool:
            value = self.vpn
        elif self.keep is not None and route.name == self.keep[0]:
            value = self.keep[1]
        else:
            index = self._index(route)
            value = self.pool[index]
            if self.exits:
                route.exit_ip = self.exits[index]
        if value is None:
            raise requests.ConnectionError("dead")
        route.latency = value
        return value

    def _index(self, route: Route) -> int:
        with self.lock:
            pools = [r for r in self.seen if r.is_pool and (self.keep is None or r.name != self.keep[0])]
        return pools.index(route)


class SelectionTest(_Configured):
    def _router(self, fake) -> Router:
        return Router(probe_fn=fake, clock=self.clock, background=False)

    def _run(self, router: Router, keep=None) -> Route:
        # Probes run in threads; make the order deterministic by probing in sequence.
        import proxy.route as module

        original = module.ThreadPoolExecutor

        class Serial:
            def __init__(self, max_workers=None):
                pass

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

            def map(self, fn, items):
                return [fn(item) for item in items]

        module.ThreadPoolExecutor = Serial
        try:
            return router.select("test", keep)
        finally:
            module.ThreadPoolExecutor = original

    def test_fastest_pool_session_wins(self) -> None:
        router = self._router(_FakeProbe([3.0, 0.9, 2.0], vpn=None))
        chosen = self._run(router)
        self.assertTrue(chosen.is_pool)
        self.assertEqual(chosen.latency, 0.9)
        self.assertIs(router.current(), chosen)
        self.assertEqual(router.switches, 1)

    def test_nothing_alive_means_socks5(self) -> None:
        router = self._router(_FakeProbe([None, None, None], vpn=None))
        self.assertIs(self._run(router), router.vpn)
        self.assertEqual(router.switches, 0)

    def test_socks5_kept_when_about_as_fast(self) -> None:
        router = self._router(_FakeProbe([1.5, 2.0, 3.0], vpn=2.5))
        self.assertIs(self._run(router), router.vpn)

    def test_current_session_kept_within_margin(self) -> None:
        keep = Route.pool("rt-keep")
        router = self._router(_FakeProbe([0.8, 3.0, 3.0], vpn=None, keep=("pool:rt-keep", 2.0)))
        self.assertIs(self._run(router, keep), keep)

    def test_current_session_dropped_when_much_slower(self) -> None:
        keep = Route.pool("rt-keep")
        router = self._router(_FakeProbe([0.8, 3.0, 3.0], vpn=None, keep=("pool:rt-keep", 6.0)))
        chosen = self._run(router, keep)
        self.assertIsNot(chosen, keep)
        self.assertEqual(chosen.latency, 0.8)

    def test_chosen_session_is_pinned_to_its_exit(self) -> None:
        router = self._router(_FakeProbe([3.0, 0.9, 2.0], vpn=None, exits=["a", "b", "c"]))
        chosen = self._run(router)
        self.assertEqual(chosen.egress, "b")
        self.assertTrue(chosen.proxy_url.endswith(":egress=b@pool.test:8080"), chosen.proxy_url)
        self.assertIs(router.current(), chosen)

    def test_listeners_run_outside_the_lock(self) -> None:
        router = self._router(_FakeProbe([0.9, 3.0, 3.0], vpn=None, exits=["a", "b", "c"]))
        seen = []
        # current() takes the lock: this would deadlock if listeners ran under it.
        router.on_switch(lambda previous, current: seen.append((previous.name, router.current().name)))
        chosen = self._run(router)
        self.assertEqual(seen, [("vpn", chosen.name)])

    def test_choice_is_saved_and_checked_first_after_restart(self) -> None:
        router = self._router(_FakeProbe([3.0, 0.9, 2.0], vpn=None, exits=["a", "b", "c"]))
        chosen = self._run(router)
        with open(config.ROUTE_PATH, encoding="utf-8") as handle:
            state = json.load(handle)
        self.assertEqual(state["session"], chosen.session_name)
        self.assertEqual(state["exit_ip"], "b")
        restored = Router(probe_fn=lambda r, m: 1.0, background=False)._load()
        self.assertEqual(restored.name, chosen.name)
        self.assertEqual(restored.egress, "b")


class NoteTest(_Configured):
    def _router(self, probe_fn=None) -> Router:
        probe_fn = probe_fn or (lambda route, mirror: (_ for _ in ()).throw(requests.ConnectionError("dead")))
        return Router(probe_fn=probe_fn, clock=self.clock, background=False)

    def _on_pool(self, router: Router) -> Route:
        route = Route.pool("rt-now")
        with router._lock:
            router._switch_locked(route, "test")
        router._last_selection = self.now
        return route

    def test_slow_requests_reselect_only_when_due(self) -> None:
        calls = []
        router = self._router(lambda route, mirror: calls.append(route) or (_ for _ in ()).throw(OSError("x")))
        route = self._on_pool(router)
        for _ in range(5):
            router.note(route, elapsed=20.0)
        self.assertEqual(calls, [], "a re-check right after a selection would only churn addresses")

        self.now += config.ROUTE_RESELECT_SECONDS + 1
        for _ in range(3):
            router.note(route, elapsed=20.0)
        self.assertTrue(calls)
        # Every candidate failed, but the current one was among them: SOCKS5 now.
        self.assertIs(router.current(), router.vpn)

    def test_fast_request_resets_the_streak(self) -> None:
        router = self._router()
        route = self._on_pool(router)
        self.now += config.ROUTE_RESELECT_SECONDS + 1
        router.note(route, elapsed=20.0)
        router.note(route, elapsed=20.0)
        router.note(route, elapsed=1.0)
        router.note(route, elapsed=20.0)
        self.assertIs(router.current(), route)

    def test_failures_fall_back_to_socks5(self) -> None:
        router = self._router()
        route = self._on_pool(router)
        self.assertFalse(router.note(route, failed=True))
        self.assertTrue(router.note(route, failed=True))
        self.assertIs(router.current(), router.vpn)

    def test_new_pool_address_at_most_once_per_floor(self) -> None:
        calls = []
        router = self._router(lambda route, mirror: calls.append(route) or (_ for _ in ()).throw(OSError("x")))
        route = self._on_pool(router)
        router.note(route, failed=True)
        router.note(route, failed=True)
        self.assertIs(router.current(), router.vpn)
        self.assertEqual(calls, [], "a fresh address right after losing one")

        self.now += config.ROUTE_RETRY_SECONDS + 1
        for _ in range(3):
            router.note(router.vpn, elapsed=20.0)
        self.assertEqual(calls, [], "the floor counts from the last move to a pool address")

        self.now += config.ROUTE_RESELECT_SECONDS
        router.note(router.vpn, elapsed=20.0)
        self.assertTrue(calls)

    def _pinned_router(self, trace_fn) -> tuple[Router, Route]:
        router = Router(probe_fn=lambda r, m: (_ for _ in ()).throw(OSError("x")), clock=self.clock,
                        background=False, trace_fn=trace_fn)
        route = Route.pool("rt-pin", egress="203.0.113.7")
        with router._lock:
            router._switch_locked(route, "test")
        router._last_selection = self.now
        return router, route

    def test_verify_keeps_a_session_on_its_address(self) -> None:
        router, route = self._pinned_router(lambda r, m: "203.0.113.7")
        router.verify()
        self.assertIs(router.current(), route)

    def test_verify_leaves_a_session_that_moved(self) -> None:
        router, route = self._pinned_router(lambda r, m: "198.51.100.1")
        router.verify()
        self.assertIs(router.current(), router.vpn)

    def test_verify_failures_count_like_request_failures(self) -> None:
        router, route = self._pinned_router(lambda r, m: (_ for _ in ()).throw(requests.ConnectionError("refused")))
        router.verify()
        self.assertIs(router.current(), route)
        router.verify()
        self.assertIs(router.current(), router.vpn)

    def test_stale_route_is_ignored(self) -> None:
        router = self._router()
        route = self._on_pool(router)
        other = Route.pool("rt-old")
        self.assertFalse(router.note(other, failed=True))
        self.assertFalse(router.note(other, failed=True))
        self.assertIs(router.current(), route)


class _Fail(BaseAdapter):
    def __init__(self, calls):
        super().__init__()
        self.calls = calls

    def send(self, request, **kwargs):
        self.calls.append("pool")
        raise requests.ConnectionError("pool gave out")

    def close(self):
        pass


class _Ok(BaseAdapter):
    def __init__(self, calls):
        super().__init__()
        self.calls = calls

    def send(self, request, **kwargs):
        self.calls.append("vpn")
        response = requests.Response()
        response.status_code = 200
        response._content = b"ok"
        response.url = request.url
        response.request = request
        return response

    def close(self):
        pass


class UpstreamOnRouteTest(_Configured):
    overrides = {"ROUTE_FAIL_STREAK": 1, "REQUEST_DELAY": 0}

    def test_requests_use_the_route_and_fall_back(self) -> None:
        router = Router(probe_fn=lambda r, m: (_ for _ in ()).throw(OSError("x")), clock=self.clock, background=False)
        route = Route.pool("rt-now")
        with router._lock:
            router._switch_locked(route, "test")
        up = Upstream(router)
        self.assertEqual(up.session.proxies["https"], "http://rt-now:x@pool.test:8080")

        calls = []
        up._session_for(route).mount("https://", _Fail(calls))
        up._session_for(router.vpn).mount("https://", _Ok(calls))
        response = up.request("GET", "/forum/index.php")
        self.assertEqual(response.status, 200)
        self.assertEqual(calls, ["pool", "vpn"])
        self.assertIs(router.current(), router.vpn)
        # A pool failure is the route's fault, not the mirror's.
        self.assertEqual(up.active, "https://rutracker.org")

    def test_pool_failure_blames_no_mirror_and_post_is_not_resent(self) -> None:
        from proxy.upstream import RouteFailed

        router = Router(probe_fn=lambda r, m: (_ for _ in ()).throw(OSError("x")), clock=self.clock, background=False)
        route = Route.pool("rt-now")
        with router._lock:
            router._switch_locked(route, "test")
        up = Upstream(router)
        calls = []
        up._session_for(route).mount("https://", _Fail(calls))
        up._session_for(router.vpn).mount("https://", _Ok(calls))
        with self.assertRaises(RouteFailed):
            up.request("POST", "/forum/login.php", body=b"x=1")
        self.assertEqual(calls, ["pool"], "neither resent through SOCKS5 nor tried on the other mirror")
        self.assertEqual(up.active, "https://rutracker.org")
        self.assertEqual(up._failures, 0)


class _Echo:
    """A TCP server that echoes, standing in for the tracker behind a route."""

    def __init__(self) -> None:
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen()
        self.port = self.sock.getsockname()[1]
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self) -> None:
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._echo, args=(conn,), daemon=True).start()

    @staticmethod
    def _echo(conn) -> None:
        with conn:
            while True:
                data = conn.recv(4096)
                if not data:
                    return
                conn.sendall(data)

    def close(self) -> None:
        self.sock.close()


class RelayTest(unittest.TestCase):
    def setUp(self) -> None:
        self.echo = _Echo()
        self.addCleanup(self.echo.close)
        self.opened = []
        echo_port = self.echo.port
        opened = self.opened

        class StubRoute:
            name = "stub"

            def open_tunnel(self, host, port, timeout):
                opened.append((host, port))
                return socket.create_connection(("127.0.0.1", echo_port), timeout=timeout)

        class StubRouter:
            def current(self):
                return StubRoute()

        self.server = relay.RelayServer(("127.0.0.1", 0), StubRouter(), allowed=["rutracker.org", "challenges.cloudflare.com"])
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)

    def _ask(self, request: bytes) -> tuple[socket.socket, bytes]:
        sock = socket.create_connection(self.server.server_address, timeout=5)
        sock.sendall(request)
        head = b""
        while b"\r\n\r\n" not in head:
            chunk = sock.recv(1)
            if not chunk:
                break
            head += chunk
        return sock, head

    def test_allowed_connect_is_tunnelled(self) -> None:
        sock, head = self._ask(b"CONNECT static.rutracker.org:443 HTTP/1.1\r\nHost: static.rutracker.org:443\r\n\r\n")
        with sock:
            self.assertTrue(head.startswith(b"HTTP/1.1 200"), head)
            sock.sendall(b"hello")
            self.assertEqual(sock.recv(5), b"hello")
        self.assertEqual(self.opened, [("static.rutracker.org", 443)])

    def test_other_hosts_ports_and_methods_are_refused(self) -> None:
        for request, status in (
            (b"CONNECT example.com:443 HTTP/1.1\r\n\r\n", b"403"),
            (b"CONNECT evilrutracker.org:443 HTTP/1.1\r\n\r\n", b"403"),
            (b"CONNECT rutracker.org:80 HTTP/1.1\r\n\r\n", b"403"),
            (b"GET http://rutracker.org/ HTTP/1.1\r\n\r\n", b"405"),
        ):
            sock, head = self._ask(request)
            sock.close()
            self.assertIn(status, head.split(b"\r\n", 1)[0], request)
        self.assertEqual(self.opened, [])


class PoolTunnelTest(_Configured):
    def test_connect_names_the_sticky_session(self) -> None:
        listener = socket.socket()
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        self.addCleanup(listener.close)
        seen = {}

        def serve():
            conn, _ = listener.accept()
            with conn:
                data = b""
                while b"\r\n\r\n" not in data:
                    data += conn.recv(1024)
                seen["request"] = data
                conn.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
                conn.sendall(conn.recv(5))

        threading.Thread(target=serve, daemon=True).start()
        config.POOL_URL = f"http://127.0.0.1:{listener.getsockname()[1]}"
        with Route.pool("rt-abc").open_tunnel("rutracker.org", 443, 5) as sock:
            sock.sendall(b"hello")
            self.assertEqual(sock.recv(5), b"hello")
        request = seen["request"].decode()
        self.assertTrue(request.startswith("CONNECT rutracker.org:443 HTTP/1.1\r\n"))
        token = base64.b64encode(b"rt-abc:x").decode()
        self.assertIn(f"Proxy-Authorization: Basic {token}\r\n", request)


if __name__ == "__main__":
    unittest.main()
