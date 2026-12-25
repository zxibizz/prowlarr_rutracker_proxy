"""FlareSolverr on a pool lease, clearance reset on a new exit, and the login rate limit."""

from __future__ import annotations

import json
import os
import stat
import tempfile
import threading
import time
import unittest
from types import SimpleNamespace

os.environ.setdefault("RUTRACKER_MIRRORS", "https://rutracker.org,https://rutracker.net")
os.environ.setdefault("SOCKS5_URL", "")

from proxy import config  # noqa: E402
from proxy.flaresolverr import ChallengeUnsolved, FlareSolverr, FlareSolverrError  # noqa: E402
from proxy.session import CaptchaRequired, LoginFailed, RuTrackerSession  # noqa: E402
from proxy.upstream import Upstream  # noqa: E402

POOL_LEASE_PORT = "http://pool.test:8090"
POOL_HOST = "pool.test"


def lease(exit_ip: str | None, port: int | None = 8090) -> SimpleNamespace:
    return SimpleNamespace(
        name=f"lease:{exit_ip}", is_pool=True, exit=exit_ip, port=port, proxy_url="http://pool.test:8080"
    )


SOCKS = SimpleNamespace(name="socks5", is_pool=False, exit=None, proxy_url="socks5h://tunnel.test:1080")


class ConfigCase(unittest.TestCase):
    def override(self, **values) -> None:
        for name, value in values.items():
            had = hasattr(config, name)
            original = getattr(config, name, None)
            setattr(config, name, value)
            if had:
                self.addCleanup(setattr, config, name, original)
            else:
                self.addCleanup(delattr, config, name)


class ProxyBlockTest(ConfigCase):
    def setUp(self) -> None:
        self.override(FLARESOLVERR_LEASE_PROXY_HOST=POOL_HOST, SOCKS5_URL="socks5h://tunnel.test:1080")

    def test_lease_route_uses_the_pool_lease_port_without_a_login(self) -> None:
        solver = FlareSolverr(route_fn=lambda: lease("203.0.113.7"))
        self.assertEqual(solver._proxy_block(), {"url": POOL_LEASE_PORT})

    def test_socks_route_uses_socks5(self) -> None:
        solver = FlareSolverr(route_fn=lambda: SOCKS)
        self.assertEqual(solver._proxy_block(), {"url": "socks5://tunnel.test:1080"})

    def test_a_lease_without_a_port_or_a_host_is_refused(self) -> None:
        with self.assertRaisesRegex(FlareSolverrError, "no browser port"):
            FlareSolverr(route_fn=lambda: lease("203.0.113.7", None))._proxy_block()
        self.override(FLARESOLVERR_LEASE_PROXY_HOST="")
        with self.assertRaisesRegex(FlareSolverrError, "no browser port"):
            FlareSolverr(route_fn=lambda: lease("203.0.113.7"))._proxy_block()

    def test_without_route_fn_it_is_socks5_as_before(self) -> None:
        self.assertEqual(FlareSolverr()._proxy_block(), {"url": "socks5://tunnel.test:1080"})
        self.override(SOCKS5_URL="")
        self.assertIsNone(FlareSolverr()._proxy_block())


class SessionPerExitTest(ConfigCase):
    def setUp(self) -> None:
        self.override(
            FLARESOLVERR_LEASE_PROXY_HOST=POOL_HOST,
            SOCKS5_URL="socks5h://tunnel.test:1080",
            FLARESOLVERR_URL="http://flaresolverr.test:8191",
            FLARESOLVERR_ENABLED=True,
            FLARESOLVERR_SESSION_TTL_MINUTES=30,
        )
        self.route = lease("203.0.113.7")
        self.posts: list[dict] = []

    def solver(self, route_fn) -> FlareSolverr:
        solver = FlareSolverr(route_fn=route_fn)

        def post(payload: dict) -> dict:
            self.posts.append(payload)
            return {"status": "ok", "solution": {"cookies": [{"name": "cf_clearance", "value": "x"}], "userAgent": "UA"}}

        solver._post = post
        return solver

    def commands(self) -> list[str]:
        return [payload["cmd"] for payload in self.posts]

    def test_a_new_exit_gets_a_new_browser_session(self) -> None:
        solver = self.solver(lambda: self.route)
        solver.solve("https://rutracker.org/forum/index.php")
        first = solver._session_id
        self.assertEqual(self.posts[0]["proxy"], {"url": POOL_LEASE_PORT})

        solver.solve("https://rutracker.org/forum/index.php")
        self.assertEqual(self.commands(), ["sessions.create", "request.get", "request.get"])

        self.route = lease("198.51.100.9")
        solver.solve("https://rutracker.org/forum/index.php")
        self.assertEqual(
            self.commands()[3:], ["sessions.destroy", "sessions.create", "request.get"]
        )
        self.assertEqual(self.posts[3]["session"], first)
        self.assertNotEqual(solver._session_id, first)
        self.assertEqual(self.posts[4]["proxy"], {"url": POOL_LEASE_PORT})
        self.assertEqual(self.posts[5]["session"], solver._session_id)

    def test_a_new_lease_port_gets_a_new_browser_session(self) -> None:
        solver = self.solver(lambda: self.route)
        solver.solve("https://rutracker.org/forum/index.php")
        self.route.port = 8091  # the router updates the current route in place
        solver.solve("https://rutracker.org/forum/index.php")
        self.assertEqual(self.commands()[2:], ["sessions.destroy", "sessions.create", "request.get"])
        self.assertEqual(self.posts[3]["proxy"], {"url": "http://pool.test:8091"})

    def test_lease_to_socks5_also_replaces_the_session(self) -> None:
        solver = self.solver(lambda: self.route)
        solver.solve("https://rutracker.org/forum/index.php")
        self.route = SOCKS
        solver.solve("https://rutracker.org/forum/index.php")
        self.assertEqual(self.commands(), ["sessions.create", "request.get", "sessions.destroy", "sessions.create", "request.get"])
        self.assertEqual(self.posts[3]["proxy"], {"url": "socks5://tunnel.test:1080"})

    def test_a_restored_lease_without_a_port_never_reaches_flaresolverr(self) -> None:
        self.route = lease("203.0.113.7", None)
        for socks in ("", "socks5h://tunnel.test:1080"):
            for ttl in (0, 30):
                with self.subTest(socks=socks, ttl=ttl):
                    self.override(SOCKS5_URL=socks, FLARESOLVERR_SESSION_TTL_MINUTES=ttl)
                    solver = self.solver(lambda: self.route)
                    with self.assertRaisesRegex(FlareSolverrError, "no browser port"):
                        solver.solve("https://rutracker.org/forum/index.php")
                    self.assertEqual(self.posts, [])

    def test_a_solve_without_a_clearance_cookie_is_a_failure(self) -> None:
        solver = self.solver(lambda: self.route)
        for message, cookies, fails in (
            ("Challenge solved!", [], True),
            ("Challenge solved!", ["bb_guid"], True),
            ("Challenge solved!", ["cf_clearance"], False),
            ("Challenge solved!", ["__ddg1_"], False),
            ("Challenge not detected!", [], False),
        ):
            with self.subTest(message=message, cookies=cookies):
                solver._post = lambda payload: {
                    "status": "ok",
                    "message": message,
                    "solution": {"cookies": [{"name": name, "value": "x"} for name in cookies], "userAgent": "UA"},
                }
                if not fails:
                    self.assertEqual(set(solver.solve("https://rutracker.org/forum/tracker.php")[0]), set(cookies))
                    continue
                with self.assertRaises(ChallengeUnsolved) as caught:
                    solver.solve("https://rutracker.org/forum/tracker.php")
                self.assertTrue(caught.exception.blames_exit)

    def test_without_route_fn_the_session_is_kept(self) -> None:
        solver = self.solver(None)
        solver.solve("https://rutracker.org/forum/index.php")
        solver.solve("https://rutracker.org/forum/index.php")
        self.assertEqual(self.commands(), ["sessions.create", "request.get", "request.get"])
        self.assertEqual(self.posts[0]["proxy"], {"url": "socks5://tunnel.test:1080"})

    @unittest.skipIf("FLARESOLVERR_SESSION_TTL_MINUTES" in os.environ, "the default is overridden")
    def test_by_default_there_is_no_session_and_every_solve_carries_the_proxy(self) -> None:
        self.doCleanups()  # back to the configured TTL
        self.assertEqual(config.FLARESOLVERR_SESSION_TTL_MINUTES, 0)
        self.override(FLARESOLVERR_LEASE_PROXY_HOST=POOL_HOST, FLARESOLVERR_ENABLED=True,
                      FLARESOLVERR_URL="http://flaresolverr.test:8191")
        solver = self.solver(lambda: self.route)
        solver.solve("https://rutracker.org/forum/index.php")
        solver.solve("https://rutracker.org/forum/index.php")
        self.assertEqual(self.commands(), ["request.get", "request.get"])
        self.assertEqual([post["proxy"] for post in self.posts], [{"url": POOL_LEASE_PORT}] * 2)


class SessionCase(ConfigCase):
    def make_session(self) -> RuTrackerSession:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.override(USERNAME="user", PASSWORD="pw", STATE_PATH=os.path.join(tmp.name, "session.json"))
        return RuTrackerSession(Upstream(), SimpleNamespace(solve=None, destroy=lambda: None))


class ForgetClearanceTest(SessionCase):
    def test_drops_clearance_and_keeps_the_login(self) -> None:
        session = self.make_session()
        session.bb_session = "bb"
        session.user_agent = "UA/1"
        session.cf_cookies = {"cf_clearance": "c"}
        session.cf_by_mirror = {"https://rutracker.org": {"cf_clearance": "c"}}
        session.clearance_mirror = "https://rutracker.org"

        session.forget_clearance()

        self.assertEqual((session.cf_cookies, session.cf_by_mirror, session.clearance_mirror), ({}, {}, None))
        self.assertEqual((session.bb_session, session.user_agent), ("bb", "UA/1"))
        with open(config.STATE_PATH, encoding="utf-8") as handle:
            state = json.load(handle)
        self.assertEqual(state["bb_session"], "bb")
        self.assertEqual(state["user_agent"], "UA/1")
        self.assertEqual((state["cf_cookies"], state["cf_by_mirror"], state["clearance_mirror"]), ({}, {}, None))


class LoginRateTest(SessionCase):
    def setUp(self) -> None:
        self.override(LOGIN_MIN_INTERVAL_SECONDS=600)
        self.session = self.make_session()
        self.calls: list[str | None] = []
        self.outcome: Exception | None = LoginFailed("login rejected")

        def login(captcha_code: str | None = None, attempt: int = 1) -> None:
            self.calls.append(captcha_code)
            if self.outcome is not None:
                raise self.outcome
            self.session.bb_session = "bb"

        def no_network(*args, **kwargs):
            raise AssertionError("a held-back login must not touch the network")

        self.session._login = login
        self.session.upstream.request = no_network

    def test_a_failed_login_moves_the_generation(self) -> None:
        seen = self.session.generation
        with self.assertRaises(LoginFailed):
            self.session.relogin(seen)
        self.assertEqual(self.session.generation, seen + 1)
        # A caller that queued behind the failed attempt does not repeat it.
        self.session.relogin(seen)
        self.assertEqual(self.calls, [None])

    def test_a_second_attempt_within_the_interval_is_held_back(self) -> None:
        with self.assertRaises(LoginFailed):
            self.session.relogin()
        with self.assertRaises(LoginFailed) as caught:
            self.session.relogin(self.session.generation)
        self.assertEqual(self.calls, [None])
        self.assertIn("LOGIN_MIN_INTERVAL_SECONDS", self.session.last_error)
        self.assertIn("login rejected", self.session.last_error)
        self.assertEqual(str(caught.exception), self.session.last_error)

    def test_a_success_also_starts_the_interval(self) -> None:
        self.outcome = None
        self.session.relogin()
        with self.assertRaises(LoginFailed):
            self.session.relogin()
        self.assertEqual(self.calls, [None])

    def test_after_the_interval_the_next_attempt_goes_through(self) -> None:
        with self.assertRaises(LoginFailed):
            self.session.relogin()
        self.session._last_login_attempt -= 601
        self.outcome = None
        self.session.relogin()
        self.assertEqual(self.calls, [None, None])
        self.assertEqual(self.session.bb_session, "bb")

    def test_a_captcha_answer_is_not_limited(self) -> None:
        self.outcome = CaptchaRequired("captcha")
        with self.assertRaises(CaptchaRequired):
            self.session.relogin()
        self.session.pending_captcha = {"cap_sid": "s"}
        # Automatic attempts keep pointing at the captcha without asking again.
        with self.assertRaises(CaptchaRequired):
            self.session.relogin()
        self.outcome = None
        self.session.relogin(captcha_code="1234")
        self.assertEqual(self.calls, [None, "1234"])

    def test_a_code_without_a_pending_captcha_is_limited(self) -> None:
        with self.assertRaises(LoginFailed):
            self.session.relogin(captcha_code="1234")
        for code in ("1234", "5678"):
            with self.assertRaises(LoginFailed):
                self.session.relogin(captcha_code=code)
        self.assertEqual(self.calls, ["1234"])
        self.assertIn("LOGIN_MIN_INTERVAL_SECONDS", self.session.last_error)

    def test_an_empty_code_with_a_pending_captcha_is_limited(self) -> None:
        self.outcome = CaptchaRequired("captcha")
        with self.assertRaises(CaptchaRequired):
            self.session.relogin()
        self.session.pending_captcha = {"cap_sid": "s"}
        with self.assertRaises(CaptchaRequired):
            self.session.relogin(captcha_code="")
        self.assertEqual(self.calls, [None])


class CaptchaGoneTest(SessionCase):
    def test_a_form_without_a_captcha_ends_the_exemption(self) -> None:
        self.override(LOGIN_MIN_INTERVAL_SECONDS=600)
        session = self.make_session()
        session.pending_captcha = {"cap_sid": "s"}
        forms: list[int] = []

        def login_form() -> dict:
            forms.append(1)
            return {}

        def refuse(*args, **kwargs):
            raise LoginFailed("login rejected")

        session._login_form = login_form
        session.upstream.request = refuse
        for code in ("1234", "5678"):
            with self.assertRaises(LoginFailed):
                session.relogin(captcha_code=code)
        self.assertIsNone(session.pending_captcha)
        self.assertEqual(len(forms), 1)


class SaveTest(SessionCase):
    def leftovers(self) -> list[str]:
        return [name for name in os.listdir(os.path.dirname(config.STATE_PATH)) if name.endswith(".tmp")]

    def test_concurrent_saves_do_not_collide(self) -> None:
        session = self.make_session()
        session.bb_session = "bb"
        errors: list[Exception] = []

        def save() -> None:
            try:
                for _ in range(200):
                    session._save()
            except Exception as exc:  # noqa: BLE001 - collected for the assertion
                errors.append(exc)

        threads = [threading.Thread(target=save) for _ in range(8)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(errors, [])
        with open(config.STATE_PATH, encoding="utf-8") as handle:
            self.assertEqual(json.load(handle)["bb_session"], "bb")
        self.assertEqual(stat.S_IMODE(os.stat(config.STATE_PATH).st_mode), 0o600)
        self.assertEqual(self.leftovers(), [])

    def test_a_failed_save_leaves_no_temporary_file(self) -> None:
        session = self.make_session()
        os.mkdir(config.STATE_PATH)  # os.replace cannot put a file over it
        with self.assertRaises(OSError):
            session._save()
        self.assertEqual(self.leftovers(), [])


class LoginRateAcrossRestartsTest(SessionCase):
    def setUp(self) -> None:
        self.override(LOGIN_MIN_INTERVAL_SECONDS=600)
        self.first = self.make_session()
        self.calls = 0

    def reopen(self) -> RuTrackerSession:
        """A new process on the same state file."""
        session = RuTrackerSession(Upstream(), SimpleNamespace(solve=None, destroy=lambda: None))

        def login(captcha_code: str | None = None, attempt: int = 1) -> None:
            self.calls += 1
            raise LoginFailed("login rejected")

        session._login = login
        return session

    def write_attempt(self, when) -> None:
        with open(config.STATE_PATH, encoding="utf-8") as handle:
            state = json.load(handle)
        state["last_login_attempt"] = when
        with open(config.STATE_PATH, "w", encoding="utf-8") as handle:
            json.dump(state, handle)

    def test_the_interval_survives_a_restart(self) -> None:
        session = self.reopen()
        with self.assertRaises(LoginFailed):
            session.relogin()
        self.assertEqual(self.calls, 1)
        with open(config.STATE_PATH, encoding="utf-8") as handle:
            self.assertAlmostEqual(json.load(handle)["last_login_attempt"], time.time(), delta=5)

        restarted = self.reopen()
        with self.assertRaises(LoginFailed):
            restarted.relogin()
        self.assertEqual(self.calls, 1)
        self.assertIn("LOGIN_MIN_INTERVAL_SECONDS", restarted.last_error)

    def test_an_old_attempt_does_not_hold_back(self) -> None:
        self.first._save()
        self.write_attempt(time.time() - 601)
        with self.assertRaises(LoginFailed):
            self.reopen().relogin()
        self.assertEqual(self.calls, 1)

    def test_an_attempt_from_the_future_counts_as_now(self) -> None:
        self.first._save()
        self.write_attempt(time.time() + 86400)
        session = self.reopen()
        self.assertLessEqual(session._last_login_attempt, time.time())
        with self.assertRaises(LoginFailed) as caught:
            session.relogin()
        self.assertEqual(self.calls, 0)
        self.assertIn("allowed in 6", str(caught.exception))  # about 600 s, not a day

    def test_a_missing_or_bad_value_allows_a_login(self) -> None:
        self.first._save()
        self.write_attempt("garbage")
        with self.assertRaises(LoginFailed):
            self.reopen().relogin()
        self.assertEqual(self.calls, 1)


if __name__ == "__main__":
    unittest.main()
