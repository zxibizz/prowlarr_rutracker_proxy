"""Offline checks: mirror order vs. the canonical name, dl.php error pages, login bursts."""

from __future__ import annotations

import os
import tempfile
import types
import unittest

os.environ.setdefault("RUTRACKER_MIRRORS", "https://rutracker.org,https://rutracker.net")
os.environ.setdefault("SOCKS5_URL", "")

import requests  # noqa: E402

from proxy import config  # noqa: E402
from proxy.app import ProxyHandler  # noqa: E402
from proxy.upstream import Upstream, UpstreamResponse  # noqa: E402

ORG, NET = "https://rutracker.org", "https://rutracker.net"


class _Override(unittest.TestCase):
    def override(self, **values) -> None:
        for name, value in values.items():
            self.addCleanup(setattr, config, name, getattr(config, name))
            setattr(config, name, value)


class CanonicalTest(_Override):
    def test_net_first_keeps_org_links(self) -> None:
        self.override(MIRRORS=[NET, ORG], CANONICAL=ORG)
        up = Upstream()
        self.assertEqual(up.active, NET)
        self.assertEqual(config.canonical_host(), "rutracker.org")
        self.assertEqual(up.rewrite_bytes(b"https://rutracker.net/forum/viewtopic.php?t=1"),
                         b"https://rutracker.org/forum/viewtopic.php?t=1")
        # the probes measure the mirror requests go to
        self.assertEqual(up.router.mirror_fn(), NET)

    def test_default_canonical_is_the_first_mirror(self) -> None:
        self.assertEqual(config.CANONICAL, config.MIRRORS[0])


def _handler(bb_session="S"):
    handler = object.__new__(ProxyHandler)
    handler.server = types.SimpleNamespace(session=types.SimpleNamespace(bb_session=bb_session))
    return handler


def _response(status, body, headers=()):
    return UpstreamResponse(status, list(headers) or [("Content-Type", "text/html")], body, ORG, ORG)


class DlPhpTest(_Override):
    def setUp(self) -> None:
        self.override(USERNAME="user")

    def test_tracker_error_page_is_not_a_lost_session(self) -> None:
        page = _response(200, b"<center><br><br>Error: attachment data not found</center>")
        self.assertFalse(_handler()._needs_relogin(page, "/forum/dl.php?t=1"))

    def test_login_form_is_a_lost_session(self) -> None:
        page = _response(200, b'<form action="login.php"><input name="login_username"></form>')
        self.assertTrue(_handler()._needs_relogin(page, "/forum/dl.php?t=1"))

    def test_redirect_to_login_is_a_lost_session(self) -> None:
        page = _response(302, b"", [("Location", "https://rutracker.org/forum/login.php?redirect=dl.php")])
        self.assertTrue(_handler()._needs_relogin(page, "/forum/dl.php?t=1"))

    def test_torrent_is_fine(self) -> None:
        self.assertFalse(_handler()._needs_relogin(_response(200, b"d8:announce..."), "/forum/dl.php?t=1"))


class LoginBurstTest(_Override):
    """However the tracker answers, one request logs in at most once."""

    def test_one_login_per_request(self) -> None:
        from proxy.session import RuTrackerSession

        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.override(USERNAME="user", PASSWORD="pw", STATE_PATH=os.path.join(tmp.name, "session.json"))
        up = Upstream()

        def send(method, url, headers, body, cookies):
            response = requests.Response()
            response.url = url
            response.status_code = 200
            response.headers["Content-Type"] = "text/html"
            response._content = b'<html>guest <input name="login_username"></html>'
            return response

        up._send = send
        session = RuTrackerSession(up, types.SimpleNamespace(solve=None, destroy=lambda: None))
        session.bb_session = "S"
        logins = []
        session.relogin = lambda seen_generation=None, captcha_code=None: logins.append(1)
        handler = object.__new__(ProxyHandler)
        handler.server = types.SimpleNamespace(session=session, upstream=up)
        handler.headers = {}
        answers = []
        handler._send_bytes = lambda status, content_type, body: answers.append(status)
        handler._send_upstream = lambda response: answers.append(response.status)
        handler._relay("GET", "/forum/tracker.php?nm=x", None)
        self.assertEqual(len(logins), 1)
        self.assertEqual(len(answers), 1)


class BrowserNetworkErrorTest(unittest.TestCase):
    def test_tunnel_failure_is_not_an_unsolvable_challenge(self) -> None:
        from proxy.flaresolverr import ChallengeUnsolved, _raise_if_unsolved

        _raise_if_unsolved("Error solving the challenge. Message: unknown error: net::ERR_TUNNEL_CONNECTION_FAILED")
        with self.assertRaises(ChallengeUnsolved):
            _raise_if_unsolved("Error: Error solving the challenge. Timeout after 60.0 seconds.")


class PreferSocksTest(_Override):
    def test_socks5_wins_when_about_as_fast_even_over_the_current_session(self) -> None:
        from proxy.route import Route, Router

        self.override(POOL_URL="http://pool.test:8080", ROUTE_KEEP_MARGIN=1.5)
        vpn = Route.vpn()
        vpn.latency = 0.3
        keep = Route.pool("rt-keep", egress="1.2.3.4")
        keep.latency, keep.exit_ip = 0.25, "1.2.3.4"
        self.assertIs(Router._choose([keep, vpn], keep), vpn)


if __name__ == "__main__":
    unittest.main()
