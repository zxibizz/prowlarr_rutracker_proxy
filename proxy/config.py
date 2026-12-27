#!/usr/bin/env python3
"""Environment-backed settings for the RuTracker proxy.

Every knob the service has lives here so the rest of the modules never read the
environment themselves.
"""

from __future__ import annotations

import logging
import os
import sys


def _text(name: str, default: str) -> str:
    return (os.environ.get(name) or default).strip()


def _int(name: str, default: int) -> int:
    raw = _text(name, "")
    try:
        return int(raw) if raw else default
    except ValueError:
        return default


def _float(name: str, default: float) -> float:
    raw = _text(name, "")
    try:
        return float(raw) if raw else default
    except ValueError:
        return default


def _host(name: str) -> str:
    """A bare host name or IPv4 address; anything else stops the start."""
    host = _text(name, "")
    if any(char in ":/@" or char.isspace() for char in host):
        raise SystemExit(f"{name} must be a host name without a scheme or a port")
    return host


def _list(name: str, default: str) -> list[str]:
    return [item.strip() for item in _text(name, default).split(",") if item.strip()]


def _upstreams(name: str, default: str) -> list[str]:
    """Like _list, but ``none`` is an empty list: an empty value means the default."""
    return [] if _text(name, default).lower() == "none" else _list(name, default)


def _probe_urls(name: str, mirrors: list[str]) -> list[str]:
    """The listed addresses, or the forum index of every mirror; the pool takes five at most."""
    urls = _list(name, "") or [f"{mirror}/forum/index.php" for mirror in mirrors]
    if len(urls) > 5:
        source = name if _list(name, "") else f"the default of {name}, one per RUTRACKER_MIRRORS entry,"
        raise SystemExit(f"{source} has {len(urls)} addresses; the pool takes at most 5")
    return urls


def _bool(name: str, default: bool) -> bool:
    raw = _text(name, "").lower()
    if not raw:
        return default
    return raw in ("1", "true", "yes", "on")


# ------------------------------------------------------------------ listener
BIND = _text("PROXY_BIND", "0.0.0.0")
PORT = _int("PROXY_PORT", 8790)

# ------------------------------------------------------------------ storage
STATE_DIR = _text("STATE_DIR", "/data")
STATE_PATH = os.path.join(STATE_DIR, "session.json")

# ------------------------------------------------------------------ upstream
# Tried in this order. Every mirror's hostname is rewritten to the canonical one
# (RUTRACKER_CANONICAL, the first mirror by default) on the way back, so
# Prowlarr only ever sees that one.
MIRRORS = [url.rstrip("/") for url in _list("RUTRACKER_MIRRORS", "https://rutracker.org,https://rutracker.net")]
# The name Prowlarr sees in every link (and so in release guids downstream). The
# first mirror by default; set it to keep the links when the order of MIRRORS -
# which one is tried first - changes.
CANONICAL = _text("RUTRACKER_CANONICAL", "").rstrip("/") or MIRRORS[0]
USERNAME = _text("RUTRACKER_USERNAME", "")
PASSWORD = os.environ.get("RUTRACKER_PASSWORD", "")
LOGIN_MIN_INTERVAL_SECONDS = _int("LOGIN_MIN_INTERVAL_SECONDS", 600)  # least time between two login attempts (a captcha answer is exempt)

# Empty means "go direct", which is only useful when developing outside a blocked
# network. socks5h:// resolves DNS at the SOCKS endpoint, which is what you want
# when the tracker's name is poisoned locally.
SOCKS5_URL = _text("SOCKS5_URL", "")

HTTP_TIMEOUT = _float("HTTP_TIMEOUT", 30.0)
RETRIES = _int("RETRIES", 3)
MIRROR_FAIL_THRESHOLD = _int("MIRROR_FAIL_THRESHOLD", 2)
MIRROR_RECHECK_SECONDS = _float("MIRROR_RECHECK_SECONDS", 900.0)
REQUEST_DELAY = _float("REQUEST_DELAY", 0.25)

# /healthz fetches this through SOCKS5; a neutral host so the probe never touches
# the tracker. Empty disables the probe.
HEALTH_PROBE_URL = _text("HEALTH_PROBE_URL", "https://www.google.com/generate_204")
HEALTH_PROBE_TIMEOUT = _float("HEALTH_PROBE_TIMEOUT", 5.0)
HEALTH_PROBE_CACHE_SECONDS = 15.0

# ------------------------------------------------------------------ route
# A proxy pool with session leases. With POOL_API_URL set, the pool picks an exit
# for the lease LEASE_NAME and traffic goes through POOL_URL under that name,
# strictly through the lease; the SOCKS5 tunnel above is the fallback. An empty
# POOL_API_URL means the SOCKS5 tunnel only.
POOL_URL = _text("POOL_URL", "").rstrip("/")
POOL_API_URL = _text("POOL_API_URL", "").rstrip("/")
# A file with the pool API's bearer token; read on every request to the API.
API_TOKEN_FILE = _text("API_TOKEN_FILE", "")
LEASE_NAME = _text("LEASE_NAME", "rutracker")
# What an exit must reach, every one of them; the pool asks anonymously.
# LEASE_PROBE_URL is comma-separated.
LEASE_PROBE_URLS = _probe_urls("LEASE_PROBE_URL", MIRRORS)
# VPN exits of the pool that may be the lease's exit, and how much slower than the
# fastest proxy (seconds) they may be and still win. "none": no VPN exit.
LEASE_UPSTREAMS = _upstreams("LEASE_UPSTREAMS", "awg-nl")
LEASE_PREFER_UPSTREAM_MARGIN = _float("LEASE_PREFER_UPSTREAM_MARGIN", 1.5)
# Every change of exit shows the account to the tracker from another address.
LEASE_MIN_SWITCH_SECONDS = _int("LEASE_MIN_SWITCH_SECONDS", 1800)
LEASE_MAX_SWITCHES_PER_DAY = _int("LEASE_MAX_SWITCHES_PER_DAY", 4)
# Seconds the pool keeps the lease without a request to its API.
LEASE_TTL = _int("LEASE_TTL", 1800)
LEASE_CHECK_SECONDS = _float("LEASE_CHECK_SECONDS", 300.0)
# A request slower than this counts towards ROUTE_SLOW_STREAK.
ROUTE_SLOW_SECONDS = _float("ROUTE_SLOW_SECONDS", 8.0)
ROUTE_SLOW_STREAK = _int("ROUTE_SLOW_STREAK", 3)
# This many failed requests in a row through the lease fall back to SOCKS5.
ROUTE_FAIL_STREAK = _int("ROUTE_FAIL_STREAK", 2)
# Look for a spare exit that passes Cloudflare while the current one still works,
# through a second lease (LEASE_NAME + "-standby") and without the account.
STANDBY_ENABLED = _bool("STANDBY_ENABLED", True)
# The pause between two candidates, and how often a spare is put to the test again.
STANDBY_INTERVAL_SECONDS = _float("STANDBY_INTERVAL_SECONDS", 90.0)
STANDBY_RECHECK_SECONDS = _float("STANDBY_RECHECK_SECONDS", 21600.0)
LEASE_STATE_PATH = os.path.join(STATE_DIR, "lease.json")
STANDBY_STATE_PATH = os.path.join(STATE_DIR, "standby.json")

# ------------------------------------------------------------------ flaresolverr
FLARESOLVERR_URL = _text("FLARESOLVERR_URL", "http://flaresolverr:8191").rstrip("/")
# The pool's host as FlareSolverr's browser reaches it, without a port: on a pool
# lease the browser is given the lease port the pool hands out, which takes no
# login. Without it no lease is taken while FlareSolverr is enabled. On SOCKS5
# the browser uses SOCKS5_URL.
FLARESOLVERR_LEASE_PROXY_HOST = _host("FLARESOLVERR_LEASE_PROXY_HOST")
FLARESOLVERR_TIMEOUT_MS = _int("FLARESOLVERR_TIMEOUT_MS", 60000)
# 0 = no browser sessions, the proxy goes with every request. A session that
# FlareSolverr has lost or expired is recreated by it without a proxy, so the
# browser would go out directly.
FLARESOLVERR_SESSION_TTL_MINUTES = _int("FLARESOLVERR_SESSION_TTL_MINUTES", 0)
FLARESOLVERR_ENABLED = _bool("FLARESOLVERR_ENABLED", True)

# Used until FlareSolverr hands us the one its browser actually presented. A
# cf_clearance cookie is only valid together with the UA that earned it.
DEFAULT_USER_AGENT = _text(
    "PROXY_USER_AGENT",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
)

LOG_LEVEL = _text("LOG_LEVEL", "INFO").upper()


def canonical_base() -> str:
    return CANONICAL


def canonical_host() -> str:
    return CANONICAL.split("://", 1)[-1].split("/", 1)[0]


def mirror_hosts() -> list[str]:
    return [url.split("://", 1)[-1].split("/", 1)[0] for url in MIRRORS]


def setup_logging() -> None:
    logging.basicConfig(
        level=getattr(logging, LOG_LEVEL, logging.INFO),
        format="%(asctime)s %(levelname)-7s %(name)-12s %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
        stream=sys.stdout,
        force=True,
    )
    logging.getLogger("urllib3").setLevel(logging.WARNING)
