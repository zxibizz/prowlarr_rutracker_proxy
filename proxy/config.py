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


def _list(name: str, default: str) -> list[str]:
    return [item.strip() for item in _text(name, default).split(",") if item.strip()]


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
# A proxy pool with sticky sessions (``http://<session>@host:port`` keeps one exit
# per session name). When set, the fastest of POOL_CANDIDATES sticky sessions is
# picked by anonymous probes and used for everything; the SOCKS5 tunnel above is
# the fallback. Empty means the SOCKS5 tunnel only.
POOL_URL = _text("POOL_URL", "").rstrip("/")
POOL_CANDIDATES = _int("POOL_CANDIDATES", 6)
# Per request of a probe (connect, then waiting for the answer).
ROUTE_PROBE_TIMEOUT = _float("ROUTE_PROBE_TIMEOUT", 10.0)
# A request slower than this counts towards ROUTE_SLOW_STREAK.
ROUTE_SLOW_SECONDS = _float("ROUTE_SLOW_SECONDS", 8.0)
ROUTE_SLOW_STREAK = _int("ROUTE_SLOW_STREAK", 3)
# This many failed requests in a row through a pool session fall back to SOCKS5.
ROUTE_FAIL_STREAK = _int("ROUTE_FAIL_STREAK", 2)
# The least time between two selections: every switch to a pool session shows
# the account to the tracker from another address.
ROUTE_RESELECT_SECONDS = _float("ROUTE_RESELECT_SECONDS", 1800.0)
# The same while on the SOCKS5 fallback, which is the account's usual address.
ROUTE_RETRY_SECONDS = _float("ROUTE_RETRY_SECONDS", 600.0)
# The current session is kept while it is at most this much slower than the best.
ROUTE_KEEP_MARGIN = _float("ROUTE_KEEP_MARGIN", 1.5)
# How often the current pool session's exit address is re-checked (anonymously); 0 disables.
ROUTE_VERIFY_SECONDS = _float("ROUTE_VERIFY_SECONDS", 300.0)
ROUTE_PATH = os.path.join(STATE_DIR, "route.json")

# A CONNECT relay for FlareSolverr's browser, so it leaves through the same route
# (and so the same address) as the requests that use its clearance. 0 disables it.
RELAY_PORT = _int("RELAY_PORT", 8791)
# Hosts the relay tunnels to, on port 443 only: a host matches itself and its
# subdomains. The mirrors are always allowed.
RELAY_ALLOWED_HOSTS = _list("RELAY_ALLOWED_HOSTS", "rutracker.org,rutracker.net,rutracker.cc,challenges.cloudflare.com")

# ------------------------------------------------------------------ flaresolverr
FLARESOLVERR_URL = _text("FLARESOLVERR_URL", "http://flaresolverr:8191").rstrip("/")
# The proxy FlareSolverr's browser is given; empty means SOCKS5_URL. Point it at
# the relay above when a pool is in use.
FLARESOLVERR_PROXY_URL = _text("FLARESOLVERR_PROXY_URL", "")
FLARESOLVERR_TIMEOUT_MS = _int("FLARESOLVERR_TIMEOUT_MS", 60000)
FLARESOLVERR_SESSION_TTL_MINUTES = _int("FLARESOLVERR_SESSION_TTL_MINUTES", 30)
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
