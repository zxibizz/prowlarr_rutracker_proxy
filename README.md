# prowlarr_rutracker_proxy

A reverse proxy that sits between **Prowlarr** and **RuTracker** and makes the
tracker reachable, logged in, and unblocked — without patching Prowlarr.

You point the RuTracker indexer's **Base Url** at it. From there it:

- **solves Cloudflare / DDoS-Guard challenges** through FlareSolverr,
- **routes everything through a SOCKS5 proxy**, both its own requests and the
  browser FlareSolverr drives,
- **falls back from `rutracker.org` to `rutracker.net`** while rewriting every
  response so the mirror in use never leaks,
- **owns the tracker login**, so the session survives restarts and a captcha can
  be answered in one place.

```mermaid
flowchart LR
    S["Sonarr / Radarr / search UI"] --> P["Prowlarr"]
    P -->|"GET /forum/tracker.php"| X["rutracker-proxy :8790"]
    X -->|"solve challenge"| F["FlareSolverr"]
    X -->|"SOCKS5"| M1["rutracker.org"]
    X -.->|"SOCKS5, on failover"| M2["rutracker.net"]
    F -->|"SOCKS5"| M1
```

## Why the Base Url can be changed at all

Prowlarr's RuTracker indexer is a **C# indexer**
([`RuTracker.cs`](https://github.com/Prowlarr/Prowlarr/blob/develop/src/NzbDrone.Core/Indexers/Definitions/RuTracker.cs)),
not a Cardigann YAML definition, and its *Base Url* renders as a dropdown built
from the site links compiled into it. That is a **UI constraint only**:
`IndexerFactory.Create`/`Update` overwrite `definition.IndexerUrls` but never
validate or reset `Settings.BaseUrl`, so the API accepts any address.
`scripts/configure_proxy.py` sets it over the API.

The **trailing slash is required**. Prowlarr builds every link by concatenating
`BaseUrl + "forum/" + href`, so without it you get `...8790forum/`.

Because Prowlarr talks plain HTTP to this service and the service does the HTTPS
leg itself, there is no TLS interception and no certificate to install anywhere.

## The login is the proxy's, not Prowlarr's

Prowlarr's indexer would normally POST to `forum/login.php` and keep the cookie
itself. That cookie is somewhere nothing can help it: a challenge on the login
page cannot be solved, a captcha cannot be shown to you, and every restart starts
over.

So the proxy answers `login.php` itself — Prowlarr gets a synthetic page carrying
the `id="logged-in-username"` marker its indexer looks for — and logs in
separately with the credentials in **this container's** environment, persisting
`bb_session` to `./data`.

> **Leave the username and password on the Prowlarr indexer blank.** They are
> ignored. `RUTRACKER_USERNAME` / `RUTRACKER_PASSWORD` in `.env` are what get used.

If RuTracker demands a captcha, the login stops and says so. Fetch the image from
`http://localhost:8790/captcha`, then finish the login:

```
curl -X POST 'http://localhost:8790/login' --data 'code=WHATEVER_IT_SAYS'
```

## Mirror failover

`RUTRACKER_MIRRORS` is tried in order; the **canonical** name is
`RUTRACKER_CANONICAL`, the first mirror by default. Set it to keep the links
Prowlarr sees (and the release guids built from them downstream) when you change
which mirror is tried first. When
a mirror fails `MIRROR_FAIL_THRESHOLD` times in a row the next takes over, and
the preferred one is probed again after `MIRROR_RECHECK_SECONDS`.

Whatever mirror actually answered, its hostname is rewritten back to the
canonical one — in the body, in `Location`, and in `Set-Cookie` domains — so no
mirror ever leaks into what Prowlarr parses. The rewrite is done on raw bytes
rather than decoded text on purpose: RuTracker serves **windows-1251**, and
hostnames are ASCII, so byte substitution is both encoding-safe and cheaper than
a decode/encode round trip.

Redirects and cookies are then pointed back at this service rather than the
tracker, so a `Location` never sends Prowlarr at the blocked origin.

## Route: SOCKS5 or a proxy pool's sticky session

Some address ranges get every page about 20 seconds late (rutracker.org answered
our VPN exits that way while rutracker.net did not). With `POOL_URL` set to a
proxy pool that keeps one exit per *sticky session* (the proxy user name), the
proxy probes a few fresh sessions and SOCKS5 and sends everything through the
fastest - SOCKS5 whenever it is within `ROUTE_KEEP_MARGIN` of the best.

The account stays out of it:

* **Probes are anonymous** - a `/cdn-cgi/trace` and the guest front page, no
  cookies, no credentials, from a client that cannot hold any.
* **The exit is pinned.** The chosen session then asks the pool for its exit
  address (password `egress=<ip>`); the pool must refuse rather than move the
  session to another exit when that proxy dies or idles out. Gateways whose exit
  changes per connection are dropped by the probe, and the pinned exit is
  re-checked (anonymously) every `ROUTE_VERIFY_SECONDS`. Any mismatch or two
  failures in a row fall back to SOCKS5.
* **It changes rarely.** The pick survives restarts (`route.json`), a good
  session is kept on re-checks, and a new pool address is taken at most once per
  `ROUTE_RESELECT_SECONDS`.

FlareSolverr's browser must leave from the same address as the requests that
carry its clearance, but Chrome cannot select a sticky session (it only sends
proxy credentials after a 407). So the proxy runs a CONNECT relay on
`RELAY_PORT` - port 443 only, to the mirrors and `RELAY_ALLOWED_HOSTS` only -
which opens each tunnel through the current route; point
`FLARESOLVERR_PROXY_URL` at it.

## Cloudflare clearance is per-path

A `cf_clearance` cookie is scoped to the Cloudflare rule that issued it. A
clearance won on `index.php` is **rejected by `login.php`**, which is protected
harder, so the proxy always solves the challenge on the path that was actually
blocked. Asking FlareSolverr to solve an unchallenged page returns
`Challenge not detected` and a cookie that clears nothing.

FlareSolverr's browser is Chrome, whose `--proxy-server` has **no `socks5h`
scheme** — it fails the whole connection with `ERR_INTERNET_DISCONNECTED`. Chrome's
`socks5://` already resolves DNS at the far end, which is what `socks5h` means to
`requests`, so `SOCKS5_URL` is normalised for FlareSolverr and left alone for the
upstream client.

## Quick start

```
cp .env.example .env          # credentials + SOCKS5 endpoint
docker compose up -d --build
set -a; source .env; set +a   # the scripts read these from the environment
python3 scripts/configure_proxy.py
```

In Prowlarr, add the **RuTracker** indexer with a blank username and password
first. `scripts/configure_proxy.py` then points its Base Url at this service and
clears the tag and Http indexer proxy that older versions of this project needed.

By default it sets `http://rutracker-proxy:8790/`, which works when Prowlarr is
the container in this compose file. For a Prowlarr elsewhere, pass an address it
can actually route to:

```
python3 scripts/configure_proxy.py http://192.168.1.10:8790/
```

## Published image

GitHub Actions (`.github/workflows/image.yml`) runs the offline tests, builds the
image, smoke-tests it (non-root, read-only root filesystem) and, on every push
to `main`, publishes it to GHCR:

```
ghcr.io/zxibizz/prowlarr_rutracker_proxy:main        # moves with main
ghcr.io/zxibizz/prowlarr_rutracker_proxy:sha-<short> # one per commit
ghcr.io/zxibizz/prowlarr_rutracker_proxy:main-<YYYYMMDDhhmmss>-<short>  # sortable, for automation
```

Deploy by digest (it is printed in the run's summary) rather than by tag. The
image runs as uid 1000 and only writes to `/data`.

## Verifying

```
python3 scripts/test_proxy.py      # the proxy alone: login, search, download
python3 scripts/test_indexer.py    # end to end through Prowlarr
```

`test_proxy.py` checks that the session is logged in, that a search returns rows,
that no foreign mirror hostname leaks into the page, and that a download link
yields bytes starting with `d8:announce` rather than an HTML error page.

## Layout

```
docker-compose.yml                    Prowlarr + the proxy + FlareSolverr
Dockerfile                            the proxy image
.github/workflows/image.yml           tests, build, publish to GHCR
tests/                                offline unit tests
proxy/config.py                       every environment knob, in one place
proxy/upstream.py                     routing requests, mirror failover, hostname rewriting
proxy/route.py                        SOCKS5 vs a pool's sticky session: anonymous probes, pinning
proxy/relay.py                        CONNECT relay that gives FlareSolverr the same route
proxy/session.py                      login, bb_session/cf_clearance, captcha handling
proxy/flaresolverr.py                 challenge detection and solving
proxy/app.py                          the listener: routing and local endpoints
scripts/configure_proxy.py            sets the indexer's Base Url, via the Prowlarr API
scripts/test_proxy.py                 the proxy alone
scripts/test_indexer.py               end to end through Prowlarr
```

## Endpoints

| Endpoint | What it does |
| --- | --- |
| `/forum/...` | the tracker itself |
| `GET /healthz` | container healthcheck; 503 when `HEALTH_PROBE_URL` can't be fetched through SOCKS5 |
| `GET /` | what this service is and how it is wired |
| `GET /status` | route (exit address, Cloudflare colo, probe results), active mirror, session age, clearance cookies, last error |
| `GET /captcha` | the pending login captcha image, when there is one |
| `POST /login` | finish a captcha-blocked login: `code=<value>` |

## Configuration

| Variable | Default | Meaning |
| --- | --- | --- |
| `RUTRACKER_USERNAME` / `RUTRACKER_PASSWORD` | — | the account the proxy logs in with |
| `SOCKS5_URL` | — | e.g. `socks5h://host:1080`; empty means go direct |
| `RUTRACKER_MIRRORS` | `https://rutracker.org,https://rutracker.net` | tried in this order |
| `RUTRACKER_CANONICAL` | first mirror | the host Prowlarr sees in every link |
| `POOL_URL` | — | proxy pool with sticky sessions, e.g. `http://pool:8080`; empty means SOCKS5 only |
| `POOL_CANDIDATES` | `6` | fresh sticky sessions probed per selection |
| `ROUTE_PROBE_TIMEOUT` | `10` | per probe request, in seconds |
| `ROUTE_SLOW_SECONDS` / `ROUTE_SLOW_STREAK` | `8` / `3` | this many slower requests in a row trigger a re-check |
| `ROUTE_FAIL_STREAK` | `2` | failures in a row through a pool session before falling back to SOCKS5 |
| `ROUTE_RESELECT_SECONDS` | `1800` | least time between selections on a pool session, and between two new pool addresses |
| `ROUTE_RETRY_SECONDS` | `600` | least time between selections while on SOCKS5 |
| `ROUTE_KEEP_MARGIN` | `1.5` | SOCKS5, then the current session, win while at most this much slower than the best |
| `ROUTE_VERIFY_SECONDS` | `300` | anonymous re-check of the pinned exit; `0` disables |
| `RELAY_PORT` | `8791` | CONNECT relay for FlareSolverr (only with `POOL_URL`); `0` disables |
| `RELAY_ALLOWED_HOSTS` | `rutracker.org,rutracker.net,rutracker.cc,challenges.cloudflare.com` | hosts (and subdomains) the relay tunnels to, port 443 only |
| `FLARESOLVERR_PROXY_URL` | — | proxy for FlareSolverr's browser, e.g. the relay; empty means `SOCKS5_URL` |
| `FLARESOLVERR_URL` | `http://flaresolverr:8191` | set empty, or `FLARESOLVERR_ENABLED=false`, to disable |
| `FLARESOLVERR_TIMEOUT_MS` | `60000` | per-solve budget |
| `FLARESOLVERR_SESSION_TTL_MINUTES` | `30` | `0` launches a fresh browser per solve |
| `MIRROR_FAIL_THRESHOLD` | `2` | consecutive failures before switching mirror |
| `MIRROR_RECHECK_SECONDS` | `900` | how long a demoted mirror stays demoted |
| `REQUEST_DELAY` | `0.25` | minimum gap between upstream requests, in seconds |
| `HTTP_TIMEOUT` | `30` | per-request timeout, in seconds |
| `HEALTH_PROBE_URL` | `https://www.google.com/generate_204` | fetched through SOCKS5 by `/healthz` (cached 15 s); empty disables |
| `HEALTH_PROBE_TIMEOUT` | `5` | probe timeout, in seconds |
| `PROXY_PORT` | `8790` | listener port |
| `STATE_DIR` | `/data` | where the session lives |
| `LOG_LEVEL` | `INFO` | `DEBUG` logs every upstream URL |

`PROWLARR_URL` and `PROWLARR_API_KEY` are read by the scripts from the
environment, not by the containers. Compose loads `.env` for the services, but
your shell does not — `set -a; source .env; set +a` first.

## Security

This service answers **origin-form requests only**; an absolute-form request is
rejected, so it cannot be used as a forward proxy. It has no authentication,
though, and anyone who can reach it can search the tracker as your account and
download torrents through your session. Expose port 8790 only on a network
Prowlarr and you control, never the public internet. The relay port (8791)
carries traffic out through the account's route: reachable by FlareSolverr only.

A pool of public proxies only ever sees TLS tunnels to port 443 with the
certificate checked by `requests` and by Chrome, so it learns the hostname and
nothing else; probes carry no cookies or credentials at all.

`RUTRACKER_PASSWORD` and the `bb_session` cookie in `./data` are credentials for
your tracker account. `data/` and `.env` are both in `.gitignore`.
