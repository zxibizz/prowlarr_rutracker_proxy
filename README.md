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

Logins are rationed: two attempts, successful or not, are at least
`LOGIN_MIN_INTERVAL_SECONDS` apart (the last attempt is kept in
`session.json`, so the interval holds across restarts), and requests that pile up behind a failed
attempt do not repeat it. Inside the interval a login is refused without
touching the tracker, and `last_error` in `/status` says when the next one is
allowed. The answer to a pending captcha is your own attempt and is not held back; a code
posted while no captcha is pending is rationed like any other login.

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

## Route: a lease from a proxy pool, SOCKS5 as the fallback

Some address ranges get every page about 20 seconds late (rutracker.org answered
our VPN exits that way while rutracker.net did not). With `POOL_API_URL` set,
the proxy does not pick exits itself: it rents one from the pool. Every
`LEASE_CHECK_SECONDS` it renews a lease named `LEASE_NAME` through the pool's
management API (`PUT /sessions/<name>`, bearer token read from
`API_TOKEN_FILE`), and the pool answers with the exit it holds for that name.
Everything then goes through `POOL_URL` as `LEASE_NAME` with the password
`lease`: a request leaves by the lease's exit or the pool refuses it, which it
does without an active lease (after its restart, an expiry or a loss) until the
proxy's next `PUT` takes one again. The `egress=<exit>` password is no longer
used. This needs a pool that knows the `lease` password (any version with
`STATE_FILE` does; an older one would not be strict). With `POOL_API_URL` empty, or while
the lease is lost or refused, the SOCKS5 tunnel (`SOCKS5_URL`) carries the
traffic as before.

The account stays out of the choice:

* **The pool probes, anonymously.** It measures every address of
  `LEASE_PROBE_URL` (by default `/forum/index.php` of each mirror) through the
  candidates, and an exit must reach all of them (`LEASE_UPSTREAMS` are the
  baseline to beat, by `LEASE_PREFER_UPSTREAM_MARGIN`); no cookies or
  credentials take part. With `LEASE_UPSTREAMS=none` the exit is always one of
  the pool's proxies, and when none is suitable the traffic goes through
  `SOCKS5_URL`. This needs a pool that takes a list in `probe_url`
  (newer than `b8bf49e`): when updating, update the pool first.
* **The exit is kept.** The proxy asks for its last exit back
  (`prefer_egress`), and the pool refuses rather than silently moving the lease
  to another address. When the pool does move a live lease, traffic follows at
  once, and the proxy notices at its next renewal. The lease expires after `LEASE_TTL` without renewal.
* **It changes rarely.** The pool moves a lease at most once per
  `LEASE_MIN_SWITCH_SECONDS`, and the proxy moves onto a lease at most
  `LEASE_MAX_SWITCHES_PER_DAY` times a day: to a new exit, or back from SOCKS5 to
  the same one (only the first exit ever taken is free). The count is kept in
  `lease.json` and survives restarts; past the limit it stays on SOCKS5.
  `ROUTE_SLOW_STREAK` requests slower than `ROUTE_SLOW_SECONDS` ask the pool for
  a faster exit, unless the limit is already used up.
* **It does not flap.** `ROUTE_FAIL_STREAK` failures in a row through the lease
  fall back to SOCKS5 at once, block that exit for `LEASE_CHECK_SECONDS`, twice
  as long after each further block, up to 6 hours, and ask the pool for another
  exit (`POST /sessions/<name>/slow`), which is used as soon as the pool gives
  one. A request that works after an hour on the exit starts the count over.
  An exit where FlareSolverr solves the challenge on no mirror is given up the
  same way at once, but blocked for at least an hour, and the mirrors' cooldown is
  reset. A cooldown begun by a challenge that failed on another way out does not
  keep that mirror from being tried through a new exit. Only a timeout or a
  Cloudflare block counts (not a browser fault), and a page other than
  `index.php` served by any mirror starts the count over.
  A solve reported without a clearance cookie counts as failed. While the pool
  still holds a blocked exit, each check asks it for another one.
* **An exit that passed Cloudflare is remembered.** The pool knows whether an exit
  connects, not whether Cloudflare lets it through, and few do. An exit that won a
  clearance or served `tracker.php` / `login.php` is "proven" for 14 days (kept in
  `lease.json`): the proxy asks for it first, returns to it from an unproven one by
  dropping the lease and taking it anew (after asking on a passing lease,
  `<LEASE_NAME>-check`, whether the pool still has it), and does not give it up for
  being slow. Once its challenge fails it is blocked for `LEASE_CHECK_SECONDS` and
  returned to only after passing the background test below. Moves back count towards `LEASE_MAX_SWITCHES_PER_DAY`.
* **A spare is found ahead of time.** In the background, on a second lease
  (`<LEASE_NAME>-standby`), the proxy tries the pool's exits one by one against the
  challenge of `tracker.php` until one passes, then keeps it leased and tests it
  again every `STANDBY_RECHECK_SECONDS`. The account takes no part: no login and no
  `bb_session`. When the current exit fails, traffic moves to the spare at once, and
  its clearance is won right after the move, not on the next search. The search
  passes over a candidate Cloudflare held back for 3 days (6 hours when the browser
  failed instead) and its /24 or /48 neighbours for a day, across restarts
  (`standby.json`); with nobody new left it waits 25 minutes before going round again. It
  stands aside while a challenge is being solved for real traffic. It needs
  FlareSolverr and one more port in the pool's `LEASE_PORT_RANGE`.

FlareSolverr's browser must leave from the same address as the requests that
carry its clearance. FlareSolverr's Chrome cannot use a proxy that wants a
login: it silently goes out directly. So the browser is given not the pool's
login port but a lease port without a login: the proxy asks for one with
`"port": true` in its `PUT`, the pool picks it from its `LEASE_PORT_RANGE` and
binds it to this lease, and connections there leave through the lease's current
exit or are refused. `FLARESOLVERR_LEASE_PROXY_HOST` is the pool's host as the
browser reaches it; the port comes from the pool's reply. When the reply has no
port (no `LEASE_PORT_RANGE`, or no free port in it), the lease is not used: the
proxy stays on SOCKS5 and gives the reason in `/status`. On SOCKS5 the browser
uses `SOCKS5_URL`.

On a lease the browser never goes any other way. Until a `PUT` gives the port
(right after a restart, while the pool's API fails or rejects the request) no
challenge is solved: the solve fails with `pool lease has no browser port yet`.

This needs a pool version that knows the `port` field, with `LEASE_PORT_RANGE`
set. **Upgrade the pool first, then this proxy:** an older pool rejects the
unknown field.

Browser sessions are off by default (`FLARESOLVERR_SESSION_TTL_MINUTES=0`), so
every solve carries its proxy. FlareSolverr recreates a lost or expired session
without a proxy, and that browser would go out directly; a value above `0`
reuses the browser but accepts this risk.

While FlareSolverr is enabled and `FLARESOLVERR_LEASE_PROXY_HOST` is empty, **no
lease is taken at all**: the browser would leave through SOCKS5 while the
requests used the pool. The proxy stays on SOCKS5, logs a warning at start and
gives the reason in `/status`.

**A new exit drops the clearance, not the login.** A `cf_*` cookie only counts
from the address that won it, so when the exit changes (another lease exit, or
lease <-> SOCKS5) the proxy forgets every clearance and throws away the browser
session, which is bound to the exit it was created on. `bb_session` is kept:
logging in again from the new address would only show the account to the
tracker once more.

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
proxy/lease.py                        the lease from the pool, SOCKS5 as the fallback
proxy/standby.py                      the background search for a spare exit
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
| `GET /status` | route (lease exit and state, switches today, exits that passed Cloudflare), the spare exit, active mirror, session age, clearance cookies, last error |
| `GET /captcha` | the pending login captcha image, when there is one |
| `POST /login` | finish a captcha-blocked login: `code=<value>` |

## Configuration

| Variable | Default | Meaning |
| --- | --- | --- |
| `RUTRACKER_USERNAME` / `RUTRACKER_PASSWORD` | — | the account the proxy logs in with |
| `SOCKS5_URL` | — | e.g. `socks5h://host:1080`; empty means go direct |
| `RUTRACKER_MIRRORS` | `https://rutracker.org,https://rutracker.net` | tried in this order |
| `RUTRACKER_CANONICAL` | first mirror | the host Prowlarr sees in every link |
| `LOGIN_MIN_INTERVAL_SECONDS` | `600` | least time between two login attempts; the answer to a pending captcha is exempt |
| `POOL_URL` | — | the pool's proxy port for traffic, e.g. `http://pool:8080` |
| `POOL_API_URL` | — | the pool's management API; empty means SOCKS5 only |
| `API_TOKEN_FILE` | — | file with the bearer token for `POOL_API_URL` (read on every call) |
| `LEASE_NAME` | `rutracker` | the lease's name |
| `LEASE_CHECK_SECONDS` | `300` | how often the lease is renewed |
| `LEASE_PROBE_URL` | `/forum/index.php` of each mirror | comma-separated, at most 5: what an exit must reach, all of it (probed anonymously) |
| `LEASE_UPSTREAMS` | `awg-nl` | the pool's own upstreams a candidate must beat; `none`: only the pool's proxies may be the exit |
| `LEASE_PREFER_UPSTREAM_MARGIN` | `1.5` | an upstream wins while at most this much slower than the best |
| `LEASE_MIN_SWITCH_SECONDS` | `1800` | least time between two exits of the lease |
| `LEASE_MAX_SWITCHES_PER_DAY` | `4` | moves onto a lease per 24 h (a new exit, or back from SOCKS5); past that, SOCKS5 |
| `LEASE_TTL` | `1800` | the lease expires this long after its last renewal |
| `STANDBY_ENABLED` | `true` | look for a spare exit that passes Cloudflare in the background |
| `STANDBY_INTERVAL_SECONDS` | `90` | the pause between two candidates |
| `STANDBY_RECHECK_SECONDS` | `21600` | how often a found spare is tested again |
| `ROUTE_FAIL_STREAK` | `2` | failures in a row through the lease before falling back to SOCKS5 |
| `ROUTE_SLOW_SECONDS` / `ROUTE_SLOW_STREAK` | `8` / `3` | this many slower requests in a row ask the pool for a faster exit |
| `FLARESOLVERR_LEASE_PROXY_HOST` | — | the pool's host as FlareSolverr's browser reaches it, e.g. `pool` (no scheme, no port; the pool hands out the port). Empty with FlareSolverr enabled means no lease, SOCKS5 only |
| `FLARESOLVERR_URL` | `http://flaresolverr:8191` | set empty, or `FLARESOLVERR_ENABLED=false`, to disable |
| `FLARESOLVERR_TIMEOUT_MS` | `60000` | per-solve budget |
| `FLARESOLVERR_SESSION_TTL_MINUTES` | `0` | `0` launches a fresh browser per solve. Above `0` a session is reused, but one that FlareSolverr lost or expired comes back without a proxy |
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
Prowlarr and you control, never the public internet. The pool's API token
(`API_TOKEN_FILE`) lets its holder rent and move exits: mount it read-only and
keep the API off every other network.

A pool of public proxies only ever sees TLS tunnels to port 443 with the
certificate checked by `requests` and by Chrome, so it learns the hostname and
nothing else; probes carry no cookies or credentials at all.

`RUTRACKER_PASSWORD` and the `bb_session` cookie in `./data` are credentials for
your tracker account. `data/` and `.env` are both in `.gitignore`.
