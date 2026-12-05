# jka-fly

Fly.io deployment, live cross-region migration, R2 persistence, and idle auto-sleep/wake infrastructure for **Hyperspace** (OpenJK + `base_enhanced` Jedi Academy server).

## Architecture

Only **one** Fly Machine runs at any given time behind the Anycast UDP IP (`109.105.217.46:29075`):

- **Game VMs (`Dockerfile` + `migrate_daemon.py`, `performance-1x`, 2048 MB, 10 GB persistent `/data` volume):**
  - Runs `openjkded.i386` (with embedded WebTransport/QUIC) + `jampgamei386.so`.
  - Orchestrates live zero-disconnect cross-region migration (`ewr` <-> `lhr`, triggered via `/callvote region` or `rcon migrate <region>`) over Fly 6PN private IPv6 (`:29071`).
  - Syncs `enhanced.db` via Cloudflare R2 cumulative page deltas (`JKD2`) with local `/data` persistent volume caching (0 B cold-boot skip when unchanged) and post-handover compaction.
  - Stages `.dm_26` demos locally on `/data/demos` -> `/data/r2_pending/demos/` (`0 B` sent over 6PN during migration) with deduplicated async R2 uploads and free-space protection.
  - Injects runtime sensitive cvars (`rconpassword`, `sv_privatepassword`, `g_password`, webhook credentials) into a `0600` `secrets.cfg` from Fly secrets.
  - Automatically sleeps after `IDLE_SLEEP_SECONDS` (default 600s) with 0 human players (`elo BOT` ignored), flushing DB/logs/`config/idle_state.json` to R2 and handing off to the idle responder.

- **Idle UDP Responder (`Dockerfile.idle` + `idle_responder.py`, `shared-cpu-1x`, 256 MB, `metadata.jka_role="idle"`):**
  - Keeps the server visible, pingable, and WebTransport-discoverable while game VMs are stopped (~$2.19/mo compute).
  - Answers `getinfo`, `getstatus` (with OpenJK `MSG_ReadStringLine` / `Cmd_TokenizeString` / `MAX_INFO_STRING` parity), and non-OOB `\xff\xff\xff\xffdisconnect` ping probes (e.g. All-Seeing Eye) with per-IP leaky-bucket rate limits.
  - Terminates single-socket QUIC/HTTP/3 (`aioquic`) on UDP `29075` using the shared game-server ECDSA cert from R2 (`config/wt_cert.pem` + `config/wt_key.pem`, auto-rotating back to R2 if near 14-day expiry) so `wt_probe.py` detects `webtransportSupported=true` and the exact `certHashBase64` without waking the game server.
  - Sends `heartbeat QuakeArena-1` to JKA master servers every 5 minutes.
  - Automatically wakes the geographically closest game VM (two-tier GeoIP: fast `ip-api.com` city lookup + bundled offline `GeoLite2-Country.mmdb` Haversine fallback) on `getchallenge`, HTTP/3 WebTransport `CONNECT /jk/...` (accepting `200 OK` and cleanly closing the QUIC connection once `map_ready=True` so `play.js` transparently redials with the same cert hash), authorized `rcon`, or 6PN `POST /wake`.

## Layout

- `migrate_daemon.py` — Game VM supervisor, live migration coordinator, R2 sync, idle-sleep handoff.
- `idle_responder.py` — Lightweight idle UDP responder and geo-aware wake controller.
- `Dockerfile` — Game VM container image (expects `openjkded.i386` and `jampgamei386.so` in repo root at build time).
- `Dockerfile.idle` — Minimal multi-stage idle responder image (bundles `idle_responder.py`, `aioquic`, and `GeoLite2-Country.mmdb`).
- `Dockerfile.assets` — Base image bundling i386 runtime libs and `assets0-3.pk3`.
- `fly.toml` — Fly.io app & game VM configuration (`jka-udp-test-dp26`).
- `config/` — Secret-free JKA server configs (`server.cfg`, `125hzfull.cfg`, `125hz.cfg`, `30hz.cfg`).
- `GeoLite2-Country.mmdb` — Offline MaxMind GeoLite2 Country DB fallback for nearest-region wake routing.
- `tests/` — Local pure-Python unit & end-to-end test suites.

## Required Fly Secrets

Set via `flyctl secrets set -a jka-udp-test-dp26 ...`:

- `FLY_API_TOKEN` — Fly Machines API token (used for start/stop/region discovery).
- `MIGRATE_SHARED_SECRET` — Shared auth token for 6PN `:29071` control endpoints.
- `JKA_RCON_PASSWORD` — Server rcon password (also used for idle rcon wake).
- `JKA_PRIVATE_PASSWORD`, `JKA_JOIN_PASSWORD` — Optional server passwords.
- `JKA_WEBHOOK_ID`, `JKA_WEBHOOK_TOKEN` — Optional Discord webhook credentials.
- `WT_RESET_KEY` — Shared WebTransport stateless reset key across regions.
- `R2_ENDPOINT`, `R2_BUCKET`, `R2_ACCESS_KEY_ID`, `R2_SECRET_ACCESS_KEY` — Cloudflare R2 persistence.

## Building & Deploying

### Idle Responder

```bash
docker build -f Dockerfile.idle -t registry.fly.io/jka-udp-test-dp26:idle-vN .
flyctl auth docker
docker push registry.fly.io/jka-udp-test-dp26:idle-vN
flyctl machine update <idle-machine-id> -a jka-udp-test-dp26 \
  --image registry.fly.io/jka-udp-test-dp26:idle-vN --yes
```

### Game VMs

Copy freshly built `openjkded.i386` (built with `-DSQLITE_ENABLE_JSON1=1`) and `jampgamei386.so` into the repo root (both are gitignored), then:

```bash
docker build -f Dockerfile -t registry.fly.io/jka-udp-test-dp26:live-vN .
flyctl auth docker
docker push registry.fly.io/jka-udp-test-dp26:live-vN
flyctl machine update <ewr-machine-id> -a jka-udp-test-dp26 --image registry.fly.io/jka-udp-test-dp26:live-vN --yes
flyctl machine update <lhr-machine-id> -a jka-udp-test-dp26 --image registry.fly.io/jka-udp-test-dp26:live-vN --yes
```

> **Note:** Never leave more than one Fly Machine (`ewr`, `lhr`, or `idle`) running at the same time behind the shared Anycast UDP IP.

## Running Tests

All tests in `tests/` run locally with Python 3 standard library only (no game binaries or Fly credentials required):

```bash
python3 tests/test_idle_responder.py
python3 tests/test_local_demo_staging.py
python3 tests/test_r2_db_delta.py
python3 tests/test_r2_volume_persistence.py
```
