#!/usr/bin/env python3
"""
Tiny (~25 MB RSS) idle UDP responder for Hyperspace JKA on Fly.io (shared-cpu-1x, 256 MB).

While the performance-1x game servers (ewr/lhr) are stopped ($0 compute):
- Answers classic Q3/JKA `getinfo` and `getstatus` on 109.105.217.46:29075 without waking
  the game server (keeps server browsers & trackers happy for ~$2.19/mo).
- Sends `heartbeat QuakeArena-1` to public JKA master servers every 5 minutes so Hyperspace
  stays listed in public server browsers while asleep.
- Rate-limits `getinfo`/`getstatus` per-IP and globally (no UDP amplification).
- Wakes the target performance-1x game server automatically on:
  * Classic JKA client connect (`\\xff\\xff\\xff\\xffgetchallenge`)
  * WebTransport / QUIC v1/v2 browser handshake (Initial packet, >= 1200B)
  * Authorized RCON (`\\xff\\xff\\xff\\xffrcon <password> ...`)
  * Authenticated 6PN HTTP `POST /wake`
- Waits until the woken game server reports `map_ready=True` on 6PN `/health`, then
  immediately stops itself so Fly Anycast routes all traffic cleanly to performance-1x.
- Self-heals on boot: if a game server is already live & healthy (and not handing off),
  stops itself so idle + game server never run simultaneously.
"""

import asyncio
import base64
import datetime
import hashlib
import hmac
import http.client
import ipaddress
import json
import math
import os
import select
import signal
import socket
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

try:
    import maxminddb  # type: ignore
except ImportError:
    maxminddb = None

for _pydeps_cand in (
    "/app/.pydeps",
    os.path.join(os.path.dirname(os.path.abspath(__file__)), ".pydeps"),
):
    if os.path.isdir(_pydeps_cand) and _pydeps_cand not in sys.path:
        sys.path.insert(0, _pydeps_cand)

try:
    from aioquic.asyncio.protocol import QuicConnectionProtocol  # type: ignore
    from aioquic.asyncio.server import QuicServer  # type: ignore
    from aioquic.h3.connection import H3_ALPN, H3Connection  # type: ignore
    from aioquic.h3.events import DataReceived, DatagramReceived, HeadersReceived  # type: ignore
    from aioquic.quic.configuration import QuicConfiguration  # type: ignore
    from aioquic.quic.events import ConnectionTerminated, QuicEvent  # type: ignore
    from cryptography import x509  # type: ignore
    from cryptography.hazmat.primitives import hashes, serialization  # type: ignore
    from cryptography.hazmat.primitives.asymmetric import ec  # type: ignore
    from cryptography.x509.oid import NameOID  # type: ignore

    HAS_AIOQUIC = True
except ImportError:
    HAS_AIOQUIC = False

OOB_PREFIX = b"\xff\xff\xff\xff"
QUIC_VERSIONS = (b"\x00\x00\x00\x01", b"\x6b\x33\x43\xcf")
H3_SETTING_WEBTRANSPORT_MAX_SESSIONS = 0xC671706A
WT_CERT_R2_KEY = "config/wt_cert.pem"
WT_KEY_R2_KEY = "config/wt_key.pem"
WT_CERT_MIN_REMAINING_S = 6 * 3600
WT_CERT_MAX_LIFETIME_S = 14 * 86400
HEARTBEAT_GAME = "QuakeArena-1"
HEARTBEAT_INTERVAL_S = int(os.environ.get("IDLE_HEARTBEAT_INTERVAL", "300"))
IDLE_STATE_R2_KEY = "config/idle_state.json"
DEFAULT_MASTERS = (
    ("masterjk3.ravensoft.com", 29060),
    ("master.qtracker.com", 29060),
    ("clanservers.net", 29060),
    ("master.jkhub.org", 29060),
)

FLY_API = os.environ.get("FLY_API_URL", "https://api.machines.dev/v1").rstrip("/")
CONTROL_PORT = int(os.environ.get("MIGRATE_CONTROL_PORT", "29071"))
UDP_PORT = int(os.environ.get("JKA_UDP_PORT", "29075"))
_DEV_TOKEN = "jka-migrate-dev-token"
MIGRATE_TOKEN = os.environ.get("MIGRATE_SHARED_SECRET", "").strip()
if not MIGRATE_TOKEN:
    if os.environ.get("FLY_APP_NAME", "").strip() and not os.environ.get("FLY_API_URL", "").strip():
        raise RuntimeError("MIGRATE_SHARED_SECRET must be set when running on Fly.io")
    MIGRATE_TOKEN = _DEV_TOKEN

REGION_LABELS = {
    "ewr": "^2NYC",
    "iad": "^2VA",
    "ord": "^2CHI",
    "dfw": "^2DAL",
    "lax": "^2LA",
    "sjc": "^2SJ",
    "lhr": "^5LON",
    "ams": "^5AMS",
    "fra": "^5FRA",
    "cdg": "^5PAR",
}

# Approximate (lat, lon) coordinates of Fly.io regions for Haversine nearest-region wake routing
FLY_REGION_COORDS: dict[str, tuple[float, float]] = {
    "ewr": (40.73, -74.17),
    "iad": (38.95, -77.45),
    "bos": (42.36, -71.01),
    "ord": (41.97, -87.91),
    "dfw": (32.90, -97.04),
    "den": (39.86, -104.67),
    "atl": (33.64, -84.43),
    "mia": (25.80, -80.29),
    "lax": (33.94, -118.41),
    "sjc": (37.36, -121.93),
    "sea": (47.45, -122.31),
    "phx": (33.44, -112.01),
    "yyz": (43.68, -79.63),
    "yul": (45.47, -73.74),
    "qro": (20.62, -100.19),
    "gdl": (20.52, -103.31),
    "lhr": (51.47, -0.45),
    "ams": (52.31, 4.76),
    "fra": (50.03, 8.57),
    "cdg": (49.01, 2.55),
    "mad": (40.47, -3.56),
    "arn": (59.65, 17.92),
    "waw": (52.17, 20.97),
    "otp": (44.57, 26.08),
    "gru": (-23.43, -46.47),
    "gig": (-22.81, -43.25),
    "bog": (4.70, -74.15),
    "scl": (-33.39, -70.79),
    "eze": (-34.82, -58.54),
    "jnb": (-26.14, 28.24),
    "bom": (19.09, 72.87),
    "sin": (1.36, 103.99),
    "hkg": (22.31, 113.92),
    "nrt": (35.77, 140.39),
    "syd": (-33.95, 151.18),
}

# Offline country & continent centroids used with bundled GeoLite2-Country.mmdb
COUNTRY_COORDS: dict[str, tuple[float, float]] = {
    "US": (39.8, -98.6), "CA": (56.1, -106.3), "MX": (23.6, -102.6),
    "GB": (54.0, -2.0), "IE": (53.4, -8.2), "FR": (46.6, 2.2),
    "DE": (51.2, 10.4), "NL": (52.1, 5.3), "BE": (50.8, 4.5),
    "ES": (40.4, -3.7), "PT": (39.4, -8.2), "IT": (42.8, 12.6),
    "CH": (46.8, 8.2), "AT": (47.5, 14.6), "PL": (52.0, 19.1),
    "CZ": (49.8, 15.5), "SK": (48.7, 19.7), "HU": (47.2, 19.5),
    "RO": (45.9, 25.0), "BG": (42.7, 25.5), "HR": (45.1, 15.2),
    "RS": (44.0, 21.0), "SI": (46.1, 14.8), "BA": (43.9, 17.7),
    "UA": (48.4, 31.2), "BY": (53.7, 28.0), "RU": (55.8, 37.6),
    "SE": (60.1, 18.6), "NO": (60.5, 8.5), "DK": (56.3, 9.5),
    "FI": (61.9, 25.7), "IS": (64.9, -19.0), "EE": (58.6, 25.0),
    "LV": (56.9, 24.6), "LT": (55.2, 23.9), "GR": (39.1, 21.8),
    "TR": (39.0, 35.2), "IL": (31.0, 34.9), "AE": (24.0, 54.0),
    "BR": (-14.2, -51.9), "AR": (-34.6, -58.4), "CL": (-33.4, -70.6),
    "CO": (4.6, -74.1), "PE": (-12.0, -77.0), "VE": (6.4, -66.6),
    "AU": (-25.3, 133.8), "NZ": (-40.9, 174.9), "JP": (36.2, 138.3),
    "KR": (36.5, 127.9), "CN": (35.9, 104.2), "SG": (1.4, 103.8),
    "IN": (20.6, 78.9), "ZA": (-30.6, 22.9),
}

CONTINENT_COORDS: dict[str, tuple[float, float]] = {
    "NA": (39.8, -98.6),
    "SA": (-14.2, -51.9),
    "EU": (50.1, 9.2),
    "AF": (1.6, 17.3),
    "AS": (34.0, 100.6),
    "OC": (-25.3, 133.8),
}

GEOIP_DB_PATH = os.environ.get("IDLE_GEOIP_DB", "/app/GeoLite2-Country.mmdb").strip()
GEOIP_CITY_API_ENABLED = os.environ.get("IDLE_GEOIP_CITY_API", "1").strip() != "0"
GEOIP_CITY_API_TIMEOUT_S = float(os.environ.get("IDLE_GEOIP_CITY_TIMEOUT", "0.4"))


def haversine_km(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    r = 6371.0
    p1, p2 = math.radians(lat1), math.radians(lat2)
    dp = math.radians(lat2 - lat1)
    dl = math.radians(lon2 - lon1)
    a = math.sin(dp / 2.0) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2.0) ** 2
    return 2.0 * r * math.asin(min(1.0, math.sqrt(a)))


def extract_peer_ip(peer: str) -> str:
    s = (peer or "").strip()
    if not s:
        return ""
    if s.startswith("["):
        end = s.find("]")
        return s[1:end] if end != -1 else s
    if s.count(":") == 1:
        return s.split(":", 1)[0]
    return s


class GeoRegionResolver:
    """Two-tier GeoIP nearest-region picker: fast city API (400ms cap) + offline GeoLite2-Country.mmdb fallback."""

    def __init__(self, db_path: str = GEOIP_DB_PATH):
        self._mmdb = None
        self._db_path = db_path
        if maxminddb is not None and db_path and os.path.isfile(db_path):
            try:
                self._mmdb = maxminddb.open_database(db_path)
                log(f"[geo] Loaded local GeoIP database {db_path}")
            except Exception as e:
                log(f"[geo] Warning loading {db_path}: {e}")

    def _lookup_city_api(self, ip: str) -> tuple[float, float, str] | None:
        if not GEOIP_CITY_API_ENABLED:
            return None
        url = f"http://ip-api.com/json/{urllib.parse.quote(ip)}?fields=status,countryCode,city,lat,lon"
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "hyperspace-idle/1"})
            with urllib.request.urlopen(req, timeout=GEOIP_CITY_API_TIMEOUT_S) as resp:
                data = json.loads(resp.read().decode("utf-8"))
            if data.get("status") == "success" and data.get("lat") is not None and data.get("lon") is not None:
                cc = data.get("countryCode") or "?"
                city = data.get("city") or ""
                label = f"ip-api:{cc}/{city}" if city else f"ip-api:{cc}"
                return float(data["lat"]), float(data["lon"]), label
        except Exception:
            return None
        return None

    def _lookup_mmdb(self, ip: str) -> tuple[float, float, str] | None:
        if self._mmdb is None:
            return None
        try:
            rec = self._mmdb.get(ip)
        except Exception:
            return None
        if not isinstance(rec, dict):
            return None
        cc = ((rec.get("country") or {}).get("iso_code") or (rec.get("registered_country") or {}).get("iso_code") or "").upper()
        cont = ((rec.get("continent") or {}).get("code") or "").upper()
        if cc in COUNTRY_COORDS:
            lat, lon = COUNTRY_COORDS[cc]
            return lat, lon, f"mmdb:{cc}/{cont or '?'}"
        if cont in CONTINENT_COORDS:
            lat, lon = CONTINENT_COORDS[cont]
            return lat, lon, f"mmdb:{cc or '?'}/{cont}"
        return None

    def lookup_coords(self, ip: str) -> tuple[float, float, str] | None:
        try:
            addr = ipaddress.ip_address(ip)
            if not addr.is_global:
                return None
        except ValueError:
            return None
        res = self._lookup_city_api(ip)
        if res is not None:
            return res
        return self._lookup_mmdb(ip)

    def pick_closest_machine(
        self,
        peer_ip: str,
        games: list[dict],
        fallback_region: str,
    ) -> tuple[dict, str]:
        """Choose the available Fly game machine geographically closest to peer_ip."""
        fallback_m = next((m for m in games if (m.get("region") or "").lower() == fallback_region), games[0])
        if not peer_ip:
            return fallback_m, f"fallback->{fallback_m.get('region')}"
        coords = self.lookup_coords(peer_ip)
        if coords is None:
            return fallback_m, f"geo-unknown->fallback:{fallback_m.get('region')}"
        lat, lon, label = coords
        best_m = None
        best_km = float("inf")
        for m in games:
            reg = (m.get("region") or "").lower()
            rc = FLY_REGION_COORDS.get(reg)
            if rc is None:
                continue
            km = haversine_km(lat, lon, rc[0], rc[1])
            if km < best_km:
                best_km = km
                best_m = m
        if best_m is None:
            return fallback_m, f"{label}->no-region-coords->fallback:{fallback_m.get('region')}"
        return best_m, f"{label}->{best_m.get('region')} ({best_km:.0f}km)"


def log(msg: str) -> None:
    ts = time.strftime("%H:%M:%S")
    print(f"[idle_responder {ts}] {msg}", flush=True)


def sanitize_info_value(val: str, max_len: int = 128) -> str:
    s = (val or "").replace("\\", "").replace("\r", "").replace("\n", "").replace("\x00", "")
    return s[:max_len]


def q3_read_string_line(payload: bytes) -> str:
    """Match OpenJK MSG_ReadStringLine(): stop at NUL or LF (not CR), cap 1023, map '%' -> '.'."""
    out = bytearray()
    for b in payload:
        if b == 0 or b == 0x0A:
            break
        out.append(0x2E if b == 0x25 else b)
        if len(out) >= 1023:
            break
    return out.decode("latin1")


def q3_tokenize(text: str) -> list[str]:
    """Match OpenJK Cmd_TokenizeString2(text, qfalse): bytes <= 0x20 are whitespace (e.g. \\x02getstatus)."""
    tokens: list[str] = []
    n = len(text)
    i = 0
    while i < n and len(tokens) < 64:
        # Skip whitespace (<= 0x20) and // or /* */ comments
        while i < n:
            while i < n and ord(text[i]) <= 0x20:
                i += 1
            if i >= n:
                return tokens
            if text[i] == "/" and i + 1 < n and text[i + 1] == "/":
                return tokens
            if text[i] == "/" and i + 1 < n and text[i + 1] == "*":
                end = text.find("*/", i + 2)
                if end == -1:
                    return tokens
                i = end + 2
                continue
            break

        if text[i] == '"':
            i += 1
            start = i
            while i < n and text[i] != '"':
                i += 1
            tokens.append(text[start:i])
            if i < n:
                i += 1
            continue

        start = i
        while i < n and ord(text[i]) > 0x20:
            if text[i] == '"':
                break
            if text[i] == "/" and i + 1 < n and text[i + 1] in ("/", "*"):
                break
            i += 1
        tokens.append(text[start:i])
    return tokens


def is_valid_info_value(val: str) -> bool:
    """Match OpenJK Info_SetValueForKey() blacklist (\\, ;, ")."""
    return not any(c in val for c in ("\\", ";", '"', "\r", "\n", "\x00"))


def parse_infostring(infostr: str) -> dict[str, str]:
    parts = infostr.lstrip("\\").split("\\")
    out: dict[str, str] = {}
    for i in range(0, len(parts) - 1, 2):
        k = parts[i]
        v = parts[i + 1]
        if k:
            out[k] = v
    return out


def set_infostring_key(infostr: str, key: str, value: str) -> str:
    clean_k = sanitize_info_value(key, 64)
    clean_v = sanitize_info_value(value, 128)
    parts = infostr.lstrip("\\").split("\\")
    pairs: list[tuple[str, str]] = []
    for i in range(0, len(parts) - 1, 2):
        k, v = parts[i], parts[i + 1]
        if k and k.lower() != clean_k.lower():
            pairs.append((k, v))
    if clean_v != "":
        pairs.append((clean_k, clean_v))
    return "".join(f"\\{k}\\{v}" for k, v in pairs)


def build_default_idle_state(region: str = "ewr", server_name: str = "^5Hyper^4space", mapname: str = "mp/ctf_kejim") -> dict:
    tag = REGION_LABELS.get(region, f"^3{region.upper()}")
    hostname = f"{server_name} ^7[{tag}^7] ^1| ^7jactf.com"
    status_info = (
        f"\\version\\JAmp: v1.0.1.0 linux-i386"
        f"\\timelimit\\20\\sv_privateClients\\2\\sv_passwordlessSpectators\\1"
        f"\\sv_maxclients\\32\\sv_maxRate\\100000\\sv_location\\{region}"
        f"\\sv_hostname\\{hostname}\\sv_fps\\125\\sv_elobot\\1\\sv_autoDemo\\1"
        f"\\sv_allowDownload\\0\\protocol\\26\\mapname\\{mapname}"
        f"\\gamename\\base_enhanced\\gameversion\\26w36a\\g_gametype\\8"
        f"\\g_forcePowerDisable\\1\\g_weaponDisable\\0\\g_needpass\\0"
        f"\\fraglimit\\20\\capturedifflimit\\7\\capturelimit\\0\\dmflags\\0"
    )
    return {
        "wake_region": region,
        "hostname": hostname,
        "mapname": mapname,
        "status_infostring": status_info,
        "info_fields": {
            "protocol": "26",
            "hostname": hostname,
            "mapname": mapname,
            "sv_maxclients": "30",
            "gametype": "8",
            "needpass": "0",
            "truejedi": "0",
            "wdisable": "0",
            "fdisable": "1",
            "autodemo": "1",
        },
        "updated_at": int(time.time()),
    }


def extract_quic_long_dcid(data: bytes) -> bytes | None:
    """Extract Destination Connection ID from a QUIC Long Header packet (RFC 9000 §17.2)."""
    if len(data) < 6:
        return None
    dcid_len = data[5]
    if dcid_len > 20 or len(data) < 6 + dcid_len:
        return None
    return data[6 : 6 + dcid_len]


def is_quic_long_header(data: bytes) -> bool:
    """Detect RFC 9000 QUIC v1 / RFC 9369 QUIC v2 Long Header datagrams (Initial/0-RTT/Handshake/Retry)."""
    if len(data) < 7:
        return False
    if (data[0] & 0xC0) != 0xC0:
        return False
    return data[1:5] in QUIC_VERSIONS


def is_quic_initial_packet(data: bytes) -> bool:
    """Detect RFC 9000 QUIC v1 / RFC 9369 QUIC v2 Initial datagrams (WebTransport browser connects)."""
    if len(data) < 1200:
        return False
    b0 = data[0]
    # Long header (0x80) | Fixed bit (0x40) | Packet type Initial (v1: 0x00, v2: 0x01)
    if (b0 & 0xC0) != 0xC0:
        return False
    ver = data[1:5]
    pkt_type = (b0 >> 4) & 0x03
    if ver == b"\x00\x00\x00\x01" and pkt_type == 0:
        return True
    if ver == b"\x6b\x33\x43\xcf" and pkt_type == 1:
        return True
    return False


class LeakyBucketLimiter:
    """Simple per-IP and global rate limiter matching OpenJK SVC_RateLimit semantics."""

    def __init__(self, per_ip_burst: float = 10.0, per_ip_rate: float = 5.0,
                 global_burst: float = 150.0, global_rate: float = 100.0):
        self.per_ip_burst = per_ip_burst
        self.per_ip_rate = per_ip_rate
        self.global_burst = global_burst
        self.global_rate = global_rate
        self._global_tokens = global_burst
        self._global_ts = time.monotonic()
        self._buckets: dict[str, tuple[float, float]] = {}
        self._last_gc = time.monotonic()

    def allow(self, ip: str) -> bool:
        now = time.monotonic()
        # Global bucket
        self._global_tokens = min(
            self.global_burst,
            self._global_tokens + (now - self._global_ts) * self.global_rate,
        )
        self._global_ts = now
        if self._global_tokens < 1.0:
            return False

        # Per-IP bucket
        tokens, last_ts = self._buckets.get(ip, (self.per_ip_burst, now))
        tokens = min(self.per_ip_burst, tokens + (now - last_ts) * self.per_ip_rate)
        if tokens < 1.0:
            self._buckets[ip] = (tokens, now)
            return False
        self._buckets[ip] = (tokens - 1.0, now)
        self._global_tokens -= 1.0

        # Occasional GC to keep memory tiny
        if len(self._buckets) > 2048 and (now - self._last_gc) > 30.0:
            self._last_gc = now
            cutoff = now - 60.0
            self._buckets = {k: v for k, v in self._buckets.items() if v[1] >= cutoff}
        return True


class R2LiteClient:
    """Minimal SigV4 GET client to load config/idle_state.json from R2 on cold boot."""

    def __init__(self):
        self.endpoint = os.environ.get("R2_ENDPOINT", "").strip().rstrip("/")
        self.bucket = os.environ.get("R2_BUCKET", "").strip().strip("/")
        self.access_key = os.environ.get("R2_ACCESS_KEY_ID", "").strip()
        self.secret_key = os.environ.get("R2_SECRET_ACCESS_KEY", "").strip()
        self.region = os.environ.get("R2_REGION", "auto").strip() or "auto"
        self.parsed = urllib.parse.urlparse(self.endpoint) if self.endpoint else None
        if self.parsed and self.parsed.scheme and self.parsed.netloc:
            ep_path = self.parsed.path.strip("/")
            if ep_path and (not self.bucket or ep_path == self.bucket):
                self.bucket = self.bucket or ep_path
            self.endpoint = f"{self.parsed.scheme}://{self.parsed.netloc}"
            self.parsed = urllib.parse.urlparse(self.endpoint)

    @property
    def enabled(self) -> bool:
        return bool(self.endpoint and self.bucket and self.access_key and self.secret_key and self.parsed)

    @staticmethod
    def _hmac(key: bytes, msg: str) -> bytes:
        return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()

    def get_bytes(self, key: str, timeout: float = 10.0) -> bytes | None:
        if not self.enabled or self.parsed is None:
            return None
        host = self.parsed.netloc
        path_raw = f"/{self.bucket}/{key.lstrip('/')}"
        canonical_uri = urllib.parse.quote(path_raw, safe="/~-_.")
        now = time.gmtime()
        amz_date = time.strftime("%Y%m%dT%H%M%SZ", now)
        date_stamp = time.strftime("%Y%m%d", now)
        payload_hash = hashlib.sha256(b"").hexdigest()
        canonical_headers = f"host:{host}\nx-amz-content-sha256:{payload_hash}\nx-amz-date:{amz_date}\n"
        signed_headers = "host;x-amz-content-sha256;x-amz-date"
        canonical_request = f"GET\n{canonical_uri}\n\n{canonical_headers}\n{signed_headers}\n{payload_hash}"
        scope = f"{date_stamp}/{self.region}/s3/aws4_request"
        string_to_sign = (
            f"AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n"
            f"{hashlib.sha256(canonical_request.encode('utf-8')).hexdigest()}"
        )
        k_date = self._hmac(("AWS4" + self.secret_key).encode("utf-8"), date_stamp)
        k_region = self._hmac(k_date, self.region)
        k_service = self._hmac(k_region, "s3")
        k_signing = self._hmac(k_service, "aws4_request")
        sig = hmac.new(k_signing, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()
        auth = f"AWS4-HMAC-SHA256 Credential={self.access_key}/{scope}, SignedHeaders={signed_headers}, Signature={sig}"
        url = f"{self.endpoint}{canonical_uri}"
        req = urllib.request.Request(
            url,
            method="GET",
            headers={
                "Host": host,
                "x-amz-content-sha256": payload_hash,
                "x-amz-date": amz_date,
                "Authorization": auth,
            },
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return resp.read()
        except urllib.error.HTTPError as e:
            if e.code == 404:
                return None
            log(f"[R2] GET {key} failed ({e.code})")
            return None
        except Exception as e:
            log(f"[R2] GET {key} error: {e}")
            return None

    def put_bytes(
        self,
        key: str,
        data: bytes,
        content_type: str = "application/octet-stream",
        timeout: float = 10.0,
    ) -> bool:
        if not self.enabled or self.parsed is None:
            return False
        host = self.parsed.netloc
        path_raw = f"/{self.bucket}/{key.lstrip('/')}"
        canonical_uri = urllib.parse.quote(path_raw, safe="/~-_.")
        now = time.gmtime()
        amz_date = time.strftime("%Y%m%dT%H%M%SZ", now)
        date_stamp = time.strftime("%Y%m%d", now)
        payload_hash = hashlib.sha256(data).hexdigest()
        canonical_headers = (
            f"content-type:{content_type}\n"
            f"host:{host}\n"
            f"x-amz-content-sha256:{payload_hash}\n"
            f"x-amz-date:{amz_date}\n"
        )
        signed_headers = "content-type;host;x-amz-content-sha256;x-amz-date"
        canonical_request = f"PUT\n{canonical_uri}\n\n{canonical_headers}\n{signed_headers}\n{payload_hash}"
        scope = f"{date_stamp}/{self.region}/s3/aws4_request"
        string_to_sign = (
            f"AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n"
            f"{hashlib.sha256(canonical_request.encode('utf-8')).hexdigest()}"
        )
        k_date = self._hmac(("AWS4" + self.secret_key).encode("utf-8"), date_stamp)
        k_region = self._hmac(k_date, self.region)
        k_service = self._hmac(k_region, "s3")
        k_signing = self._hmac(k_service, "aws4_request")
        sig = hmac.new(k_signing, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()
        auth = f"AWS4-HMAC-SHA256 Credential={self.access_key}/{scope}, SignedHeaders={signed_headers}, Signature={sig}"
        url = f"{self.endpoint}{canonical_uri}"
        req = urllib.request.Request(
            url,
            data=data,
            method="PUT",
            headers={
                "Host": host,
                "Content-Type": content_type,
                "x-amz-content-sha256": payload_hash,
                "x-amz-date": amz_date,
                "Authorization": auth,
            },
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return 200 <= resp.status < 300
        except Exception as e:
            log(f"[R2] PUT {key} error: {e}")
            return False


def validate_wt_cert_pem(
    cert_pem: bytes, key_pem: bytes, min_remaining_s: float = WT_CERT_MIN_REMAINING_S
) -> tuple[str, datetime.datetime] | None:
    """Return (sha256_b64, not_after) if cert+key are a valid WebTransport ECDSA pair <= 14d."""
    if not HAS_AIOQUIC or not cert_pem or not key_pem:
        return None
    try:
        cert = x509.load_pem_x509_certificate(cert_pem)
        priv = serialization.load_pem_private_key(key_pem, password=None)
        pub_cert = cert.public_key()
        pub_priv = priv.public_key()
        if not isinstance(pub_cert, ec.EllipticCurvePublicKey):
            return None
        if pub_cert.public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        ) != pub_priv.public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        ):
            return None
        now = datetime.datetime.now(datetime.timezone.utc)
        not_before = cert.not_valid_before_utc
        not_after = cert.not_valid_after_utc
        lifetime_s = (not_after - not_before).total_seconds()
        remaining_s = (not_after - now).total_seconds()
        if not (0 < lifetime_s <= WT_CERT_MAX_LIFETIME_S and not_before <= now and remaining_s > min_remaining_s):
            return None
        der = cert.public_bytes(serialization.Encoding.DER)
        sha256_b64 = base64.b64encode(hashlib.sha256(der).digest()).decode("ascii")
        return sha256_b64, not_after
    except Exception:
        return None


def generate_wt_cert_pem(public_ip: str = "", cert_days: float = 13.0) -> tuple[bytes, bytes, str, datetime.datetime]:
    """Generate a WebTransport-compliant self-signed ECDSA P-256 certificate (<= 14 days)."""
    clamped_days = max(1.0, min(13.8, float(cert_days)))
    priv = ec.generate_private_key(ec.SECP256R1())
    now = datetime.datetime.now(datetime.timezone.utc)
    not_before = now - datetime.timedelta(minutes=30)
    not_after = now + datetime.timedelta(days=clamped_days)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "OpenJK WebTransport Sidecar")])

    san_entries: list[x509.GeneralName] = []
    seen_ips: set[object] = set()
    for ip_s in ("127.0.0.1", "::1", public_ip):
        ip_s = (ip_s or "").strip()
        if not ip_s:
            continue
        try:
            ip_obj = ipaddress.ip_address(ip_s)
            if not ip_obj.is_unspecified and ip_obj not in seen_ips:
                seen_ips.add(ip_obj)
                san_entries.append(x509.IPAddress(ip_obj))
        except ValueError:
            pass
    san_entries.append(x509.DNSName("localhost"))

    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(priv.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before)
        .not_valid_after(not_after)
        .add_extension(x509.SubjectAlternativeName(san_entries), critical=False)
        .sign(priv, hashes.SHA256())
    )
    cert_pem = cert.public_bytes(serialization.Encoding.PEM)
    key_pem = priv.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    der = cert.public_bytes(serialization.Encoding.DER)
    sha256_b64 = base64.b64encode(hashlib.sha256(der).digest()).decode("ascii")
    return cert_pem, key_pem, sha256_b64, not_after


def ensure_wt_cert(
    r2: R2LiteClient,
    cert_dir: str,
    public_ip: str = "",
    min_remaining_s: float = WT_CERT_MIN_REMAINING_S,
) -> tuple[str, str, str, datetime.datetime, str]:
    """Load shared game-server WT cert from R2, or generate & upload a fresh 13d ECDSA P-256 cert."""
    os.makedirs(cert_dir, mode=0o700, exist_ok=True)
    cert_path = os.path.join(cert_dir, "cert.pem")
    key_path = os.path.join(cert_dir, "key.pem")

    source = "generated"
    cert_pem: bytes | None = None
    key_pem: bytes | None = None
    validated: tuple[str, datetime.datetime] | None = None

    if r2.enabled:
        r2_cert = r2.get_bytes(WT_CERT_R2_KEY, timeout=8.0)
        r2_key = r2.get_bytes(WT_KEY_R2_KEY, timeout=8.0)
        if r2_cert and r2_key:
            validated = validate_wt_cert_pem(r2_cert, r2_key, min_remaining_s=min_remaining_s)
            if validated is not None:
                cert_pem, key_pem = r2_cert, r2_key
                source = "r2"
            else:
                log("[WT] R2 wt_cert.pem is expired or near expiry; rotating fresh 13d ECDSA P-256 cert")

    if validated is None:
        cert_pem, key_pem, sha256_b64, not_after = generate_wt_cert_pem(public_ip=public_ip)
        if r2.enabled:
            ok_c = r2.put_bytes(WT_CERT_R2_KEY, cert_pem, content_type="application/x-pem-file")
            ok_k = r2.put_bytes(WT_KEY_R2_KEY, key_pem, content_type="application/x-pem-file")
            if ok_c and ok_k:
                log(f"[WT] Synced rotated cert to R2 ({WT_CERT_R2_KEY}, sha256={sha256_b64})")
    else:
        sha256_b64, not_after = validated

    assert cert_pem is not None and key_pem is not None
    with open(cert_path, "wb") as f:
        f.write(cert_pem)
    fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, key_pem)
    finally:
        os.close(fd)

    return cert_path, key_path, sha256_b64, not_after, source


if HAS_AIOQUIC:
    class _IdleH3Connection(H3Connection):
        """H3Connection advertising both legacy ENABLE_WEBTRANSPORT and WEBTRANSPORT_MAX_SESSIONS."""

        def _get_local_settings(self) -> dict[int, int]:
            settings = super()._get_local_settings()
            if self._enable_webtransport:
                settings[H3_SETTING_WEBTRANSPORT_MAX_SESSIONS] = 64
            return settings

    class IdleWebTransportProtocol(QuicConnectionProtocol):
        """Minimal HTTP/3 + WebTransport endpoint for wt_probe.py and one-click browser wake."""

        def __init__(self, *args, idle: "IdleResponder", **kwargs):
            super().__init__(*args, **kwargs)
            self.idle = idle
            self._h3: _IdleH3Connection | None = None
            self._sessions: set[int] = set()

        def _peer_addr(self) -> tuple[str, int]:
            try:
                paths = getattr(self._quic, "_network_paths", None)
                if paths and len(paths) > 0 and paths[0].addr:
                    raw_ip = str(paths[0].addr[0]).strip()
                    port = int(paths[0].addr[1])
                    ip_obj = ipaddress.ip_address(raw_ip)
                    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped:
                        raw_ip = str(ip_obj.ipv4_mapped)
                    return raw_ip, port
            except Exception:
                pass
            return "0.0.0.0", 0

        def quic_event_received(self, event: QuicEvent) -> None:
            if isinstance(event, ConnectionTerminated):
                self._sessions.clear()
                return

            if self._h3 is None:
                self._h3 = _IdleH3Connection(self._quic, enable_webtransport=True)

            for h3_event in self._h3.handle_event(event):
                self._handle_h3_event(h3_event)

        def _send_http_response(self, stream_id: int, status: int, content_type: str, body: bytes) -> None:
            if self._h3 is None:
                return
            self._h3.send_headers(
                stream_id=stream_id,
                headers=[
                    (b":status", str(status).encode("ascii")),
                    (b"content-type", content_type.encode("ascii")),
                    (b"access-control-allow-origin", b"*"),
                    (b"content-length", str(len(body)).encode("ascii")),
                ],
                end_stream=(len(body) == 0),
            )
            if body:
                self._h3.send_data(stream_id=stream_id, data=body, end_stream=True)
            self.transmit()

        def _handle_h3_event(self, event) -> None:
            if self._h3 is None:
                return
            if isinstance(event, HeadersReceived):
                headers = {k.lower(): v for k, v in event.headers}
                method = headers.get(b":method", b"").decode("ascii", "ignore")
                protocol = headers.get(b":protocol", b"").decode("ascii", "ignore")
                path = headers.get(b":path", b"/").decode("utf-8", "ignore")

                if method == "CONNECT" and protocol == "webtransport":
                    clean_path = path.split("?", 1)[0]
                    if not clean_path.startswith("/jk/"):
                        self._send_http_response(event.stream_id, 404, "text/plain", b"Unknown WebTransport route")
                        return
                    self._sessions.add(event.stream_id)
                    self.idle.stats["wt_connects"] += 1
                    peer_ip, peer_port = self._peer_addr()
                    self.idle.trigger_wake(reason="webtransport-connect", peer=f"{peer_ip}:{peer_port}")
                    self._h3.send_headers(
                        stream_id=event.stream_id,
                        headers=[(b":status", b"200")],
                        end_stream=False,
                    )
                    self.transmit()
                    log(f"[WT] Accepted CONNECT {clean_path} from {peer_ip}:{peer_port}; wake triggered")
                    return

                if method == "GET" and path.split("?", 1)[0] == "/cert-hash" and self.idle.wt_cert_sha256:
                    payload: dict[str, object] = {"sha256_base64": self.idle.wt_cert_sha256}
                    if self.idle.wt_cert_not_after is not None:
                        now = datetime.datetime.now(datetime.timezone.utc)
                        payload["not_after"] = self.idle.wt_cert_not_after.isoformat()
                        payload["remaining_seconds"] = max(0, int((self.idle.wt_cert_not_after - now).total_seconds()))
                    self._send_http_response(event.stream_id, 200, "application/json", json.dumps(payload).encode("utf-8"))
                    return

                self._send_http_response(event.stream_id, 404, "text/plain", b"Not Found")
                return

            if isinstance(event, DataReceived):
                if event.stream_ended:
                    self._sessions.discard(event.stream_id)
                return

            if isinstance(event, DatagramReceived):
                if event.stream_id not in self._sessions or not event.data:
                    return
                peer_addr = self._peer_addr()
                reply = self.idle.handle_udp_packet(event.data, peer_addr, via_wt=True)
                if reply and not self.idle.shutting_down:
                    self._h3.send_datagram(event.stream_id, reply)
                    self.transmit()

    class IdleQuicDemuxServer(QuicServer):
        """Single-socket UDP demux: classic JKA OOB + ASE disconnect pings + QUIC/HTTP/3 WebTransport."""

        def __init__(self, *, idle: "IdleResponder", max_conns: int = 64, **kwargs):
            super().__init__(**kwargs)
            self.idle = idle
            self.max_conns = max_conns

        def active_connection_count(self) -> int:
            return len(set(self._protocols.values()))

        def close_all_connections(self, reason: str = "server awake") -> None:
            for proto in list(set(self._protocols.values())):
                try:
                    proto._quic.close(error_code=0x00, reason_phrase=reason)
                    proto.transmit()
                except Exception:
                    pass

        def datagram_received(self, data: bytes | str, addr) -> None:
            if self.idle.shutting_down or not data:
                return
            if isinstance(data, str):
                data = data.encode("latin1")
            transport = self._transport
            if transport is None:
                return

            # 1. Classic JKA OOB packets (\xff\xff\xff\xff...) -> fast direct reply
            if data.startswith(OOB_PREFIX):
                try:
                    reply = self.idle.handle_udp_packet(data, addr, via_wt=False)
                    if reply and not self.idle.shutting_down:
                        transport.sendto(reply, addr)
                except Exception as e:
                    log(f"UDP OOB handler error: {e}")
                return

            # 2. QUIC Long Header (v1/v2 Initial, 0-RTT, Handshake, Retry)
            if is_quic_long_header(data):
                if is_quic_initial_packet(data):
                    dcid = extract_quic_long_dcid(data)
                    if dcid is None or dcid not in self._protocols:
                        ip = addr[0]
                        if self.active_connection_count() >= self.max_conns or not self.idle.quic_limiter.allow(ip):
                            self.idle.stats["dropped_ratelimit"] += 1
                            return
                        self.idle.stats["wt_handshakes"] += 1
                try:
                    super().datagram_received(data, addr)
                except Exception as e:
                    log(f"QUIC long-header error: {e}")
                return

            # 3. QUIC Short Header (1-RTT) matching an active server CID
            cid_len = self._configuration.connection_id_length
            if (data[0] & 0xC0) == 0x40 and len(data) > 1 + cid_len and data[1:1 + cid_len] in self._protocols:
                try:
                    super().datagram_received(data, addr)
                except Exception as e:
                    log(f"QUIC short-header error: {e}")
                return

            # 4. Unrecognized non-OOB packet (e.g. All-Seeing Eye "ping") -> 14B disconnect
            try:
                reply = self.idle.handle_non_oob_ping(data, addr)
                if reply and not self.idle.shutting_down:
                    transport.sendto(reply, addr)
            except Exception as e:
                log(f"UDP non-OOB handler error: {e}")


def fly_api_request(method: str, path: str, body=None, timeout: float = 15.0):
    token = os.environ.get("FLY_API_TOKEN", "").strip()
    if not token:
        raise RuntimeError("FLY_API_TOKEN is not set")
    url = f"{FLY_API}{path}"
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(
        url,
        data=data,
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
        },
        method=method,
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read()
        return resp.status, (json.loads(raw.decode()) if raw else None)


def is_idle_machine(m: dict) -> bool:
    meta = (m.get("config") or {}).get("metadata") or {}
    return meta.get("jka_role") == "idle"


def list_game_machines() -> list[dict]:
    app = os.environ.get("FLY_APP_NAME", "").strip()
    if not app or not os.environ.get("FLY_API_TOKEN", "").strip():
        return []
    _, machines = fly_api_request("GET", f"/apps/{app}/machines")
    return [m for m in (machines or []) if not is_idle_machine(m)]


def peer_health_check(host: str, port: int, timeout: float = 1.5) -> dict | None:
    conn = http.client.HTTPConnection(host.strip("[]"), int(port), timeout=timeout)
    try:
        conn.request("GET", "/health", headers={"X-Migrate-Token": MIGRATE_TOKEN})
        resp = conn.getresponse()
        body = resp.read()
        if resp.status == 200:
            return json.loads(body.decode("utf-8"))
        return None
    except Exception:
        return None
    finally:
        try:
            conn.close()
        except Exception:
            pass


class IdleResponder:
    def __init__(self):
        self.region = os.environ.get("FLY_REGION", "ewr")
        self.default_wake_region = os.environ.get("IDLE_DEFAULT_WAKE_REGION", "ewr").strip().lower() or "ewr"
        self.server_name = os.environ.get("JKA_SERVER_NAME", "^5Hyper^4space").strip() or "^5Hyper^4space"
        self.default_map = os.environ.get("JKA_DEFAULT_MAP", "mp/ctf_kejim").strip() or "mp/ctf_kejim"
        self.rcon_password = os.environ.get("JKA_RCON_PASSWORD", "").strip()
        self.udp_port = UDP_PORT
        self.bound_udp_port = 0
        self.net_ip = os.environ.get("JKA_NET_IP", "").strip()
        self.control_port = CONTROL_PORT
        self.enable_heartbeats = os.environ.get("IDLE_HEARTBEATS", "1").strip() != "0"
        self.wt_requested = os.environ.get("IDLE_WT_ENABLED", "1").strip() != "0"
        self.wt_public_ip = os.environ.get("WT_PUBLIC_IP", "109.105.217.46").strip()
        self.wt_cert_dir = os.environ.get("IDLE_WT_CERT_DIR", "").strip() or os.path.join(
            tempfile.gettempdir(), f"idle_wt_{os.getpid()}"
        )
        self.wt_enabled = False
        self.wt_cert_sha256 = ""
        self.wt_cert_not_after: datetime.datetime | None = None
        self.wt_cert_source = ""
        self._wt_cert_lock = threading.Lock()
        self._quic_config = None
        self._quic_server = None
        self._udp_transport = None
        self._async_loop: asyncio.AbstractEventLoop | None = None

        self.state_lock = threading.Lock()
        self.state = build_default_idle_state(
            region=self.default_wake_region,
            server_name=self.server_name,
            mapname=self.default_map,
        )
        self.handoff_received_at = 0.0

        self.wake_lock = threading.Lock()
        self.waking = False
        self.shutting_down = False
        self.ready = False

        self.udp_sock: socket.socket | None = None
        self.limiter = LeakyBucketLimiter(per_ip_burst=15.0, per_ip_rate=8.0, global_burst=150.0, global_rate=100.0)
        self.disconnect_limiter = LeakyBucketLimiter(per_ip_burst=20.0, per_ip_rate=10.0, global_burst=200.0, global_rate=150.0)
        self.quic_limiter = LeakyBucketLimiter(per_ip_burst=20.0, per_ip_rate=10.0, global_burst=100.0, global_rate=50.0)
        self.stats = {
            "getstatus": 0,
            "getinfo": 0,
            "disconnect_pings": 0,
            "wt_handshakes": 0,
            "wt_connects": 0,
            "wake_triggers": 0,
            "dropped_ratelimit": 0,
            "heartbeats_sent": 0,
            "unknown_oob": 0,
            "non_oob_ignored": 0,
        }
        self._recent_unknown_oob: list[str] = []
        self._recent_non_oob: list[str] = []
        self.r2 = R2LiteClient()
        self.geo = GeoRegionResolver()

    def refresh_wt_cert(self, reason: str = "init") -> tuple[str, str] | None:
        if not (HAS_AIOQUIC and self.wt_requested):
            return None
        with self._wt_cert_lock:
            try:
                cert_path, key_path, sha256_b64, not_after, source = ensure_wt_cert(
                    self.r2, self.wt_cert_dir, public_ip=self.wt_public_ip
                )
            except Exception as e:
                log(f"[WT] Failed to prepare certificate ({reason}): {e}")
                return None
            changed = sha256_b64 != self.wt_cert_sha256
            self.wt_cert_sha256 = sha256_b64
            self.wt_cert_not_after = not_after
            self.wt_cert_source = source
            rem_days = (not_after - datetime.datetime.now(datetime.timezone.utc)).total_seconds() / 86400.0
            if changed or reason == "init":
                log(f"[WT] Loaded ECDSA cert ({source}, {reason}): sha256={sha256_b64} ({rem_days:.1f}d left)")
            if changed and self._quic_config is not None and self._async_loop is not None and self._async_loop.is_running():
                cfg = self._quic_config
                self._async_loop.call_soon_threadsafe(cfg.load_cert_chain, cert_path, key_path)
            return cert_path, key_path

    def load_state_from_r2(self) -> None:
        if not self.r2.enabled:
            return
        raw = self.r2.get_bytes(IDLE_STATE_R2_KEY, timeout=8.0)
        if not raw:
            log(f"[R2] {IDLE_STATE_R2_KEY} not present; using default idle state (wake_region={self.default_wake_region})")
            return
        try:
            data = json.loads(raw.decode("utf-8"))
            self.apply_state_update(data, source="r2")
        except Exception as e:
            log(f"[R2] Warning parsing {IDLE_STATE_R2_KEY}: {e}")

    def apply_state_update(self, data: dict, source: str = "handoff") -> None:
        if not isinstance(data, dict):
            return
        with self.state_lock:
            wake_reg = (data.get("wake_region") or "").strip().lower()
            if wake_reg:
                self.state["wake_region"] = wake_reg
            if data.get("hostname"):
                self.state["hostname"] = str(data["hostname"])
            if data.get("mapname"):
                self.state["mapname"] = str(data["mapname"])
            if data.get("status_infostring"):
                # Strip any transient challenge key from captured serverinfo
                self.state["status_infostring"] = set_infostring_key(str(data["status_infostring"]), "challenge", "")
            if isinstance(data.get("info_fields"), dict):
                merged = dict(self.state.get("info_fields") or {})
                merged.pop("country", None)  # belongs to the region that just ran, which may not announce one
                merged.update({str(k): str(v) for k, v in data["info_fields"].items()})
                self.state["info_fields"] = merged
            self.state["updated_at"] = int(data.get("updated_at") or time.time())
            if source == "handoff":
                self.handoff_received_at = time.monotonic()
            log(
                f"Loaded idle state ({source}): wake_region={self.state['wake_region']} "
                f"map={self.state['mapname']} hostname='{self.state['hostname']}'"
            )

    def build_status_response(self, challenge: str) -> bytes | None:
        # Match OpenJK SVC_Status: reject absurdly long challenges (> 128 chars)
        if len(challenge) > 128:
            return None
        with self.state_lock:
            base_info = self.state["status_infostring"]
        # Match OpenJK Info_SetValueForKey: ignore challenge containing \, ;, " rather than failing
        chal_prefix = f"\\challenge\\{challenge}" if (challenge and is_valid_info_value(challenge)) else ""
        # Match OpenJK MAX_INFO_STRING (1024, i.e. <= 1023 chars) & prepend \challenge\ at front
        max_len = 1023
        if len(chal_prefix) + len(base_info) <= max_len:
            info = chal_prefix + base_info
        else:
            parts = base_info.lstrip("\\").split("\\")
            pairs = [(parts[i], parts[i + 1]) for i in range(0, len(parts) - 1, 2) if parts[i] and parts[i].lower() != "challenge"]
            budget = max_len - len(chal_prefix)
            kept: list[str] = []
            used = 0
            for k, v in pairs:
                seg = f"\\{k}\\{v}"
                if used + len(seg) > budget:
                    continue
                kept.append(seg)
                used += len(seg)
            info = chal_prefix + "".join(kept)
        return OOB_PREFIX + f"statusResponse\n{info}\n".encode("latin1", errors="replace")

    def build_info_response(self, challenge: str) -> bytes | None:
        # Match OpenJK SVC_Info: reject absurdly long challenges (> 128 chars)
        if len(challenge) > 128:
            return None
        with self.state_lock:
            fields = dict(self.state.get("info_fields") or {})
            hostname = self.state.get("hostname") or fields.get("hostname", self.server_name)
            mapname = self.state.get("mapname") or fields.get("mapname", self.default_map)
        pairs: list[tuple[str, str]] = []
        if fields.get("game"):
            pairs.append(("game", sanitize_info_value(fields["game"], 64)))
        if fields.get("maxPing") and fields.get("maxPing") != "0":
            pairs.append(("maxPing", sanitize_info_value(fields["maxPing"], 16)))
        if fields.get("minPing") and fields.get("minPing") != "0":
            pairs.append(("minPing", sanitize_info_value(fields["minPing"], 16)))
        if fields.get("country"):
            pairs.append(("country", sanitize_info_value(fields["country"], 2)))
        pairs.extend([
            ("autodemo", fields.get("autodemo", "1")),
            ("fdisable", fields.get("fdisable", "1")),
            ("wdisable", fields.get("wdisable", "0")),
            ("truejedi", fields.get("truejedi", "0")),
            ("needpass", fields.get("needpass", "0")),
            ("gametype", fields.get("gametype", "8")),
            ("sv_maxclients", fields.get("sv_maxclients", "30")),
            ("g_humanplayers", "0"),
            ("clients", "0"),
            ("mapname", sanitize_info_value(mapname, 64)),
            ("hostname", sanitize_info_value(hostname, 128)),
            ("protocol", fields.get("protocol", "26")),
        ])
        if challenge and is_valid_info_value(challenge):
            pairs.append(("challenge", challenge))
        infostr = "".join(f"\\{k}\\{v}" for k, v in pairs)
        return OOB_PREFIX + f"infoResponse\n{infostr}".encode("latin1", errors="replace")

    def resolve_udp_ip(self) -> str:
        forced = os.environ.get("JKA_NET_IP", "").strip() or self.net_ip
        if forced:
            return forced
        try:
            ip = socket.gethostbyname("fly-global-services")
            log(f"Resolved fly-global-services -> {ip}")
            return ip
        except OSError:
            return "0.0.0.0"

    def _is_valid_rcon_password(self, supplied: str) -> bool:
        if not self.rcon_password or not supplied:
            return False
        return hmac.compare_digest(supplied.encode("utf-8"), self.rcon_password.encode("utf-8"))

    def handle_non_oob_ping(self, data: bytes, addr: tuple[str, int]) -> bytes | None:
        """Match OpenJK SV_PacketEvent() line 1059: reply 14B \\xff\\xff\\xff\\xffdisconnect to non-OOB probes (e.g. ASE ping)."""
        ip = addr[0]
        sig = f"{len(data)}:{data[:16].hex()}"
        if sig not in self._recent_non_oob:
            self._recent_non_oob = (self._recent_non_oob + [sig])[-10:]
        if not self.disconnect_limiter.allow(ip):
            self.stats["dropped_ratelimit"] += 1
            self.stats["non_oob_ignored"] += 1
            return None
        self.stats["disconnect_pings"] += 1
        return OOB_PREFIX + b"disconnect"

    def handle_udp_packet(self, data: bytes, addr: tuple[str, int], via_wt: bool = False) -> bytes | None:
        """Process one incoming UDP (or WebTransport) datagram. Returns reply bytes (if any) and triggers wake."""
        if not data:
            return None
        ip = addr[0]
        if data.startswith(OOB_PREFIX):
            # Match OpenJK SV_ConnectionlessPacket: MSG_ReadStringLine() + Cmd_TokenizeString()
            line = q3_read_string_line(data[4:])
            tokens = q3_tokenize(line)
            if not tokens:
                return None
            cmd = tokens[0].lower()
            arg1 = tokens[1] if len(tokens) > 1 else ""

            if cmd == "getstatus":
                if not self.limiter.allow(ip):
                    self.stats["dropped_ratelimit"] += 1
                    return None
                self.stats["getstatus"] += 1
                return self.build_status_response(arg1)

            if cmd == "getinfo":
                if not self.limiter.allow(ip):
                    self.stats["dropped_ratelimit"] += 1
                    return None
                self.stats["getinfo"] += 1
                return self.build_info_response(arg1)

            if cmd == "getchallenge":
                self.trigger_wake(reason="getchallenge", peer=f"{ip}:{addr[1]}")
                return None

            if cmd == "rcon":
                if self._is_valid_rcon_password(arg1):
                    self.trigger_wake(reason="rcon", peer=f"{ip}:{addr[1]}")
                    return OOB_PREFIX + b"print\n[Hyperspace] Server is waking up (~4s) - please retry rcon.\n"
                return None

            if cmd in ("disconnect", "ipauthorize"):
                return None

            self.stats["unknown_oob"] += 1
            if cmd not in self._recent_unknown_oob:
                self._recent_unknown_oob = (self._recent_unknown_oob + [cmd[:32]])[-10:]
            return None

        if not via_wt and is_quic_initial_packet(data):
            self.trigger_wake(reason="quic-initial", peer=f"{ip}:{addr[1]}")
            return None

        return self.handle_non_oob_ping(data, addr)

    def trigger_wake(self, reason: str, peer: str = "", target_region: str = "") -> bool:
        with self.wake_lock:
            if self.waking or self.shutting_down:
                return False
            self.waking = True
            self.stats["wake_triggers"] += 1
        threading.Thread(
            target=self._wake_worker,
            args=(reason, peer, target_region),
            name="idle-wake",
            daemon=True,
        ).start()
        return True

    def _wake_worker(self, reason: str, peer: str, explicit_region: str) -> None:
        t0 = time.monotonic()
        app = os.environ.get("FLY_APP_NAME", "").strip()
        peer_ip = extract_peer_ip(peer)
        with self.state_lock:
            fallback_region = (self.state.get("wake_region") or self.default_wake_region).strip().lower()
        explicit_reg = (explicit_region or "").strip().lower()
        log(
            f"WAKE triggered (reason={reason}, peer={peer or 'api'}, "
            f"explicit_region={explicit_reg or 'auto-geo'}, fallback={fallback_region})"
        )

        try:
            # If we just received a /sleep_handoff moments ago, give the sleeping game server a beat to stop cleanly.
            if self.handoff_received_at > 0.0:
                since_handoff = time.monotonic() - self.handoff_received_at
                if since_handoff < 1.5:
                    time.sleep(1.5 - since_handoff)

            target_m = None
            pick_detail = ""
            for _ in range(30):
                games = list_game_machines()
                if not games:
                    raise RuntimeError("No game Fly Machines found in app")
                # If any game machine is already started/starting, just wait for it!
                running = [m for m in games if m.get("state") in ("started", "starting")]
                if running:
                    target_m = running[0]
                    pick_detail = f"already-running:{target_m.get('region')}"
                    break
                if explicit_reg:
                    cand = next((m for m in games if (m.get("region") or "").lower() == explicit_reg), games[0])
                    pick_detail = f"explicit:{cand.get('region')}"
                else:
                    cand, pick_detail = self.geo.pick_closest_machine(peer_ip, games, fallback_region)
                if cand.get("state") == "stopping":
                    time.sleep(0.5)
                    continue
                target_m = cand
                break

            if not target_m:
                raise RuntimeError("Timed out waiting for game machine to finish stopping")

            target_id = target_m["id"]
            target_reg = target_m.get("region", fallback_region)
            target_ip = target_m["private_ip"]
            target_port = int(target_m.get("control_port", self.control_port))

            if target_m.get("state") not in ("started", "starting"):
                log(f"Starting performance game server {target_id} ({target_reg}, selection={pick_detail})...")
                fly_api_request("POST", f"/apps/{app}/machines/{target_id}/start")
            else:
                log(f"Game server {target_id} ({target_reg}) already {target_m.get('state')}; waiting for map_ready...")

            # Poll 6PN /health until openjkded has bound UDP 29075 and loaded the map
            live = False
            while time.monotonic() - t0 < 50.0:
                info = peer_health_check(target_ip, target_port, timeout=1.5)
                if info:
                    if info.get("map_ready") is True:
                        live = True
                        break
                    # Backward compatibility with older daemon images that only expose ready+standby
                    if "map_ready" not in info and info.get("ready") is True and not info.get("standby"):
                        live = True
                        break
                time.sleep(0.1)

            if not live:
                raise RuntimeError(f"Game server {target_id} ({target_reg}) did not report map_ready within 50s")

            log(
                f"Game server {target_id} ({target_reg}) is LIVE in {(time.monotonic() - t0)*1000:.0f} ms! "
                f"Stopping idle responder..."
            )
            self._self_stop()
        except Exception as e:
            log(f"WAKE FAILED ({e}); staying alive to handle retries")
            with self.wake_lock:
                self.waking = False

    def send_udp(self, pkt: bytes, addr: tuple[str, int]) -> bool:
        loop = self._async_loop
        transport = self._udp_transport
        if loop is not None and transport is not None and loop.is_running():
            try:
                loop.call_soon_threadsafe(transport.sendto, pkt, addr)
                return True
            except RuntimeError:
                return False
        sock = self.udp_sock
        if sock is not None:
            sock.sendto(pkt, addr)
            return True
        return False

    def close_udp(self, close_reason: str = "server awake") -> None:
        loop = self._async_loop
        qserver = self._quic_server
        transport = self._udp_transport
        if loop is not None and loop.is_running():
            done = threading.Event()

            def _graceful_close() -> None:
                if qserver is not None:
                    qserver.close_all_connections(reason=close_reason)
                loop.call_later(0.06, _finish_close)

            def _finish_close() -> None:
                if transport is not None:
                    try:
                        transport.close()
                    except Exception:
                        pass
                loop.stop()
                done.set()

            try:
                loop.call_soon_threadsafe(_graceful_close)
                done.wait(timeout=0.4)
            except RuntimeError:
                pass
        if self.udp_sock is not None:
            try:
                self.udp_sock.close()
            except OSError:
                pass

    def _self_stop(self) -> None:
        self.shutting_down = True
        self.close_udp(close_reason="server awake")
        app = os.environ.get("FLY_APP_NAME", "").strip()
        my_id = os.environ.get("FLY_MACHINE_ID", "").strip()
        if app and my_id and os.environ.get("FLY_API_TOKEN", "").strip():
            try:
                fly_api_request("POST", f"/apps/{app}/machines/{my_id}/stop", timeout=5.0)
            except Exception as e:
                log(f"Self-stop API note: {e}")
        os._exit(0)

    def _startup_self_heal_check(self) -> None:
        """If a game server is already live & healthy on startup (not handing off), stop idle to avoid Anycast split."""
        time.sleep(4.0)
        if self.shutting_down or self.waking or self.handoff_received_at > 0.0:
            return
        try:
            for m in list_game_machines():
                if m.get("state") == "started":
                    info = peer_health_check(m["private_ip"], int(m.get("control_port", self.control_port)), timeout=1.5)
                    if info and (info.get("map_ready") or (info.get("ready") and not info.get("standby"))):
                        if self.handoff_received_at > 0.0:
                            return
                        log(
                            f"[self-heal] Game server {m['id']} ({m.get('region')}) is already LIVE; "
                            f"stopping redundant idle responder"
                        )
                        self._self_stop()
                        return
        except Exception as e:
            log(f"[self-heal] Check note: {e}")

    def _heartbeat_loop(self) -> None:
        pkt = OOB_PREFIX + f"heartbeat {HEARTBEAT_GAME}\n".encode("ascii")
        # Initial short wait so UDP socket is bound
        time.sleep(2.0)
        while not self.shutting_down:
            if self.wt_enabled and self.wt_cert_not_after is not None:
                rem_s = (self.wt_cert_not_after - datetime.datetime.now(datetime.timezone.utc)).total_seconds()
                if rem_s < WT_CERT_MIN_REMAINING_S:
                    self.refresh_wt_cert(reason="expiry")
            if self.enable_heartbeats and self.ready and not self.waking:
                for host, port in DEFAULT_MASTERS:
                    try:
                        ip = socket.gethostbyname(host)
                        if self.send_udp(pkt, (ip, port)):
                            self.stats["heartbeats_sent"] += 1
                    except Exception as e:
                        log(f"[heartbeat] {host}:{port} note: {e}")
                log(f"[heartbeat] Sent '{HEARTBEAT_GAME}' to {len(DEFAULT_MASTERS)} master server(s)")
            # Sleep in 1s chunks so shutdown exits cleanly
            for _ in range(max(10, HEARTBEAT_INTERVAL_S)):
                if self.shutting_down:
                    return
                time.sleep(1.0)

    def _udp_loop_quic(self, bind_ip: str, cert_path: str, key_path: str) -> None:
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)

        def _quiet_udp_err(l: asyncio.AbstractEventLoop, context: dict) -> None:
            exc = context.get("exception")
            if isinstance(exc, (ConnectionError, OSError)):
                return
            l.default_exception_handler(context)

        loop.set_exception_handler(_quiet_udp_err)
        self._async_loop = loop

        cfg = QuicConfiguration(
            is_client=False,
            alpn_protocols=H3_ALPN,
            max_datagram_frame_size=65536,
            idle_timeout=30.0,
        )
        cfg.load_cert_chain(cert_path, key_path)
        self._quic_config = cfg

        async def _start() -> tuple[asyncio.DatagramTransport, IdleQuicDemuxServer]:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind((bind_ip, self.udp_port))
            sock.setblocking(False)
            return await loop.create_datagram_endpoint(
                lambda: IdleQuicDemuxServer(
                    idle=self,
                    configuration=cfg,
                    create_protocol=lambda *a, **kw: IdleWebTransportProtocol(*a, idle=self, **kw),
                ),
                sock=sock,
            )

        try:
            transport, protocol = loop.run_until_complete(_start())
            self._udp_transport = transport
            self._quic_server = protocol
            sockname = transport.get_extra_info("sockname")
            if sockname:
                self.bound_udp_port = int(sockname[1])
            self.wt_enabled = True
            self.ready = True
            log(
                f"Idle UDP+QUIC/WebTransport responder listening on {bind_ip}:{self.bound_udp_port or self.udp_port} "
                f"(wake_region={self.state['wake_region']}, wt_cert={self.wt_cert_sha256[:12]}...)"
            )
            loop.run_forever()
        finally:
            try:
                if self._udp_transport is not None:
                    self._udp_transport.close()
            except Exception:
                pass
            try:
                pending = asyncio.all_tasks(loop)
                for task in pending:
                    task.cancel()
                if pending:
                    loop.run_until_complete(asyncio.gather(*pending, return_exceptions=True))
            except Exception:
                pass
            loop.close()

    def _udp_loop(self) -> None:
        bind_ip = self.resolve_udp_ip()
        cert_pair = self.refresh_wt_cert(reason="init")
        if cert_pair is not None:
            cert_path, key_path = cert_pair
            try:
                self._udp_loop_quic(bind_ip, cert_path, key_path)
                return
            except Exception as e:
                if self.shutting_down:
                    return
                log(f"[WT] QUIC demux startup failed ({e}); falling back to raw UDP responder")

        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((bind_ip, self.udp_port))
        sock.setblocking(False)
        self.udp_sock = sock
        self.bound_udp_port = int(sock.getsockname()[1])
        self.ready = True
        log(f"Idle UDP responder listening on {bind_ip}:{self.bound_udp_port} (wake_region={self.state['wake_region']})")

        while not self.shutting_down:
            try:
                rlist, _, _ = select.select([sock], [], [], 0.5)
            except (OSError, ValueError):
                break
            if not rlist:
                continue
            try:
                data, addr = sock.recvfrom(4096)
            except OSError:
                continue
            try:
                reply = self.handle_udp_packet(data, addr)
                if reply and not self.shutting_down:
                    sock.sendto(reply, addr)
            except Exception as e:
                log(f"UDP handler error: {e}")

    def start_background_threads(self) -> None:
        self.load_state_from_r2()
        threading.Thread(target=self._udp_loop, name="idle-udp", daemon=True).start()
        threading.Thread(target=self._heartbeat_loop, name="idle-heartbeat", daemon=True).start()
        threading.Thread(target=self._startup_self_heal_check, name="idle-self-heal", daemon=True).start()


class IPv6ThreadingHTTPServer(ThreadingHTTPServer):
    address_family = socket.AF_INET6


def make_handler(idle: IdleResponder):
    class ControlHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt, *args):
            log(f"HTTP {self.address_string()} - {fmt % args}")

        def _send_reply(self, code: int, body: bytes | str = b"", content_type: str = "text/plain; charset=utf-8") -> None:
            raw = body.encode("utf-8") if isinstance(body, str) else body
            self.send_response(code)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Connection", "close")
            self.end_headers()
            if raw:
                self.wfile.write(raw)

        def _check_auth(self) -> bool:
            supplied = self.headers.get("X-Migrate-Token") or ""
            if not hmac.compare_digest(supplied.encode("utf-8"), MIGRATE_TOKEN.encode("utf-8")):
                self._send_reply(403, b"forbidden")
                return False
            return True

        def do_GET(self):
            if not self._check_auth():
                return
            if self.path == "/health":
                with idle.state_lock:
                    wake_reg = idle.state.get("wake_region", idle.default_wake_region)
                    mapname = idle.state.get("mapname", idle.default_map)
                    hostname = idle.state.get("hostname", "")
                body = json.dumps({
                    "role": "idle",
                    "region": idle.region,
                    "ready": idle.ready,
                    "waking": idle.waking,
                    "wake_region": wake_reg,
                    "geoip_db_loaded": idle.geo._mmdb is not None,
                    "wt_enabled": idle.wt_enabled,
                    "wt_cert_sha256": idle.wt_cert_sha256,
                    "wt_cert_source": idle.wt_cert_source,
                    "wt_cert_not_after": idle.wt_cert_not_after.isoformat() if idle.wt_cert_not_after else "",
                    "wt_active_conns": idle._quic_server.active_connection_count() if idle._quic_server else 0,
                    "mapname": mapname,
                    "hostname": hostname,
                    "stats": dict(idle.stats),
                    "recent_unknown_oob": list(idle._recent_unknown_oob),
                    "recent_non_oob": list(idle._recent_non_oob),
                }).encode("utf-8")
                self._send_reply(200, body, content_type="application/json")
                return
            if self.path.startswith("/geo"):
                qs = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
                ip = (qs.get("ip") or [""])[0].strip()
                try:
                    games = list_game_machines()
                except Exception:
                    games = []
                with idle.state_lock:
                    fb = idle.state.get("wake_region", idle.default_wake_region)
                if games:
                    best, detail = idle.geo.pick_closest_machine(ip, games, fb)
                    res = {"ip": ip, "selected_region": best.get("region"), "selected_id": best.get("id"), "detail": detail}
                else:
                    coords = idle.geo.lookup_coords(ip)
                    res = {"ip": ip, "coords": coords}
                self._send_reply(200, json.dumps(res).encode("utf-8"), content_type="application/json")
                return
            self._send_reply(404, b"not found")

        def do_POST(self):
            if not self._check_auth():
                return
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length) if length > 0 else b""
            if self.path == "/sleep_handoff":
                try:
                    payload = json.loads(raw.decode("utf-8")) if raw else {}
                    idle.apply_state_update(payload, source="handoff")
                    if idle.wt_enabled:
                        threading.Thread(
                            target=idle.refresh_wt_cert,
                            kwargs={"reason": "handoff"},
                            name="idle-wt-cert-refresh",
                            daemon=True,
                        ).start()
                    self._send_reply(200, b"ok")
                except Exception as e:
                    self._send_reply(400, str(e))
                return
            if self.path == "/wake":
                try:
                    payload = json.loads(raw.decode("utf-8")) if raw else {}
                    reg = (payload.get("region") or "").strip().lower()
                    started = idle.trigger_wake(reason="http-api", target_region=reg)
                    self._send_reply(200, json.dumps({"waking": True, "triggered": started}), content_type="application/json")
                except Exception as e:
                    self._send_reply(400, str(e))
                return
            self._send_reply(404, b"not found")

    return ControlHandler


def main():
    idle = IdleResponder()

    def on_signal(signum, _frame):
        log(f"Received signal {signum}, exiting...")
        idle.shutting_down = True
        idle.close_udp(close_reason="shutdown")
        sys.exit(0)

    signal.signal(signal.SIGTERM, on_signal)
    signal.signal(signal.SIGINT, on_signal)

    idle.start_background_threads()
    server = IPv6ThreadingHTTPServer(("::", idle.control_port), make_handler(idle))
    log(f"Idle control server listening on [::]:{idle.control_port} (region={idle.region})")
    server.serve_forever()


if __name__ == "__main__":
    main()
