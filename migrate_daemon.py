#!/usr/bin/env python3
"""
Supervisor daemon for live-migrating OpenJK (Base Enhanced) across Fly.io regions,
with zero-handover-penalty Cloudflare R2 archiving for server demos, enhanced.db,
and NewMod crypto keys.

Flow:
- Runs openjkded.i386 as a child process (stdin/stdout piped).
- On cold boot (no active peer): restores enhanced.db, public_key.bin, secret_key.bin,
  and pepper.bin from Cloudflare R2 (if present), or seeds them to R2 after first boot.
- During live play:
  * Watches for `SV_DEMO_CLOSED <relpath>` and uploads finished .dm_26 demos to R2
    asynchronously in a background worker thread, deleting local copies once uploaded.
  * Periodically snapshots live SQLite DB via `migrate_db_backup` and uploads to R2.
- On `MIGRATE_REQUEST`:
  1. Boot target Fly Machine (boots in standby mode).
  2. Wait for target /health (source keeps serving with 0ms freeze).
  3. Snapshot enhanced.db + keys and pre-warm map via target /prepare (0ms freeze).
  4. Pre-stage all existing bytes of active/pending .dm_26 demos over 6PN to target
     /stage_demo (0ms freeze).
  5. Trigger `migrate_export` on source (synchronously flushes/closes all active .dm_26
     demos, exports game+engine state, freezes outbound UDP).
  6. POST engine+game+session state + ONLY the tiny remaining demo tail bytes to target
     /import. Target unblocks UDP immediately, then uploads the completed demos and DB
     snapshot to R2 asynchronously in the background.
  7. Source kills frozen openjkded and stops itself immediately.
"""

import base64
import gzip
import hashlib
import hmac
import http.client
import io
import json
import os
import queue
import re
import shutil
import signal
import socket
import sqlite3
import struct
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

DB_BLOCK_SIZE = 16384
DB_DELTA_MAGIC = b"JKDB"
DB_R2_BASE_KEY = "db/enhanced.db"
DB_R2_DELTA_KEY = "db/enhanced.delta.gz"
DB_R2_DELTA_MAGIC = b"JKD2"
DB_R2_DELTA_HDR = struct.Struct("<4sIQI32s32s")
DB_R2_DELTA_MAX_BYTES = int(os.environ.get("R2_DB_DELTA_MAX_BYTES", str(2 * 1024 * 1024)))
DB_R2_DELTA_MAX_BLOCK_RATIO = float(os.environ.get("R2_DB_DELTA_MAX_BLOCK_RATIO", "0.25"))
DB_R2_COMPACT_MAX_AGE_S = int(os.environ.get("R2_DB_COMPACT_MAX_AGE", str(6 * 3600)))

FLY_API = os.environ.get("FLY_API_URL", "https://api.machines.dev/v1").rstrip("/")
CONTROL_PORT = int(os.environ.get("MIGRATE_CONTROL_PORT", "29071"))
_DEV_TOKEN = "jka-migrate-dev-token"
MIGRATE_TOKEN = os.environ.get("MIGRATE_SHARED_SECRET", "").strip()
if not MIGRATE_TOKEN:
    if os.environ.get("FLY_APP_NAME", "").strip() and not os.environ.get("FLY_API_URL", "").strip():
        raise RuntimeError("MIGRATE_SHARED_SECRET must be set when running on Fly.io")
    MIGRATE_TOKEN = _DEV_TOKEN
DB_BACKUP_INTERVAL_S = int(os.environ.get("R2_DB_BACKUP_INTERVAL", "300"))
LOG_FLUSH_INTERVAL_S = int(os.environ.get("R2_LOG_FLUSH_INTERVAL", "900"))
LOG_MAX_BYTES = int(os.environ.get("R2_LOG_MAX_BYTES", str(2 * 1024 * 1024)))
PENDING_DIR = os.environ.get("R2_PENDING_DIR", "/tmp/r2_pending")
VOLUME_MIN_FREE_BYTES = int(os.environ.get("R2_VOLUME_MIN_FREE_MB", "150")) * 1024 * 1024
R2_MAPS_SYNC_INTERVAL_S = int(os.environ.get("R2_MAPS_SYNC_INTERVAL", "120"))
R2_MAPS_MAX_TOTAL_BYTES = int(os.environ.get("R2_MAPS_MAX_TOTAL_MB", "4096")) * 1024 * 1024
R2_MAPS_MAX_FILE_BYTES = int(os.environ.get("R2_MAPS_MAX_FILE_MB", "512")) * 1024 * 1024
PROTECTED_PK3_NAMES = frozenset({"assets0.pk3", "assets1.pk3", "assets2.pk3", "assets3.pk3"})
_PK3_NAME_RE = re.compile(r"^[A-Za-z0-9._+()\[\] -]+\.pk3$", re.IGNORECASE)
_MAPNAME_RE = re.compile(r"^[A-Za-z0-9_/-]+$")
CRASH_WINDOW_S = float(os.environ.get("CRASH_RESTART_WINDOW_S", "300"))
CRASH_MAX_RESTARTS_WINDOW = int(os.environ.get("CRASH_MAX_RESTARTS", "4"))
IMPORT_MAX_DEMO_TAIL_BYTES = int(os.environ.get("MIGRATE_IMPORT_MAX_DEMO_TAIL_BYTES", str(2 * 1024 * 1024)))
PRESTAGE_JOIN_TIMEOUT_S = float(os.environ.get("MIGRATE_PRESTAGE_TIMEOUT", "10.0"))
IDLE_STATE_R2_KEY = "config/idle_state.json"
IDLE_SLEEP_SECONDS = int(os.environ.get("IDLE_SLEEP_SECONDS", "600"))
IDLE_BOOT_GRACE_SECONDS = int(os.environ.get("IDLE_BOOT_GRACE_SECONDS", "300"))
IDLE_POLL_INTERVAL_S = int(os.environ.get("IDLE_POLL_INTERVAL", "30"))
PRIMARY_REGION = os.environ.get("JKA_PRIMARY_REGION", "ewr").strip().lower() or "ewr"
STANDBY_IDLE_TIMEOUT_S = float(os.environ.get("STANDBY_IDLE_TIMEOUT_S", "120"))
STANDBY_POLL_INTERVAL_S = float(os.environ.get("STANDBY_POLL_INTERVAL_S", "10"))
EXCLUSIVITY_POLL_INTERVAL_S = float(os.environ.get("EXCLUSIVITY_POLL_INTERVAL_S", "30"))
EXCLUSIVITY_LIVE_GRACE_S = float(os.environ.get("EXCLUSIVITY_LIVE_GRACE_S", "20"))
EXCLUSIVITY_CONFIRM_DELAY_S = float(os.environ.get("EXCLUSIVITY_CONFIRM_DELAY_S", "5"))
STARTUP_TIEBREAK_DELAY_S = float(os.environ.get("STARTUP_TIEBREAK_DELAY_S", "2.0"))
IDLE_IGNORE_NAMES = {
    n.strip().lower()
    for n in os.environ.get("IDLE_IGNORE_PLAYERS", "elo bot").split(",")
    if n.strip()
}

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


def log(msg: str) -> None:
    ts = time.strftime("%H:%M:%S")
    print(f"[migrate_daemon {ts}] {msg}", flush=True)


def sanitize_relpath(relpath: str, allowed_prefixes: tuple[str, ...]) -> str | None:
    rel = relpath.replace("\\", "/").lstrip("/")
    norm = os.path.normpath(rel).replace("\\", "/")
    if norm.startswith("../") or "/../" in norm or norm == "..":
        return None
    if not any(norm.startswith(p) for p in allowed_prefixes):
        return None
    return norm


def sanitize_demo_relpath(relpath: str) -> str | None:
    return sanitize_relpath(relpath, ("demos/",))


def sanitize_log_relpath(relpath: str) -> str | None:
    return sanitize_relpath(relpath, ("logs/",))


def sanitize_archive_relpath(relpath: str) -> str | None:
    return sanitize_relpath(relpath, ("demos/", "logs/"))


def normalize_r2_prefix(prefix: str) -> str:
    p = (prefix or "").replace("\\", "/").strip().strip("/")
    return f"{p}/" if p else ""


def sanitize_pk3_filename(key: str, prefix: str = "") -> str | None:
    """Validate an R2 object key as a flat, safe custom .pk3 filename (blocking base assets & traversal)."""
    if not key:
        return None
    clean_key = key.replace("\\", "/")
    norm_prefix = normalize_r2_prefix(prefix)
    if norm_prefix:
        if not clean_key.startswith(norm_prefix):
            return None
        rel = clean_key[len(norm_prefix):]
    else:
        rel = clean_key.lstrip("/")
    if not rel or "/" in rel or "\\" in rel or "\x00" in rel:
        return None
    if rel.startswith(".") or ".." in rel or len(rel) > 200:
        return None
    if not _PK3_NAME_RE.match(rel):
        return None
    if rel.lower() in PROTECTED_PK3_NAMES:
        return None
    return rel


def compute_file_hashes_all(path: str, block_size: int = DB_BLOCK_SIZE) -> tuple[int, str, str, bytes]:
    """Return (size_bytes, sha256_hex, md5_hex, concat_8byte_blake2b_block_hashes) in one streaming pass."""
    full_sha256 = hashlib.sha256()
    full_md5 = hashlib.md5()
    block_hashes = bytearray()
    total_size = 0
    with open(path, "rb") as f:
        while True:
            chunk = f.read(block_size)
            if not chunk:
                break
            total_size += len(chunk)
            full_sha256.update(chunk)
            full_md5.update(chunk)
            block_hashes.extend(hashlib.blake2b(chunk, digest_size=8).digest())
    return total_size, full_sha256.hexdigest(), full_md5.hexdigest(), bytes(block_hashes)


def compute_file_block_hashes(path: str, block_size: int = DB_BLOCK_SIZE) -> tuple[int, str, bytes]:
    """Return (size_bytes, sha256_hex, concat_8byte_blake2b_block_hashes)."""
    full_hash = hashlib.sha256()
    block_hashes = bytearray()
    total_size = 0
    with open(path, "rb") as f:
        while True:
            chunk = f.read(block_size)
            if not chunk:
                break
            total_size += len(chunk)
            full_hash.update(chunk)
            block_hashes.extend(hashlib.blake2b(chunk, digest_size=8).digest())
    return total_size, full_hash.hexdigest(), bytes(block_hashes)


def parse_r2_db_delta_header(gz_delta: bytes) -> tuple[bool, str, str, int, int, str]:
    """Inspect a gzipped JKD2 header without applying it.
    Returns (ok, base_sha256_hex, target_sha256_hex, num_changed, total_size, err)."""
    try:
        raw = gzip.decompress(gz_delta)
    except Exception as e:
        return False, "", "", 0, 0, f"gzip decode failed: {e}"
    if len(raw) < DB_R2_DELTA_HDR.size:
        return False, "", "", 0, 0, "r2 delta too short"
    magic, block_size, total_size, num_changed, hdr_base_raw, hdr_target_raw = DB_R2_DELTA_HDR.unpack_from(raw, 0)
    if magic != DB_R2_DELTA_MAGIC or block_size == 0:
        return False, "", "", 0, 0, "invalid r2 delta header"
    return True, hdr_base_raw.hex(), hdr_target_raw.hex(), num_changed, total_size, ""


def compute_bytes_block_hashes(data: bytes, block_size: int = DB_BLOCK_SIZE) -> tuple[str, bytes]:
    """Return (sha256_hex, concat_8byte_blake2b_block_hashes) for an in-memory buffer."""
    mv = memoryview(data)
    full_hash = hashlib.sha256(mv)
    block_hashes = bytearray()
    for off in range(0, len(mv), block_size):
        block_hashes.extend(hashlib.blake2b(mv[off:off + block_size], digest_size=8).digest())
    return full_hash.hexdigest(), bytes(block_hashes)


def build_r2_db_delta(
    src_path: str,
    base_sha256_hex: str,
    base_block_hashes: bytes,
    block_size: int = DB_BLOCK_SIZE,
) -> tuple[bytes, str, int, int]:
    """Build a self-contained gzipped JKD2 cumulative delta from base -> src_path in a single pass."""
    base_blocks = len(base_block_hashes) // 8
    full_hash = hashlib.sha256()
    changed: list[tuple[int, bytes]] = []
    total_size = 0
    block_idx = 0
    with open(src_path, "rb") as f:
        while True:
            chunk = f.read(block_size)
            if not chunk:
                break
            total_size += len(chunk)
            full_hash.update(chunk)
            h = hashlib.blake2b(chunk, digest_size=8).digest()
            base_h = base_block_hashes[block_idx * 8:(block_idx + 1) * 8] if block_idx < base_blocks else b""
            if h != base_h:
                changed.append((block_idx, chunk))
            block_idx += 1

    target_sha256_hex = full_hash.hexdigest()
    buf = io.BytesIO()
    buf.write(
        DB_R2_DELTA_HDR.pack(
            DB_R2_DELTA_MAGIC,
            block_size,
            total_size,
            len(changed),
            bytes.fromhex(base_sha256_hex),
            bytes.fromhex(target_sha256_hex),
        )
    )
    for idx, chunk in changed:
        buf.write(struct.pack("<II", idx, len(chunk)))
        buf.write(chunk)
    return gzip.compress(buf.getvalue(), compresslevel=1), target_sha256_hex, len(changed), block_idx


def apply_r2_db_delta(
    base_path: str,
    base_sha256_hex: str,
    gz_delta: bytes,
    dest_path: str,
) -> tuple[bool, str, str]:
    """Apply a gzipped JKD2 cumulative delta onto base_path, verifying base & target SHA-256."""
    try:
        raw = gzip.decompress(gz_delta)
    except Exception as e:
        return False, "", f"gzip decode failed: {e}"
    if len(raw) < DB_R2_DELTA_HDR.size:
        return False, "", "r2 delta too short"
    magic, block_size, total_size, num_changed, hdr_base_raw, hdr_target_raw = DB_R2_DELTA_HDR.unpack_from(raw, 0)
    if magic != DB_R2_DELTA_MAGIC or block_size == 0:
        return False, "", "invalid r2 delta header"
    hdr_base_hex = hdr_base_raw.hex()
    hdr_target_hex = hdr_target_raw.hex()
    if hdr_base_hex != base_sha256_hex:
        return False, "", f"stale delta (base {hdr_base_hex[:12]} != {base_sha256_hex[:12]})"

    tmp_path = dest_path + ".r2delta.tmp"
    try:
        os.makedirs(os.path.dirname(dest_path), exist_ok=True)
        shutil.copyfile(base_path, tmp_path)
        with open(tmp_path, "r+b") as f:
            f.truncate(total_size)
            pos = DB_R2_DELTA_HDR.size
            for _ in range(num_changed):
                if pos + 8 > len(raw):
                    return False, "", "truncated delta block header"
                idx, blen = struct.unpack_from("<II", raw, pos)
                pos += 8
                if pos + blen > len(raw):
                    return False, "", "truncated delta block payload"
                f.seek(idx * block_size)
                f.write(memoryview(raw)[pos:pos + blen])
                pos += blen
            f.truncate(total_size)

        actual_sha256 = _sha256_file(tmp_path)
        if actual_sha256 != hdr_target_hex:
            return False, "", f"target sha256 mismatch (got {actual_sha256[:12]}, expected {hdr_target_hex[:12]})"
        os.replace(tmp_path, dest_path)
        return True, actual_sha256, f"applied {num_changed} block(s) ({len(gz_delta)}B gz -> {total_size}B, sha256={actual_sha256[:12]})"
    finally:
        if os.path.exists(tmp_path):
            try:
                os.remove(tmp_path)
            except OSError:
                pass


def build_db_delta(src_path: str, dst_hashes: bytes, block_size: int = DB_BLOCK_SIZE) -> tuple[bytes, int, int]:
    """Build a gzipped binary patch containing only 16 KB blocks that differ from dst_hashes."""
    dst_blocks = len(dst_hashes) // 8
    changed: list[tuple[int, bytes]] = []
    total_size = 0
    block_idx = 0
    with open(src_path, "rb") as f:
        while True:
            chunk = f.read(block_size)
            if not chunk:
                break
            total_size += len(chunk)
            h = hashlib.blake2b(chunk, digest_size=8).digest()
            dst_h = dst_hashes[block_idx * 8:(block_idx + 1) * 8] if block_idx < dst_blocks else b""
            if h != dst_h:
                changed.append((block_idx, chunk))
            block_idx += 1

    buf = io.BytesIO()
    buf.write(struct.pack("<4sIQI", DB_DELTA_MAGIC, block_size, total_size, len(changed)))
    for idx, chunk in changed:
        buf.write(struct.pack("<II", idx, len(chunk)))
        buf.write(chunk)
    return gzip.compress(buf.getvalue(), compresslevel=1), len(changed), block_idx


def _sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def apply_db_delta(base_path: str, gz_patch: bytes, dest_path: str, expected_sha256: str) -> tuple[bool, str]:
    """Apply a gzipped block delta onto a copy of base_path, verify SHA-256, and atomically replace dest_path."""
    raw = gzip.decompress(gz_patch)
    if len(raw) < 20:
        return False, "delta patch too short"
    magic, block_size, total_size, num_changed = struct.unpack_from("<4sIQI", raw, 0)
    if magic != DB_DELTA_MAGIC or block_size == 0:
        return False, "invalid delta patch header"

    tmp_path = dest_path + ".stage.tmp"
    try:
        os.makedirs(os.path.dirname(dest_path), exist_ok=True)
        if os.path.exists(base_path):
            shutil.copyfile(base_path, tmp_path)
        else:
            open(tmp_path, "wb").close()

        with open(tmp_path, "r+b") as f:
            f.truncate(total_size)
            pos = 20
            for _ in range(num_changed):
                if pos + 8 > len(raw):
                    return False, "truncated delta block header"
                idx, blen = struct.unpack_from("<II", raw, pos)
                pos += 8
                if pos + blen > len(raw):
                    return False, "truncated delta block payload"
                f.seek(idx * block_size)
                f.write(memoryview(raw)[pos:pos + blen])
                pos += blen
            f.truncate(total_size)

        actual_sha256 = _sha256_file(tmp_path)
        if expected_sha256 and actual_sha256 != expected_sha256:
            return False, f"sha256 mismatch (got {actual_sha256[:12]}, expected {expected_sha256[:12]})"
        os.replace(tmp_path, dest_path)
        return True, f"applied delta ({num_changed} blocks, {total_size}B, sha256={actual_sha256[:12]})"
    finally:
        if os.path.exists(tmp_path):
            try:
                os.remove(tmp_path)
            except OSError:
                pass


def apply_db_full(gz_bytes: bytes, dest_path: str, expected_sha256: str) -> tuple[bool, str]:
    """Stream-gunzip a full DB binary upload to a temp file, verify SHA-256, and atomically replace dest_path."""
    tmp_path = dest_path + ".stage.tmp"
    try:
        os.makedirs(os.path.dirname(dest_path), exist_ok=True)
        h = hashlib.sha256()
        total_size = 0
        with gzip.GzipFile(fileobj=io.BytesIO(gz_bytes), mode="rb") as gzf, open(tmp_path, "wb") as out:
            while True:
                chunk = gzf.read(65536)
                if not chunk:
                    break
                out.write(chunk)
                h.update(chunk)
                total_size += len(chunk)
        actual_sha256 = h.hexdigest()
        if expected_sha256 and actual_sha256 != expected_sha256:
            return False, f"sha256 mismatch (got {actual_sha256[:12]}, expected {expected_sha256[:12]})"
        os.replace(tmp_path, dest_path)
        return True, f"installed full DB ({total_size}B, sha256={actual_sha256[:12]})"
    finally:
        if os.path.exists(tmp_path):
            try:
                os.remove(tmp_path)
            except OSError:
                pass


class R2Client:
    """Zero-dependency AWS SigV4 S3 client for Cloudflare R2."""

    def __init__(
        self,
        endpoint: str | None = None,
        bucket: str | None = None,
        access_key: str | None = None,
        secret_key: str | None = None,
        region: str | None = None,
    ):
        raw_ep = os.environ.get("R2_ENDPOINT", "") if endpoint is None else endpoint
        raw_bkt = os.environ.get("R2_BUCKET", "") if bucket is None else bucket
        raw_ak = os.environ.get("R2_ACCESS_KEY_ID", "") if access_key is None else access_key
        raw_sk = os.environ.get("R2_SECRET_ACCESS_KEY", "") if secret_key is None else secret_key
        raw_reg = os.environ.get("R2_REGION", "auto") if region is None else region
        self.endpoint = raw_ep.strip().rstrip("/")
        self.bucket = raw_bkt.strip().strip("/")
        self.access_key = raw_ak.strip()
        self.secret_key = raw_sk.strip()
        self.region = raw_reg.strip() or "auto"
        self.parsed = urllib.parse.urlparse(self.endpoint) if self.endpoint else None
        if self.parsed and self.parsed.scheme and self.parsed.netloc:
            # Handle Cloudflare dashboard copy-paste where S3 API URL includes /<bucket>
            ep_path = self.parsed.path.strip("/")
            if ep_path and (not self.bucket or ep_path == self.bucket):
                self.bucket = self.bucket or ep_path
            self.endpoint = f"{self.parsed.scheme}://{self.parsed.netloc}"
            self.parsed = urllib.parse.urlparse(self.endpoint)

    @property
    def enabled(self) -> bool:
        return bool(self.endpoint and self.bucket and self.access_key and self.secret_key and self.parsed)

    def _hmac(self, key: bytes, msg: str) -> bytes:
        return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()

    def _build_signed_request(
        self,
        method: str,
        key: str = "",
        query_params: dict | None = None,
        payload: bytes = b"",
        content_type: str | None = None,
        payload_sha256: str = "",
        meta: dict[str, str] | None = None,
    ) -> urllib.request.Request:
        assert self.parsed is not None
        host = self.parsed.netloc
        path_raw = f"/{self.bucket}/{key.lstrip('/')}" if key else f"/{self.bucket}"
        canonical_uri = urllib.parse.quote(path_raw, safe="/~-_.")

        if query_params:
            sorted_q = sorted(query_params.items())
            canonical_query = "&".join(
                f"{urllib.parse.quote(k, safe='~-_.')}={urllib.parse.quote(str(v), safe='~-_.')}"
                for k, v in sorted_q
            )
        else:
            canonical_query = ""

        amz_date = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
        date_stamp = amz_date[:8]
        payload_hash = payload_sha256 or hashlib.sha256(payload).hexdigest()

        sign_map = {
            "host": host,
            "x-amz-content-sha256": payload_hash,
            "x-amz-date": amz_date,
        }
        if meta:
            for mk, mv in meta.items():
                clean_k = mk.strip().lower()
                if clean_k:
                    sign_map[f"x-amz-meta-{clean_k}"] = str(mv).strip()
        sorted_hdr_keys = sorted(sign_map.keys())
        canonical_headers = "".join(f"{k}:{sign_map[k]}\n" for k in sorted_hdr_keys)
        signed_headers = ";".join(sorted_hdr_keys)
        canonical_request = (
            f"{method}\n{canonical_uri}\n{canonical_query}\n"
            f"{canonical_headers}\n{signed_headers}\n{payload_hash}"
        )
        credential_scope = f"{date_stamp}/{self.region}/s3/aws4_request"
        string_to_sign = (
            f"AWS4-HMAC-SHA256\n{amz_date}\n{credential_scope}\n"
            f"{hashlib.sha256(canonical_request.encode('utf-8')).hexdigest()}"
        )
        k_date = self._hmac(("AWS4" + self.secret_key).encode("utf-8"), date_stamp)
        k_region = self._hmac(k_date, self.region)
        k_service = self._hmac(k_region, "s3")
        k_signing = self._hmac(k_service, "aws4_request")
        signature = hmac.new(k_signing, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()

        headers = {
            "Host": host,
            "x-amz-date": amz_date,
            "x-amz-content-sha256": payload_hash,
            "Authorization": (
                f"AWS4-HMAC-SHA256 Credential={self.access_key}/{credential_scope}, "
                f"SignedHeaders={signed_headers}, Signature={signature}"
            ),
        }
        if meta:
            for mk, mv in meta.items():
                clean_k = mk.strip().lower()
                if clean_k:
                    headers[f"x-amz-meta-{clean_k}"] = str(mv).strip()
        if content_type:
            headers["Content-Type"] = content_type

        url = f"{self.endpoint}{canonical_uri}"
        if canonical_query:
            url += f"?{canonical_query}"

        return urllib.request.Request(
            url,
            data=(payload if method in ("PUT", "POST") else None),
            headers=headers,
            method=method,
        )

    def _request_raw(self, method: str, key: str = "", query_params: dict | None = None,
                     payload: bytes = b"", content_type: str | None = None, timeout: float = 30.0,
                     payload_sha256: str = "", meta: dict[str, str] | None = None) -> tuple[int, bytes, dict[str, str]]:
        req = self._build_signed_request(
            method,
            key=key,
            query_params=query_params,
            payload=payload,
            content_type=content_type,
            payload_sha256=payload_sha256,
            meta=meta,
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            resp_hdrs = {k.lower(): v for k, v in resp.headers.items()}
            return resp.status, resp.read(), resp_hdrs

    def _request(self, method: str, key: str = "", query_params: dict | None = None,
                 payload: bytes = b"", content_type: str | None = None, timeout: float = 30.0,
                 payload_sha256: str = "", meta: dict[str, str] | None = None):
        status, body, _ = self._request_raw(
            method, key=key, query_params=query_params, payload=payload,
            content_type=content_type, timeout=timeout, payload_sha256=payload_sha256, meta=meta,
        )
        return status, body

    def get_bytes(self, key: str, retries: int = 3, timeout: float = 30.0) -> bytes | None:
        if not self.enabled:
            return None
        for attempt in range(retries):
            try:
                _, data = self._request("GET", key, timeout=timeout)
                return data
            except urllib.error.HTTPError as e:
                if e.code == 404:
                    return None
                if attempt + 1 >= retries:
                    raise
                time.sleep(0.5 * (attempt + 1))
            except Exception:
                if attempt + 1 >= retries:
                    raise
                time.sleep(0.5 * (attempt + 1))
        return None

    def put_bytes(self, key: str, data: bytes, content_type: str = "application/octet-stream",
                  retries: int = 3, payload_sha256: str = "", meta: dict[str, str] | None = None) -> bool:
        if not self.enabled:
            return False
        for attempt in range(retries):
            try:
                status, _ = self._request(
                    "PUT", key, payload=data, content_type=content_type,
                    timeout=60.0, payload_sha256=payload_sha256, meta=meta,
                )
                return 200 <= status < 300
            except Exception as e:
                if attempt + 1 >= retries:
                    log(f"[R2] PUT {key} failed after {retries} attempts: {e}")
                    return False
                time.sleep(0.75 * (attempt + 1))
        return False

    def delete_object(self, key: str, retries: int = 2) -> bool:
        if not self.enabled:
            return False
        for attempt in range(retries):
            try:
                status, _ = self._request("DELETE", key, timeout=15.0)
                return status in (200, 204, 404)
            except urllib.error.HTTPError as e:
                if e.code == 404:
                    return True
                if attempt + 1 >= retries:
                    log(f"[R2] DELETE {key} failed after {retries} attempts: {e}")
                    return False
                time.sleep(0.5 * (attempt + 1))
            except Exception as e:
                if attempt + 1 >= retries:
                    log(f"[R2] DELETE {key} failed after {retries} attempts: {e}")
                    return False
                time.sleep(0.5 * (attempt + 1))
        return False

    def head_meta(self, key: str, retries: int = 2, timeout: float = 10.0) -> tuple[bool, dict[str, str]]:
        if not self.enabled:
            return False, {}
        for attempt in range(retries):
            try:
                status, _, hdrs = self._request_raw("HEAD", key, timeout=timeout)
                return status == 200, hdrs
            except urllib.error.HTTPError as e:
                if e.code == 404:
                    return False, {}
                if attempt + 1 >= retries:
                    raise
                time.sleep(0.3 * (attempt + 1))
            except Exception:
                if attempt + 1 >= retries:
                    raise
                time.sleep(0.3 * (attempt + 1))
        return False, {}

    def head(self, key: str) -> bool:
        exists, _ = self.head_meta(key, retries=1, timeout=15.0)
        return exists

    def download_file(
        self,
        key: str,
        dest_path: str,
        retries: int = 3,
        timeout: float = 120.0,
        expected_size: int | None = None,
        verify_zip: bool = False,
    ) -> tuple[bool, int, str]:
        """Stream an object to dest_path atomically (64KB chunks, optional size + ZIP central-dir check)."""
        if not self.enabled:
            return False, 0, "disabled"
        os.makedirs(os.path.dirname(dest_path), exist_ok=True)
        tmp_path = f"{dest_path}.dl.tmp"
        for attempt in range(retries):
            try:
                req = self._build_signed_request("GET", key=key)
                written = 0
                etag = ""
                with urllib.request.urlopen(req, timeout=timeout) as resp:
                    etag = (resp.headers.get("ETag") or "").strip().strip('"')
                    with open(tmp_path, "wb") as f:
                        while True:
                            chunk = resp.read(65536)
                            if not chunk:
                                break
                            f.write(chunk)
                            written += len(chunk)
                if expected_size is not None and written != expected_size:
                    raise OSError(f"size mismatch for {key}: got {written}B, expected {expected_size}B")
                if verify_zip:
                    try:
                        with zipfile.ZipFile(tmp_path, "r") as zf:
                            zf.namelist()
                    except zipfile.BadZipFile as ze:
                        try:
                            os.remove(tmp_path)
                        except OSError:
                            pass
                        log(f"[R2] Rejecting invalid ZIP/PK3 {key}: {ze}")
                        return False, 0, "invalid-zip"
                os.replace(tmp_path, dest_path)
                return True, written, etag
            except urllib.error.HTTPError as e:
                if os.path.exists(tmp_path):
                    try:
                        os.remove(tmp_path)
                    except OSError:
                        pass
                if e.code == 404:
                    return False, 0, "not-found"
                if attempt + 1 >= retries:
                    raise
                time.sleep(0.5 * (attempt + 1))
            except Exception:
                if os.path.exists(tmp_path):
                    try:
                        os.remove(tmp_path)
                    except OSError:
                        pass
                if attempt + 1 >= retries:
                    raise
                time.sleep(0.5 * (attempt + 1))
        return False, 0, "failed"

    def list_objects(self, prefix: str = "", timeout: float = 20.0, retries: int = 2) -> list[dict]:
        """Paginated S3 ListObjectsV2 returning [{key, size, etag, last_modified}, ...]."""
        if not self.enabled:
            return []
        results: list[dict] = []
        token: str | None = None
        for _ in range(100):
            params = {"list-type": "2"}
            if prefix:
                params["prefix"] = prefix
            if token:
                params["continuation-token"] = token
            body = b""
            for attempt in range(retries):
                try:
                    _, body = self._request("GET", "", query_params=params, timeout=timeout)
                    break
                except Exception:
                    if attempt + 1 >= retries:
                        raise
                    time.sleep(0.5 * (attempt + 1))
            root = ET.fromstring(body)
            ns = ""
            if root.tag.startswith("{"):
                ns = root.tag.split("}")[0] + "}"
            for item in root.findall(f".//{ns}Contents"):
                k_el = item.find(f"{ns}Key")
                if k_el is None or not k_el.text:
                    continue
                s_el = item.find(f"{ns}Size")
                e_el = item.find(f"{ns}ETag")
                lm_el = item.find(f"{ns}LastModified")
                try:
                    sz = int(s_el.text) if (s_el is not None and s_el.text) else 0
                except ValueError:
                    sz = 0
                etag = (e_el.text or "").strip().strip('"') if e_el is not None else ""
                last_mod = (lm_el.text or "").strip() if lm_el is not None else ""
                results.append({
                    "key": k_el.text,
                    "size": sz,
                    "etag": etag,
                    "last_modified": last_mod,
                })
            trunc_el = root.find(f".//{ns}IsTruncated")
            next_el = root.find(f".//{ns}NextContinuationToken")
            is_trunc = (trunc_el is not None and (trunc_el.text or "").strip().lower() == "true")
            if not is_trunc or next_el is None or not next_el.text:
                break
            token = next_el.text
        return results

    def list_keys(self, prefix: str = "") -> list[str]:
        return [obj["key"] for obj in self.list_objects(prefix=prefix)]


def fly_api_request(method: str, path: str, body=None, timeout: float = 15.0):
    token = os.environ.get("FLY_API_TOKEN", "").strip()
    if not token:
        raise RuntimeError("FLY_API_TOKEN is not set")
    url = f"{FLY_API}{path}"
    data = json.dumps(body).encode() if body is not None else None
    headers = {
        "Authorization": f"Bearer {token}",
        "Content-Type": "application/json",
    }
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read()
        return resp.status, (json.loads(raw.decode()) if raw else None)


def is_idle_machine(m: dict) -> bool:
    meta = (m.get("config") or {}).get("metadata") or {}
    return meta.get("jka_role") == "idle"


def list_app_machines():
    app = os.environ.get("FLY_APP_NAME", "").strip()
    if not app or not os.environ.get("FLY_API_TOKEN", "").strip():
        return []
    _, machines = fly_api_request("GET", f"/apps/{app}/machines")
    return machines or []


def list_game_machines():
    return [m for m in list_app_machines() if not is_idle_machine(m)]


def find_idle_machine() -> dict | None:
    for m in list_app_machines():
        if is_idle_machine(m):
            return m
    return None


def _region_machine_rank(region: str, machine_id: str, humans: int = 0) -> tuple[int, int, str]:
    reg = (region or "").strip().lower()
    return (int(humans), 1 if reg == PRIMARY_REGION else 0, (machine_id or "").strip())


def query_peer_health(private_ip: str, control_port: int = CONTROL_PORT, timeout: float = 1.5) -> dict | None:
    if not private_ip:
        return None
    client = PeerHTTPClient(private_ip, control_port, default_timeout=timeout)
    try:
        status, body = client.request("GET", "/health", timeout=timeout)
        if status == 200 and body:
            data = json.loads(body.decode("utf-8"))
            if isinstance(data, dict):
                return data
    except Exception:
        return None
    finally:
        client.close()
    return None


def another_machine_is_running() -> bool:
    """Decide whether to boot in STANDBY mode, with deterministic tie-breaking on simultaneous deploys."""
    my_id = os.environ.get("FLY_MACHINE_ID", "").strip()
    my_region = os.environ.get("FLY_REGION", "local").strip().lower()
    try:
        machines = list_game_machines()
    except Exception as e:
        log(f"Warning: could not query Fly Machines API on startup: {e}")
        return False

    def _active_peers(mlist: list[dict]) -> list[dict]:
        return [
            m for m in mlist
            if m.get("id") != my_id and m.get("state") in ("started", "starting")
        ]

    peers = _active_peers(machines)
    if not peers:
        return False

    # Pass 1: if any peer is already LIVE (standby=False), yield immediately without disturbing it.
    for m in peers:
        h = query_peer_health(m.get("private_ip", ""), int(m.get("control_port", CONTROL_PORT)), timeout=1.5)
        if h is not None and not h.get("standby", False):
            log(
                f"Detected live peer machine {m.get('id')} in {m.get('region')} "
                f"(ready={h.get('ready')}, humans={h.get('human_players', 0)}) -> booting in STANDBY mode"
            )
            return True

    # Pass 2: simultaneous cold boot (e.g. `flyctl deploy`). Wait briefly, re-probe, and tie-break deterministically.
    if STARTUP_TIEBREAK_DELAY_S > 0:
        time.sleep(STARTUP_TIEBREAK_DELAY_S)
    try:
        peers = _active_peers(list_game_machines())
    except Exception as e:
        log(f"Warning: peer re-check failed during startup arbitration ({e}); yielding to STANDBY")
        return True
    if not peers:
        return False

    my_rank = _region_machine_rank(my_region, my_id, humans=0)
    booting_peers: list[dict] = []
    for m in peers:
        h = query_peer_health(m.get("private_ip", ""), int(m.get("control_port", CONTROL_PORT)), timeout=1.5)
        if h is not None:
            if not h.get("standby", False):
                log(
                    f"Detected live peer machine {m.get('id')} in {m.get('region')} on re-check "
                    f"-> booting in STANDBY mode"
                )
                return True
            # Peer is already in STANDBY; do not yield to a standby peer.
            continue
        booting_peers.append(m)

    for m in booting_peers:
        peer_rank = _region_machine_rank(m.get("region", ""), m.get("id", ""), humans=0)
        if peer_rank > my_rank:
            log(
                f"Simultaneous boot tie-break: yielding to peer {m.get('id')} ({m.get('region')}) "
                f"from {my_id} ({my_region}) -> booting in STANDBY mode"
            )
            return True

    if booting_peers:
        peer_desc = ", ".join(f"{m.get('id')}({m.get('region')})" for m in booting_peers)
        log(
            f"Simultaneous boot tie-break: {my_id} ({my_region}) wins over {peer_desc} -> booting LIVE"
        )
    return False


class PeerHTTPClient:
    """Persistent HTTP/1.1 keep-alive client over 6PN IPv6 with TCP_NODELAY."""

    def __init__(self, host: str, port: int, default_timeout: float = 15.0):
        self.host = host.strip("[]")
        self.port = int(port)
        self.default_timeout = default_timeout
        self._conn: http.client.HTTPConnection | None = None

    def _connect(self, timeout: float) -> http.client.HTTPConnection:
        self.close()
        conn = http.client.HTTPConnection(self.host, self.port, timeout=timeout)
        conn.connect()
        if conn.sock is not None:
            try:
                conn.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            except OSError:
                pass
        self._conn = conn
        return conn

    def close(self) -> None:
        if self._conn is not None:
            try:
                self._conn.close()
            except Exception:
                pass
            self._conn = None

    def request(
        self,
        method: str,
        path: str,
        body: bytes | None = None,
        headers: dict[str, str] | None = None,
        timeout: float | None = None,
    ) -> tuple[int, bytes]:
        eff_timeout = self.default_timeout if timeout is None else timeout
        hdrs = {
            "X-Migrate-Token": MIGRATE_TOKEN,
            "Connection": "keep-alive",
        }
        if headers:
            hdrs.update(headers)

        for attempt in range(2):
            reused = self._conn is not None
            try:
                conn = self._conn if reused else self._connect(eff_timeout)
                if reused:
                    conn.timeout = eff_timeout
                    if conn.sock is not None:
                        conn.sock.settimeout(eff_timeout)
                conn.request(method, path, body=body, headers=hdrs)
                resp = conn.getresponse()
                data = resp.read()
                status = resp.status
                if resp.will_close:
                    self.close()
                return status, data
            except (OSError, http.client.HTTPException):
                self.close()
                if reused and attempt == 0:
                    continue
                raise
        raise RuntimeError("PeerHTTPClient request failed")


class OpenJKSupervisor:
    def __init__(self):
        self.region = os.environ.get("FLY_REGION", "local")
        self.basepath = os.environ.get("JKA_BASEPATH", "/jka")
        self.homepath = os.environ.get("JKA_HOMEPATH", "/jka_home")
        self.engine_bin = os.environ.get("JKA_ENGINE_BIN", "/jka/openjkded.i386")
        self.rcon_password = os.environ.get("JKA_RCON_PASSWORD", "migrate123")
        self.private_password = os.environ.get("JKA_PRIVATE_PASSWORD", "")
        self.join_password = os.environ.get("JKA_JOIN_PASSWORD", "")
        self.webhook_id = os.environ.get("JKA_WEBHOOK_ID", "")
        self.webhook_token = os.environ.get("JKA_WEBHOOK_TOKEN", "")
        self.server_name = os.environ.get("JKA_SERVER_NAME", "^5Hyper^4space").strip() or "^5Hyper^4space"
        self.default_map = os.environ.get("JKA_DEFAULT_MAP", "mp/ctf_kejim")
        self.udp_port = int(os.environ.get("JKA_UDP_PORT", "29075"))
        self.proc = None
        self.standby = False
        self.engine_ready = threading.Event()
        self.map_ready = threading.Event()
        self._udp_ip = "127.0.0.1"
        self.last_player_activity_ts = time.monotonic()
        self.standby_last_activity_ts = time.monotonic()
        self.live_since_ts = time.monotonic()
        self._exit_fn = os._exit
        self.ever_had_player = False
        self._last_human_players = 0
        self._last_status_info = ""
        self._last_info_fields: dict[str, str] = {}
        self.prepare_queue = queue.Queue()
        self.export_queue = queue.Queue()
        self.import_queue = queue.Queue()
        self.db_backup_queue = queue.Queue()
        self.db_backup_lock = threading.Lock()
        self.db_prefetch_done = threading.Event()
        self.db_hash_lock = threading.Lock()
        self._db_hash_cache = None
        self._db_staged_by_peer = False
        self._staged_db_sha256 = ""
        self._r2_base_sha256 = ""
        self._r2_base_block_hashes = b""
        self._r2_has_delta = False
        self._r2_delta_since = 0.0
        self._last_r2_db_sha256 = ""
        self._db_dirty_vs_r2 = False
        self.r2_volume_cache_hit = False
        self._compact_sched_lock = threading.Lock()
        self._last_compact_sched = 0.0
        self._machines_cache_lock = threading.Lock()
        self._machines_cache: list[dict] = []
        self._machines_cache_ts = 0.0
        self.migrating = threading.Lock()
        self.shutting_down = False
        self.stdin_lock = threading.Lock()
        self._crash_lock = threading.Lock()
        self._crash_timestamps: list[float] = []

        # Optional persistent NVMe volume (e.g. /data on Fly.io)
        data_dir_env = os.environ.get("JKA_DATA_DIR", "/data").strip()
        self.has_volume = bool(data_dir_env and os.path.isdir(data_dir_env) and os.access(data_dir_env, os.W_OK))
        self.data_dir = data_dir_env if self.has_volume else ""
        self.engine_db_path = os.path.join(self.basepath, "enhanced.db")
        self.db_path = (
            os.path.join(self.data_dir, "enhanced.db")
            if self.has_volume
            else self.engine_db_path
        )
        # Keep temporary SQLite backup snapshots off /data so full demo storage never blocks R2 DB backups.
        self.db_tmp_dir = os.path.join(self.homepath, ".db_tmp")
        self.r2_base_meta_path = os.path.join(self.data_dir, "r2_db_base.json") if self.has_volume else ""
        self.r2_base_hashes_path = os.path.join(self.data_dir, "r2_db_base.hashes") if self.has_volume else ""
        pending_env = os.environ.get("R2_PENDING_DIR", "").strip()
        self.pending_dir = pending_env or (os.path.join(self.data_dir, "r2_pending") if self.has_volume else PENDING_DIR)
        self.volume_demos_dir = os.path.join(self.data_dir, "demos") if self.has_volume else ""

        # Cloudflare R2 archiving state
        self.r2 = R2Client()
        self.r2_queue = queue.Queue()
        self._pending_enqueue_lock = threading.Lock()
        self._enqueued_pending_paths: set[str] = set()
        self.r2_seeded_keys: set[str] = set()
        self.r2_uploaded_demos = 0
        self.r2_uploaded_dbs = 0
        self.r2_uploaded_db_deltas = 0
        self.r2_uploaded_logs = 0
        self.r2_last_error = ""

        # Separate Cloudflare R2 custom-maps (.pk3) bucket (read-only from server perspective)
        maps_bucket = os.environ.get("R2_MAPS_BUCKET", "").strip().strip("/")
        self.maps_r2_prefix = normalize_r2_prefix(os.environ.get("R2_MAPS_PREFIX", ""))
        if maps_bucket:
            self.maps_r2 = R2Client(
                endpoint=os.environ.get("R2_MAPS_ENDPOINT", "").strip() or os.environ.get("R2_ENDPOINT", "").strip(),
                bucket=maps_bucket,
                access_key=os.environ.get("R2_MAPS_ACCESS_KEY_ID", "").strip() or os.environ.get("R2_ACCESS_KEY_ID", "").strip(),
                secret_key=os.environ.get("R2_MAPS_SECRET_ACCESS_KEY", "").strip() or os.environ.get("R2_SECRET_ACCESS_KEY", "").strip(),
                region=os.environ.get("R2_MAPS_REGION", "").strip() or os.environ.get("R2_REGION", "auto").strip() or "auto",
            )
        else:
            self.maps_r2 = R2Client(endpoint="", bucket="", access_key="", secret_key="", region="auto")
        self.pk3_store_dir = (
            os.path.join(self.data_dir, "pk3s")
            if self.has_volume
            else os.path.join(self.homepath, ".pk3s_cache")
        )
        self.pk3_manifest_path = os.path.join(self.pk3_store_dir, ".manifest.json")
        self._maps_sync_lock = threading.Lock()
        self.maps_sync_done = threading.Event()
        if not self.maps_r2.enabled:
            self.maps_sync_done.set()
        self.r2_maps_count = 0
        self.r2_maps_total_bytes = 0
        self.r2_maps_last_sync_ts = 0.0
        self._maps_last_sync_mono = 0.0
        self.r2_maps_last_error = ""

        os.makedirs(self.pending_dir, exist_ok=True)
        os.makedirs(self.db_tmp_dir, exist_ok=True)
        os.makedirs(os.path.join(self.homepath, "base"), exist_ok=True)
        if self.has_volume:
            self._init_volume_layout()

        # Console text log archiving state
        self.log_lock = threading.Lock()
        self.active_log_fp = None
        self.active_log_rel = ""
        self.active_log_path = ""
        self.active_log_opened_at = 0.0
        self.active_log_utc_date = ""
        self.active_log_bytes = 0
        self.active_log_has_activity = False
        self.last_closed_log_rel = ""
        self.log_seq = 0
        self.seen_server_init = False

        # Embedded single-socket Rust WebTransport state (QUIC/HTTP3 + classic UDP on self.udp_port)
        self.wt_enabled = os.environ.get("WT_ENABLED", "1").strip() != "0"
        self.wt_public_ip = os.environ.get("WT_PUBLIC_IP", "").strip()
        self.wt_san_dns = os.environ.get("WT_SAN_DNS", "").strip()
        self.wt_allow_origins = os.environ.get("WT_ALLOW_ORIGINS", "").strip()
        self.wt_max_sessions = int(os.environ.get("WT_MAX_SESSIONS", "128"))
        self.wt_max_mtu = int(os.environ.get("WT_MAX_MTU", "0"))
        self.wt_cert_override = os.environ.get("WT_CERT_PATH", "").strip()
        self.wt_key_override = os.environ.get("WT_KEY_PATH", "").strip()
        self.wt_reset_key = (
            os.environ.get("WT_RESET_KEY", "").strip()
            or hashlib.sha256(f"openjk-wt-stateless-reset:{MIGRATE_TOKEN}".encode("utf-8")).hexdigest()
        )
        self.wt_dir = os.path.join(self.homepath, "wt")
        self.wt_cert_path = os.path.join(self.wt_dir, "cert.pem")
        self.wt_key_path = os.path.join(self.wt_dir, "key.pem")
        self.wt_hash_path = os.path.join(self.wt_dir, "cert-hash.json")
        self.wt_cert_sha256 = ""

        threading.Thread(target=self._r2_upload_worker, daemon=True).start()
        threading.Thread(target=self._periodic_db_backup_loop, daemon=True).start()
        threading.Thread(target=self._periodic_log_flush_loop, daemon=True).start()
        if self.maps_r2.enabled and R2_MAPS_SYNC_INTERVAL_S > 0:
            threading.Thread(target=self._periodic_maps_sync_loop, name="r2-maps-sync", daemon=True).start()
        if IDLE_SLEEP_SECONDS > 0:
            threading.Thread(target=self._idle_sleep_loop, name="idle-sleep-monitor", daemon=True).start()
        if STANDBY_IDLE_TIMEOUT_S > 0:
            threading.Thread(target=self._standby_watchdog_loop, name="standby-watchdog", daemon=True).start()
        if EXCLUSIVITY_POLL_INTERVAL_S > 0:
            threading.Thread(target=self._exclusivity_watchdog_loop, name="exclusivity-watchdog", daemon=True).start()

    def _init_volume_layout(self) -> None:
        """Prepare /data volume layout, symlink demos onto volume, prune stale tmp files, and load cached R2 base hashes."""
        os.makedirs(self.basepath, exist_ok=True)
        # Never symlink basepath/enhanced.db -> /data/enhanced.db: openjkded's DB::Unload() writes
        # back to basepath/enhanced.db on map change / shutdown (bumping SQLite's change counter even
        # when 0 rows changed). Keeping a separate working copy at basepath/enhanced.db guarantees
        # /data/enhanced.db stays byte-for-byte synced with R2 and prevents unlinked-inode races.
        if os.path.abspath(self.engine_db_path) != os.path.abspath(self.db_path) and os.path.islink(self.engine_db_path):
            try:
                os.unlink(self.engine_db_path)
            except OSError:
                pass
        # Clean leftover interrupted temp snapshots in db_tmp_dir, legacy /data/.tmp, and aborted .staging files
        for tmp_dir in (self.db_tmp_dir, os.path.join(self.data_dir, ".tmp")):
            if not tmp_dir or not os.path.isdir(tmp_dir):
                continue
            try:
                for fn in os.listdir(tmp_dir):
                    full = os.path.join(tmp_dir, fn)
                    if os.path.isfile(full):
                        try:
                            os.remove(full)
                        except OSError:
                            pass
            except OSError:
                pass
        staging_dir = os.path.join(self.pending_dir, ".staging")
        if os.path.isdir(staging_dir):
            try:
                shutil.rmtree(staging_dir)
            except OSError:
                pass
        # Clean leftover interrupted custom-map downloads and mount cached .pk3 symlinks if enabled
        if os.path.isdir(self.pk3_store_dir):
            try:
                for fn in os.listdir(self.pk3_store_dir):
                    if fn.endswith(".dl.tmp") or fn.endswith(".manifest.tmp"):
                        try:
                            os.remove(os.path.join(self.pk3_store_dir, fn))
                        except OSError:
                            pass
            except OSError:
                pass
            if self.maps_r2.enabled:
                self._ensure_pk3_symlinks()
        # Symlink homepath/base/demos -> /data/demos so moving closed demos into /data/r2_pending
        # on disconnect or migration handover is an instant (<1ms) atomic same-FS rename.
        if self.volume_demos_dir:
            os.makedirs(self.volume_demos_dir, exist_ok=True)
            home_demos = os.path.join(self.homepath, "base", "demos")
            try:
                want_target = os.path.abspath(self.volume_demos_dir)
                if os.path.islink(home_demos):
                    if os.path.abspath(os.readlink(home_demos)) != want_target:
                        os.unlink(home_demos)
                elif os.path.isdir(home_demos):
                    for dirpath, _, filenames in os.walk(home_demos):
                        for fn in filenames:
                            src = os.path.join(dirpath, fn)
                            rel = os.path.relpath(src, home_demos)
                            dst = os.path.join(self.volume_demos_dir, rel)
                            os.makedirs(os.path.dirname(dst), exist_ok=True)
                            shutil.move(src, dst)
                    shutil.rmtree(home_demos)
                if not os.path.lexists(home_demos):
                    os.symlink(self.volume_demos_dir, home_demos)
            except OSError as e:
                log(f"[volume] Warning symlinking {home_demos} -> {self.volume_demos_dir}: {e}")
            # Engine has not started yet, so any .dm_* file already in /data/demos is from a prior run/crash.
            orphaned_cnt, orphaned_bytes = self._stash_local_demos_to_pending(enqueue_r2=False, reason="boot-orphan")
            if orphaned_cnt:
                log(f"[volume] Stashed {orphaned_cnt} orphaned demo(s) ({orphaned_bytes}B) into {self.pending_dir}")
        self._enforce_volume_free_space()
        self._load_cached_r2_base_meta()
        vol_sz = os.path.getsize(self.db_path) if os.path.isfile(self.db_path) else 0
        log(
            f"[volume] Persistent volume active at {self.data_dir} "
            f"(enhanced.db={vol_sz}B, cached_base={self._r2_base_sha256[:12] or 'none'}, pending={self.pending_dir})"
        )

    def _save_cached_r2_base_meta(self) -> None:
        if not self.has_volume or not self.r2_base_meta_path:
            return
        try:
            with self.db_hash_lock:
                meta = {
                    "base_sha256": self._r2_base_sha256,
                    "last_r2_sha256": self._last_r2_db_sha256,
                    "has_delta": self._r2_has_delta,
                }
                hashes = self._r2_base_block_hashes
            if hashes and self.r2_base_hashes_path:
                tmp_h = self.r2_base_hashes_path + ".tmp"
                with open(tmp_h, "wb") as f:
                    f.write(hashes)
                os.replace(tmp_h, self.r2_base_hashes_path)
            tmp_m = self.r2_base_meta_path + ".tmp"
            with open(tmp_m, "w", encoding="utf-8") as f:
                json.dump(meta, f)
            os.replace(tmp_m, self.r2_base_meta_path)
        except Exception as e:
            log(f"[volume] Warning saving cached R2 base meta: {e}")

    def _load_cached_r2_base_meta(self) -> None:
        if not self.has_volume or not self.r2_base_meta_path or not os.path.isfile(self.r2_base_meta_path):
            return
        try:
            meta = json.loads(open(self.r2_base_meta_path, "r", encoding="utf-8").read())
            base_sha = (meta.get("base_sha256") or "").strip().lower()
            last_sha = (meta.get("last_r2_sha256") or "").strip().lower()
            has_delta = bool(meta.get("has_delta", False))
            hashes = b""
            if self.r2_base_hashes_path and os.path.isfile(self.r2_base_hashes_path):
                hashes = open(self.r2_base_hashes_path, "rb").read()
            if base_sha and hashes and (len(hashes) % 8 == 0):
                with self.db_hash_lock:
                    self._r2_base_sha256 = base_sha
                    self._r2_base_block_hashes = hashes
                    if last_sha:
                        self._last_r2_db_sha256 = last_sha
                    self._r2_has_delta = has_delta
        except Exception as e:
            log(f"[volume] Warning loading cached R2 base meta: {e}")

    def _persist_local_db_file(self, src_path: str, move: bool = False) -> None:
        """Atomically persist a DB snapshot onto the local persistent volume (zero-copy if same FS)."""
        if not self.has_volume or not os.path.isfile(src_path):
            if move and os.path.exists(src_path):
                try:
                    os.remove(src_path)
                except OSError:
                    pass
            return
        try:
            if move:
                try:
                    with self.db_hash_lock:
                        os.replace(src_path, self.db_path)
                        self._db_hash_cache = None
                    return
                except OSError:
                    pass
            tmp_dst = self.db_path + ".persist.tmp"
            shutil.copyfile(src_path, tmp_dst)
            with self.db_hash_lock:
                os.replace(tmp_dst, self.db_path)
                self._db_hash_cache = None
            if move:
                try:
                    os.remove(src_path)
                except OSError:
                    pass
        except Exception as e:
            log(f"[volume] Warning persisting {src_path} -> {self.db_path}: {e}")
            if move and os.path.exists(src_path):
                try:
                    os.remove(src_path)
                except OSError:
                    pass

    def _sync_volume_db_to_engine(self) -> None:
        """Copy /data/enhanced.db -> basepath/enhanced.db right before openjkded opens it."""
        if not self.has_volume:
            return
        if os.path.abspath(self.engine_db_path) == os.path.abspath(self.db_path):
            return
        if not os.path.isfile(self.db_path) or os.path.getsize(self.db_path) <= 0:
            return
        t0 = time.monotonic()
        tmp = self.engine_db_path + ".copy.tmp"
        try:
            os.makedirs(os.path.dirname(self.engine_db_path), exist_ok=True)
            if os.path.islink(self.engine_db_path):
                os.unlink(self.engine_db_path)
            shutil.copyfile(self.db_path, tmp)
            os.replace(tmp, self.engine_db_path)
            log(
                f"[volume] Prepared engine working DB {self.engine_db_path} "
                f"({os.path.getsize(self.engine_db_path)}B in {(time.monotonic() - t0)*1000:.0f} ms)"
            )
        except OSError as e:
            log(f"[volume] Warning preparing engine working DB {self.engine_db_path}: {e}")
            try:
                if os.path.exists(tmp):
                    os.remove(tmp)
            except OSError:
                pass

    def _enqueue_pending_upload(self, kind: str, key: str, local_path: str, reason: str) -> bool:
        """Deduplicated enqueue of a pending archive file into the R2 upload worker."""
        if not self.r2.enabled:
            return False
        abs_path = os.path.abspath(local_path)
        with self._pending_enqueue_lock:
            if abs_path in self._enqueued_pending_paths:
                return False
            self._enqueued_pending_paths.add(abs_path)
        self.r2_queue.put((kind, key, local_path, reason))
        return True

    def _enforce_volume_free_space(self) -> int:
        """Protect volume headroom for enhanced.db by pruning oldest pending demos if free space runs low."""
        if not self.has_volume or not self.data_dir or VOLUME_MIN_FREE_BYTES <= 0:
            return 0
        try:
            free_bytes = shutil.disk_usage(self.data_dir).free
        except OSError:
            return 0
        if free_bytes >= VOLUME_MIN_FREE_BYTES:
            return 0
        pending_demos = os.path.join(self.pending_dir, "demos")
        if not os.path.isdir(pending_demos):
            return 0
        candidates: list[tuple[float, int, str]] = []
        for dirpath, _, filenames in os.walk(pending_demos):
            for fn in filenames:
                if ".dm_" not in fn:
                    continue
                full = os.path.join(dirpath, fn)
                try:
                    st = os.stat(full)
                    candidates.append((st.st_mtime, st.st_size, full))
                except OSError:
                    pass
        candidates.sort()
        pruned = 0
        freed = 0
        for _, sz, full in candidates:
            try:
                if shutil.disk_usage(self.data_dir).free >= VOLUME_MIN_FREE_BYTES:
                    break
                os.remove(full)
                self._prune_empty_dirs(os.path.dirname(full), self.pending_dir)
                pruned += 1
                freed += sz
            except OSError:
                pass
        if pruned:
            log(
                f"[volume] Low free space (<{VOLUME_MIN_FREE_BYTES // (1024 * 1024)}MB on {self.data_dir}): "
                f"pruned {pruned} oldest pending demo(s) ({freed}B) to protect enhanced.db"
            )
        return pruned

    def _stash_local_demos_to_pending(self, enqueue_r2: bool = False, reason: str = "migrate-stash") -> tuple[int, int]:
        """Atomically move closed .dm_* files from active demos dir into pending_dir (same-FS rename on /data)."""
        demos_root = self.volume_demos_dir if (self.has_volume and self.volume_demos_dir) else os.path.join(self.homepath, "base", "demos")
        if not os.path.isdir(demos_root):
            return 0, 0
        stashed_files = 0
        stashed_bytes = 0
        for dirpath, _, filenames in os.walk(demos_root):
            for fn in filenames:
                if ".dm_" not in fn:
                    continue
                full = os.path.join(dirpath, fn)
                if not os.path.isfile(full):
                    continue
                rel = "demos/" + os.path.relpath(full, demos_root).replace("\\", "/")
                norm = sanitize_demo_relpath(rel)
                if not norm:
                    continue
                try:
                    sz = os.path.getsize(full)
                    if sz <= 16:
                        os.remove(full)
                        self._prune_empty_dirs(os.path.dirname(full), demos_root)
                        continue
                    staged = os.path.join(self.pending_dir, norm)
                    os.makedirs(os.path.dirname(staged), exist_ok=True)
                    shutil.move(full, staged)
                    self._prune_empty_dirs(os.path.dirname(full), demos_root)
                    stashed_files += 1
                    stashed_bytes += sz
                    if enqueue_r2 and self.r2.enabled:
                        self._enqueue_pending_upload("demo", norm, staged, reason)
                except Exception as e:
                    log(f"[demo] Warning stashing {norm} to pending_dir: {e}")
        self._enforce_volume_free_space()
        return stashed_files, stashed_bytes

    def _recover_pending_r2_uploads(self) -> None:
        """Re-enqueue any demos/logs waiting in pending_dir (on cold boot, migration takeover, or migrate abort)."""
        if not self.r2.enabled or not os.path.isdir(self.pending_dir):
            return
        recovered = 0
        for sub, kind, matcher, sanitizer in (
            ("demos", "demo", lambda fn: ".dm_" in fn, sanitize_demo_relpath),
            ("logs", "log", lambda fn: fn.endswith(".log"), sanitize_log_relpath),
        ):
            root = os.path.join(self.pending_dir, sub)
            if not os.path.isdir(root):
                continue
            for dirpath, _, filenames in os.walk(root):
                for fn in filenames:
                    if not matcher(fn):
                        continue
                    full = os.path.join(dirpath, fn)
                    rel = os.path.relpath(full, self.pending_dir).replace("\\", "/")
                    norm = sanitizer(rel)
                    if norm and os.path.isfile(full) and os.path.getsize(full) > 0:
                        if self._enqueue_pending_upload(kind, norm, full, "recovered"):
                            recovered += 1
        if recovered:
            log(f"[R2] Re-enqueued {recovered} pending archive file(s) from {self.pending_dir}")

    def _config_file_paths(self) -> list[tuple[str, str]]:
        paths = [
            ("config/public_key.bin", os.path.join(self.basepath, "public_key.bin")),
            ("config/secret_key.bin", os.path.join(self.basepath, "secret_key.bin")),
            ("config/pepper.bin", os.path.join(self.homepath, "base", "pepper.bin")),
        ]
        if self.wt_enabled and not (self.wt_cert_override and self.wt_key_override):
            paths += [
                ("config/wt_cert.pem", self.wt_cert_path),
                ("config/wt_key.pem", self.wt_key_path),
            ]
        return paths

    def _restore_r2_db(
        self,
        dest_path: str,
        retries: int = 3,
        timeout: float = 30.0,
        only_if_not_peer_staged: bool = False,
        label: str = "Restored",
    ) -> bool:
        """Fetch db/enhanced.db and db/enhanced.delta.gz in parallel, apply delta if valid, and cache base hashes."""
        t0 = time.monotonic()
        res: dict[str, bytes | None] = {"base": None, "delta": None}
        errs: dict[str, Exception] = {}

        def _fetch_key(slot: str, key: str) -> None:
            try:
                res[slot] = self.r2.get_bytes(key, retries=retries, timeout=timeout)
            except Exception as exc:
                errs[slot] = exc

        t_base = threading.Thread(target=_fetch_key, args=("base", DB_R2_BASE_KEY), daemon=True)
        t_delta = threading.Thread(target=_fetch_key, args=("delta", DB_R2_DELTA_KEY), daemon=True)
        t_base.start()
        t_delta.start()
        t_base.join()
        t_delta.join()

        if "base" in errs:
            raise errs["base"]
        base_data = res["base"]
        delta_data = res["delta"]
        if not base_data:
            with self.db_hash_lock:
                self._db_dirty_vs_r2 = True
            return False

        base_sha, base_block_hashes = compute_bytes_block_hashes(base_data, DB_BLOCK_SIZE)
        base_tmp = dest_path + ".r2base.tmp"
        rebuilt_tmp = dest_path + ".r2rebuilt.tmp"
        effective_sha = base_sha
        has_delta = False
        delta_detail = ""
        final_tmp = base_tmp
        try:
            os.makedirs(os.path.dirname(dest_path), exist_ok=True)
            with open(base_tmp, "wb") as f:
                f.write(base_data)
            if delta_data:
                ok_d, target_sha, detail = apply_r2_db_delta(base_tmp, base_sha, delta_data, rebuilt_tmp)
                if ok_d and target_sha:
                    effective_sha = target_sha
                    has_delta = True
                    delta_detail = detail
                    final_tmp = rebuilt_tmp
                else:
                    log(f"[R2] Ignored {DB_R2_DELTA_KEY}: {detail}")
            elif "delta" in errs:
                log(f"[R2] Note fetching {DB_R2_DELTA_KEY}: {errs['delta']}")

            dt_ms = (time.monotonic() - t0) * 1000
            installed = False
            with self.db_hash_lock:
                self._r2_base_sha256 = base_sha
                self._r2_base_block_hashes = base_block_hashes
                self._last_r2_db_sha256 = effective_sha
                self._r2_has_delta = has_delta
                self._r2_delta_since = time.monotonic() if has_delta else 0.0
                self.r2_seeded_keys.add(DB_R2_BASE_KEY)
                if not (only_if_not_peer_staged and self._db_staged_by_peer):
                    os.replace(final_tmp, dest_path)
                    self._db_hash_cache = None
                    self._db_dirty_vs_r2 = False
                    installed = True
            if installed:
                self._save_cached_r2_base_meta()
                if has_delta:
                    log(
                        f"[R2] {label} {DB_R2_BASE_KEY} + {DB_R2_DELTA_KEY} "
                        f"({len(base_data)}B base + {len(delta_data or b'')}B gz delta, {delta_detail} in {dt_ms:.0f} ms)"
                    )
                else:
                    log(f"[R2] {label} {DB_R2_BASE_KEY} -> {dest_path} ({len(base_data)} bytes in {dt_ms:.0f} ms)")
            else:
                self._save_cached_r2_base_meta()
            return True
        finally:
            for p in (base_tmp, rebuilt_tmp):
                if os.path.exists(p):
                    try:
                        os.remove(p)
                    except OSError:
                        pass

    def _bootstrap_db_from_r2_or_volume(self) -> None:
        """On cold boot, skip downloading the 35MB base DB whenever local persistent volume matches R2."""
        t0 = time.monotonic()
        if self.has_volume and os.path.isfile(self.db_path) and os.path.getsize(self.db_path) > 0:
            try:
                local_size, local_sha, local_md5, local_hashes = compute_file_hashes_all(self.db_path, DB_BLOCK_SIZE)
                head_res: dict = {"exists": False, "hdrs": {}}
                delta_res: dict = {"data": None}
                errs: dict[str, Exception] = {}

                def _do_head() -> None:
                    try:
                        ex, hdrs = self.r2.head_meta(DB_R2_BASE_KEY, retries=2, timeout=10.0)
                        head_res["exists"] = ex
                        head_res["hdrs"] = hdrs
                    except Exception as exc:
                        errs["head"] = exc

                def _do_delta() -> None:
                    try:
                        delta_res["data"] = self.r2.get_bytes(DB_R2_DELTA_KEY, retries=2, timeout=15.0)
                    except Exception as exc:
                        errs["delta"] = exc

                t_h = threading.Thread(target=_do_head, daemon=True)
                t_d = threading.Thread(target=_do_delta, daemon=True)
                t_h.start()
                t_d.start()
                t_h.join()
                t_d.join()

                if "head" not in errs:
                    if not head_res["exists"]:
                        with self.db_hash_lock:
                            self._db_dirty_vs_r2 = True
                        log(f"[R2] {DB_R2_BASE_KEY} not in bucket yet; keeping local volume DB ({local_size}B)")
                        return

                    hdrs = head_res["hdrs"]
                    r2_head_sha = hdrs.get("x-amz-meta-db-sha256", "").strip().lower()
                    r2_head_etag = hdrs.get("etag", "").strip().strip('"').lower()
                    delta_data = delta_res["data"]

                    fresh_delta = False
                    hdr_base_sha = ""
                    hdr_target_sha = ""
                    if delta_data:
                        ok_hdr, b_sha, t_sha, _, _, hdr_err = parse_r2_db_delta_header(delta_data)
                        if ok_hdr:
                            if r2_head_sha and b_sha != r2_head_sha:
                                log(f"[R2] Ignored stale {DB_R2_DELTA_KEY} (base {b_sha[:12]} != head {r2_head_sha[:12]})")
                            else:
                                fresh_delta = True
                                hdr_base_sha = b_sha
                                hdr_target_sha = t_sha
                        else:
                            log(f"[R2] Ignored invalid {DB_R2_DELTA_KEY}: {hdr_err}")

                    dt_ms = (time.monotonic() - t0) * 1000
                    if fresh_delta:
                        if local_sha == hdr_target_sha:
                            with self.db_hash_lock:
                                if self._r2_base_sha256 != hdr_base_sha:
                                    self._r2_base_sha256 = hdr_base_sha
                                    self._r2_base_block_hashes = b""
                                self._last_r2_db_sha256 = hdr_target_sha
                                self._r2_has_delta = True
                                self._r2_delta_since = time.monotonic()
                                self._db_dirty_vs_r2 = False
                                self.r2_seeded_keys.add(DB_R2_BASE_KEY)
                            self.r2_volume_cache_hit = True
                            self._save_cached_r2_base_meta()
                            log(
                                f"[R2] Cold boot volume HIT (matches base+delta sha256={local_sha[:12]}, "
                                f"{local_size}B local, 0B base downloaded in {dt_ms:.0f} ms)"
                            )
                            return

                        if local_sha == hdr_base_sha:
                            ok_a, actual_sha, detail = apply_r2_db_delta(
                                self.db_path, hdr_base_sha, delta_data, self.db_path
                            )
                            if ok_a and actual_sha == hdr_target_sha:
                                with self.db_hash_lock:
                                    self._r2_base_sha256 = hdr_base_sha
                                    self._r2_base_block_hashes = local_hashes
                                    self._last_r2_db_sha256 = actual_sha
                                    self._r2_has_delta = True
                                    self._r2_delta_since = time.monotonic()
                                    self._db_hash_cache = None
                                    self._db_dirty_vs_r2 = False
                                    self.r2_seeded_keys.add(DB_R2_BASE_KEY)
                                self.r2_volume_cache_hit = True
                                self._save_cached_r2_base_meta()
                                dt_apply = (time.monotonic() - t0) * 1000
                                log(
                                    f"[R2] Cold boot volume base HIT + applied {DB_R2_DELTA_KEY} "
                                    f"({detail}, 0B base downloaded in {dt_apply:.0f} ms)"
                                )
                                return
                    else:
                        matched_base = (
                            (bool(r2_head_sha) and local_sha == r2_head_sha)
                            or (not r2_head_sha and bool(r2_head_etag) and local_md5 == r2_head_etag)
                        )
                        if matched_base:
                            with self.db_hash_lock:
                                self._r2_base_sha256 = local_sha
                                self._r2_base_block_hashes = local_hashes
                                self._last_r2_db_sha256 = local_sha
                                self._r2_has_delta = False
                                self._r2_delta_since = 0.0
                                self._db_dirty_vs_r2 = False
                                self.r2_seeded_keys.add(DB_R2_BASE_KEY)
                            self.r2_volume_cache_hit = True
                            self._save_cached_r2_base_meta()
                            log(
                                f"[R2] Cold boot volume HIT (matches {DB_R2_BASE_KEY} sha256={local_sha[:12]}, "
                                f"{local_size}B local, 0B downloaded in {dt_ms:.0f} ms)"
                            )
                            return

                    log(
                        f"[R2] Cold boot volume MISS (local={local_sha[:12]} vs R2 head={r2_head_sha[:12] or r2_head_etag[:12]}); "
                        f"downloading {DB_R2_BASE_KEY}..."
                    )
            except Exception as e:
                log(f"[R2] Cold boot volume fast-check fallback ({e}); downloading from R2...")

        if not self._restore_r2_db(self.db_path, retries=3, timeout=30.0, only_if_not_peer_staged=False, label="Restored"):
            log(f"[R2] {DB_R2_BASE_KEY} not in bucket yet (will seed on first boot)")

    def bootstrap_from_r2(self) -> None:
        if not self.r2.enabled:
            log("[R2] Not configured (R2_* env vars unset); running without R2 persistence")
            self.db_prefetch_done.set()
        else:
            log(f"[R2] Cold boot: checking R2 bucket '{self.r2.bucket}' for keys & enhanced.db...")
            self._recover_pending_r2_uploads()
            for key, local_path in self._config_file_paths():
                try:
                    data = self.r2.get_bytes(key)
                    if data is not None and len(data) > 0:
                        os.makedirs(os.path.dirname(local_path), exist_ok=True)
                        with open(local_path, "wb") as f:
                            f.write(data)
                        if local_path.endswith("key.pem"):
                            os.chmod(local_path, 0o600)
                        self.r2_seeded_keys.add(key)
                        log(f"[R2] Restored {key} -> {local_path} ({len(data)} bytes)")
                    else:
                        log(f"[R2] {key} not in bucket yet (will seed on first boot)")
                except Exception as e:
                    log(f"[R2] Warning restoring {key}: {e}")
            try:
                self._bootstrap_db_from_r2_or_volume()
            except Exception as e:
                log(f"[R2] Warning restoring {DB_R2_BASE_KEY}: {e}")
            self.db_prefetch_done.set()

        if self.maps_r2.enabled:
            self.sync_maps_from_r2(reason="boot", timeout=20.0)
        else:
            self.maps_sync_done.set()

    def _load_pk3_manifest(self) -> dict[str, dict]:
        if not os.path.isfile(self.pk3_manifest_path):
            return {}
        try:
            data = json.loads(open(self.pk3_manifest_path, "r", encoding="utf-8").read())
            if not isinstance(data, dict):
                return {}
            if data.get("bucket") != self.maps_r2.bucket or data.get("prefix", "") != self.maps_r2_prefix:
                return {}
            files = data.get("files")
            return files if isinstance(files, dict) else {}
        except Exception as e:
            log(f"[R2-maps] Warning reading manifest {self.pk3_manifest_path}: {e}")
            return {}

    def _save_pk3_manifest(self, files_map: dict[str, dict]) -> None:
        try:
            os.makedirs(self.pk3_store_dir, exist_ok=True)
            payload = {
                "version": 1,
                "bucket": self.maps_r2.bucket,
                "prefix": self.maps_r2_prefix,
                "files": files_map,
            }
            tmp_path = self.pk3_manifest_path + ".manifest.tmp"
            with open(tmp_path, "w", encoding="utf-8") as f:
                json.dump(payload, f, sort_keys=True)
            os.replace(tmp_path, self.pk3_manifest_path)
        except Exception as e:
            log(f"[R2-maps] Warning saving manifest {self.pk3_manifest_path}: {e}")

    def _ensure_pk3_symlinks(self) -> tuple[int, int]:
        """Ensure every cached .pk3 in pk3_store_dir is symlinked into homepath/base and prune stale managed symlinks."""
        store_abs = os.path.abspath(self.pk3_store_dir)
        home_base = os.path.join(self.homepath, "base")
        os.makedirs(home_base, exist_ok=True)

        present: dict[str, int] = {}
        if os.path.isdir(store_abs):
            try:
                for fn in sorted(os.listdir(store_abs)):
                    if not sanitize_pk3_filename(fn):
                        continue
                    full = os.path.join(store_abs, fn)
                    if not os.path.isfile(full) or os.path.islink(full):
                        continue
                    try:
                        sz = os.path.getsize(full)
                    except OSError:
                        continue
                    if sz <= 0:
                        continue
                    present[fn] = sz
                    link_path = os.path.join(home_base, fn)
                    try:
                        if os.path.islink(link_path):
                            raw_tgt = os.readlink(link_path)
                            abs_tgt = os.path.abspath(
                                raw_tgt if os.path.isabs(raw_tgt) else os.path.join(home_base, raw_tgt)
                            )
                            if abs_tgt != full:
                                os.unlink(link_path)
                                os.symlink(full, link_path)
                        elif os.path.exists(link_path):
                            log(f"[R2-maps] Warning: non-symlink file already exists at {link_path}; leaving untouched")
                        else:
                            os.symlink(full, link_path)
                    except OSError as e:
                        log(f"[R2-maps] Warning symlinking {link_path} -> {full}: {e}")
            except OSError as e:
                log(f"[R2-maps] Warning scanning {store_abs}: {e}")

        # Remove managed symlinks pointing into pk3_store_dir whose backing file was deleted
        try:
            for fn in os.listdir(home_base):
                link_path = os.path.join(home_base, fn)
                if not os.path.islink(link_path):
                    continue
                try:
                    raw_tgt = os.readlink(link_path)
                    abs_tgt = os.path.abspath(
                        raw_tgt if os.path.isabs(raw_tgt) else os.path.join(home_base, raw_tgt)
                    )
                    if abs_tgt.startswith(store_abs + os.sep) and fn not in present:
                        os.unlink(link_path)
                except OSError:
                    pass
        except OSError:
            pass

        total_bytes = sum(present.values())
        self.r2_maps_count = len(present)
        self.r2_maps_total_bytes = total_bytes
        return len(present), total_bytes

    def sync_maps_from_r2(self, reason: str = "boot", timeout: float = 20.0) -> dict:
        """Sync custom .pk3 files from the separate R2 maps bucket into pk3_store_dir and symlink into homepath/base."""
        with self._maps_sync_lock:
            if not self.maps_r2.enabled:
                self.maps_sync_done.set()
                return {
                    "ok": True,
                    "enabled": False,
                    "added": [],
                    "updated": [],
                    "removed": [],
                    "skipped": [],
                    "errors": [],
                    "downloaded_bytes": 0,
                    "total": 0,
                    "total_bytes": 0,
                }

            t0 = time.monotonic()
            os.makedirs(self.pk3_store_dir, exist_ok=True)
            try:
                objects = self.maps_r2.list_objects(prefix=self.maps_r2_prefix, timeout=timeout, retries=2)
            except Exception as e:
                self.r2_maps_last_error = str(e)
                cnt, total_b = self._ensure_pk3_symlinks()
                self.maps_sync_done.set()
                log(
                    f"[R2-maps] List failed for bucket '{self.maps_r2.bucket}' ({e}); "
                    f"preserving {cnt} cached pk3(s) ({total_b // (1024 * 1024)}MB)"
                )
                return {
                    "ok": False,
                    "enabled": True,
                    "error": str(e),
                    "added": [],
                    "updated": [],
                    "removed": [],
                    "skipped": [],
                    "errors": [str(e)],
                    "downloaded_bytes": 0,
                    "total": cnt,
                    "total_bytes": total_b,
                }

            remote_map: dict[str, dict] = {}
            seen_lower: dict[str, str] = {}
            ignored: list[str] = []
            for obj in sorted(objects, key=lambda o: o.get("key", "")):
                key = obj.get("key", "")
                name = sanitize_pk3_filename(key, self.maps_r2_prefix)
                if not name:
                    if key and not key.endswith("/"):
                        ignored.append(key)
                    continue
                low = name.lower()
                if low in seen_lower:
                    ignored.append(f"{key} (case collision with {seen_lower[low]})")
                    continue
                seen_lower[low] = name
                remote_map[name] = obj

            if ignored and reason in ("boot", "standby", "rcon", "http-api"):
                preview = ", ".join(ignored[:5])
                suffix = f" (+{len(ignored) - 5} more)" if len(ignored) > 5 else ""
                log(f"[R2-maps] Ignored {len(ignored)} non-pk3/protected key(s): {preview}{suffix}")

            manifest_files = self._load_pk3_manifest()
            added: list[str] = []
            updated: list[str] = []
            removed: list[str] = []
            skipped: list[str] = []
            errors: list[str] = []
            downloaded_bytes = 0

            # 1. Remove stale local cached .pk3s no longer in the R2 bucket first (reclaims quota & volume space)
            try:
                for fn in sorted(os.listdir(self.pk3_store_dir)):
                    if not sanitize_pk3_filename(fn):
                        continue
                    full = os.path.join(self.pk3_store_dir, fn)
                    if not os.path.isfile(full) or os.path.islink(full):
                        continue
                    if fn not in remote_map:
                        try:
                            os.remove(full)
                            removed.append(fn)
                        except OSError as e:
                            errors.append(f"remove {fn}: {e}")
            except OSError as e:
                errors.append(f"scan store: {e}")

            # Compute current cached size after pruning removed files
            cached_bytes = 0
            try:
                for fn in os.listdir(self.pk3_store_dir):
                    if not sanitize_pk3_filename(fn):
                        continue
                    full = os.path.join(self.pk3_store_dir, fn)
                    if os.path.isfile(full) and not os.path.islink(full):
                        try:
                            cached_bytes += os.path.getsize(full)
                        except OSError:
                            pass
            except OSError:
                pass

            # 2. Download new or updated .pk3s (matching ETag + size -> 0B skip)
            new_manifest_files: dict[str, dict] = {}
            for name, obj in sorted(remote_map.items()):
                local_path = os.path.join(self.pk3_store_dir, name)
                prev_meta = manifest_files.get(name) if isinstance(manifest_files.get(name), dict) else None
                local_exists = os.path.isfile(local_path) and not os.path.islink(local_path)
                local_sz = os.path.getsize(local_path) if local_exists else 0
                obj_size = int(obj.get("size", 0))
                obj_etag = str(obj.get("etag", ""))

                if (
                    prev_meta is not None
                    and prev_meta.get("invalid_zip")
                    and obj_etag
                    and prev_meta.get("etag") == obj_etag
                    and int(prev_meta.get("size", -1)) == obj_size
                ):
                    skipped.append(f"{name}:invalid-zip-cached")
                    new_manifest_files[name] = prev_meta
                    continue

                if (
                    local_exists
                    and prev_meta is not None
                    and not prev_meta.get("invalid_zip")
                    and obj_etag
                    and prev_meta.get("etag") == obj_etag
                    and int(prev_meta.get("size", -1)) == obj_size
                    and local_sz == obj_size
                ):
                    new_manifest_files[name] = prev_meta
                    continue

                if obj_size <= 0:
                    skipped.append(f"{name}:empty")
                    continue
                if R2_MAPS_MAX_FILE_BYTES > 0 and obj_size > R2_MAPS_MAX_FILE_BYTES:
                    log(
                        f"[R2-maps] Skipping {name} ({obj_size // (1024 * 1024)}MB exceeds "
                        f"R2_MAPS_MAX_FILE_MB={R2_MAPS_MAX_FILE_BYTES // (1024 * 1024)}MB)"
                    )
                    skipped.append(f"{name}:file-too-large")
                    if local_exists and prev_meta:
                        new_manifest_files[name] = prev_meta
                    continue

                projected_total = cached_bytes - local_sz + obj_size
                if R2_MAPS_MAX_TOTAL_BYTES > 0 and projected_total > R2_MAPS_MAX_TOTAL_BYTES:
                    log(
                        f"[R2-maps] Skipping {name} ({obj_size // (1024 * 1024)}MB would push total to "
                        f"{projected_total // (1024 * 1024)}MB > R2_MAPS_MAX_TOTAL_MB={R2_MAPS_MAX_TOTAL_BYTES // (1024 * 1024)}MB)"
                    )
                    skipped.append(f"{name}:total-cap-exceeded")
                    if local_exists and prev_meta:
                        new_manifest_files[name] = prev_meta
                    continue

                delta_bytes = max(0, obj_size - local_sz)
                if self.has_volume and VOLUME_MIN_FREE_BYTES > 0:
                    try:
                        free_now = shutil.disk_usage(self.data_dir).free
                        if free_now - delta_bytes < VOLUME_MIN_FREE_BYTES:
                            self._enforce_volume_free_space()
                            free_now = shutil.disk_usage(self.data_dir).free
                        if free_now - delta_bytes < VOLUME_MIN_FREE_BYTES:
                            log(
                                f"[R2-maps] Skipping {name} ({obj_size}B): insufficient free space on {self.data_dir} "
                                f"(free={free_now // (1024 * 1024)}MB, min={VOLUME_MIN_FREE_BYTES // (1024 * 1024)}MB)"
                            )
                            skipped.append(f"{name}:volume-low-space")
                            if local_exists and prev_meta:
                                new_manifest_files[name] = prev_meta
                            continue
                    except OSError:
                        pass

                try:
                    ok_dl, dl_bytes, dl_etag = self.maps_r2.download_file(
                        obj["key"],
                        local_path,
                        retries=3,
                        timeout=max(60.0, timeout),
                        expected_size=obj_size,
                        verify_zip=True,
                    )
                except Exception as e:
                    ok_dl, dl_bytes, dl_etag = False, 0, str(e)

                if ok_dl:
                    cached_bytes = cached_bytes - local_sz + dl_bytes
                    new_manifest_files[name] = {
                        "key": obj["key"],
                        "etag": obj_etag or dl_etag,
                        "size": dl_bytes,
                        "last_modified": obj.get("last_modified", ""),
                    }
                    downloaded_bytes += dl_bytes
                    if local_exists:
                        updated.append(name)
                    else:
                        added.append(name)
                else:
                    msg = f"{name}:{dl_etag}"
                    if dl_etag == "invalid-zip":
                        skipped.append(msg)
                        if not local_exists and obj_etag:
                            new_manifest_files[name] = {
                                "key": obj["key"],
                                "etag": obj_etag,
                                "size": obj_size,
                                "last_modified": obj.get("last_modified", ""),
                                "invalid_zip": True,
                            }
                    elif dl_etag == "not-found":
                        skipped.append(msg)
                    else:
                        errors.append(msg)
                    log(f"[R2-maps] Download failed for {name}: {dl_etag}")
                    if local_exists and prev_meta:
                        new_manifest_files[name] = prev_meta

            cnt, total_b = self._ensure_pk3_symlinks()
            self._save_pk3_manifest(new_manifest_files)
            dt_ms = (time.monotonic() - t0) * 1000
            self.r2_maps_last_sync_ts = time.time()
            self._maps_last_sync_mono = time.monotonic()
            self.r2_maps_last_error = "; ".join(errors[:3]) if errors else ""
            self.maps_sync_done.set()

            changed = bool(added or updated or removed)
            if changed:
                log(
                    f"[R2-maps] Synced '{self.maps_r2.bucket}' "
                    f"(+{len(added)} added, ~{len(updated)} updated, -{len(removed)} removed, "
                    f"{downloaded_bytes}B downloaded, total={cnt} pk3(s) / {total_b / (1024 * 1024):.1f}MB "
                    f"in {dt_ms:.0f} ms, reason={reason})"
                )
            elif reason != "periodic":
                log(
                    f"[R2-maps] Up to date with '{self.maps_r2.bucket}' "
                    f"({cnt} custom pk3(s), {total_b / (1024 * 1024):.1f}MB cached, 0B downloaded in {dt_ms:.0f} ms, reason={reason})"
                )

            return {
                "ok": len(errors) == 0,
                "enabled": True,
                "added": added,
                "updated": updated,
                "removed": removed,
                "skipped": skipped,
                "errors": errors,
                "downloaded_bytes": downloaded_bytes,
                "total": cnt,
                "total_bytes": total_b,
            }

    def prefetch_maps_from_r2_async(self) -> None:
        """On standby boot, sync custom .pk3s in parallel with openjkded startup before /prepare runs migrate_prepare."""
        if not self.maps_r2.enabled:
            self.maps_sync_done.set()
            return

        def _worker():
            try:
                self.sync_maps_from_r2(reason="standby", timeout=15.0)
            except Exception as e:
                log(f"[R2-maps] Standby prefetch note: {e}")
            finally:
                self.maps_sync_done.set()

        threading.Thread(target=_worker, name="r2-maps-prefetch", daemon=True).start()

    def _reload_current_map_for_pk3s(self, reason: str = "r2-maps") -> str:
        """Trigger SV_SpawnServer() -> FS_Restart() via `map <current_map>` so newly symlinked .pk3s become loadable."""
        cur_map = self.default_map
        ok_st, infostr, _ = self._query_local_getstatus(timeout=1.5)
        if ok_st and infostr:
            parsed = self._parse_infostring(infostr)
            cand = (parsed.get("mapname") or "").strip()
            if cand and _MAPNAME_RE.match(cand):
                cur_map = cand
        if not _MAPNAME_RE.match(cur_map):
            cur_map = "mp/ctf_kejim"
        log(f"[R2-maps] Reloading map '{cur_map}' to run FS_Restart() (reason={reason})")
        self.send_cmd(f"map {cur_map}")
        return cur_map

    def _handle_rcon_syncmaps(self, reload_now: bool = False) -> None:
        """Handle `rcon syncmaps [reload]` by syncing custom .pk3s immediately and optionally triggering FS_Restart()."""
        if not self.maps_r2.enabled:
            self.broadcast_status("^3[Maps] ^7R2 custom maps sync is not configured (R2_MAPS_BUCKET unset).")
            return
        res = self.sync_maps_from_r2(reason="rcon", timeout=20.0)
        if not res.get("ok"):
            err = res.get("error") or "; ".join(res.get("errors") or []) or "unknown error"
            self.broadcast_status(f"^1[Maps] ^7R2 sync failed: {err[:100]}")
            return
        added = res.get("added") or []
        updated = res.get("updated") or []
        removed = res.get("removed") or []
        total = int(res.get("total", 0))
        changed = bool(added or updated or removed)

        ok_st, _, humans = self._query_local_getstatus(timeout=1.5)
        has_humans = bool(ok_st and humans)

        if reload_now:
            if changed:
                self.broadcast_status(
                    f"^5[Maps] ^7Synced +{len(added)}/~{len(updated)}/-{len(removed)} pk3(s) from R2 "
                    f"(total {total}); reloading map to index new files..."
                )
            else:
                self.broadcast_status(
                    f"^5[Maps] ^7R2 up to date ({total} custom pk3(s)); reloading map as requested..."
                )
            self._reload_current_map_for_pk3s(reason="rcon-syncmaps-reload")
        elif changed and not has_humans:
            self._reload_current_map_for_pk3s(reason="rcon-syncmaps-empty")
        elif changed:
            names_preview = ", ".join((added + updated)[:3])
            extra = f" (+{len(added) + len(updated) - 3} more)" if len(added) + len(updated) > 3 else ""
            detail = f" ({names_preview}{extra})" if names_preview else ""
            self.broadcast_status(
                f"^5[Maps] ^7Synced +{len(added)}/~{len(updated)}/-{len(removed)} pk3(s){detail}. "
                f"Ready after next map change, or run ^3rcon syncmaps reload^7."
            )
        else:
            self.broadcast_status(f"^5[Maps] ^7Already up to date with R2 ({total} custom pk3(s)).")

    def _periodic_maps_sync_loop(self) -> None:
        poll_s = max(15, R2_MAPS_SYNC_INTERVAL_S)
        while not self.shutting_down:
            time.sleep(poll_s)
            if (
                self.shutting_down
                or self.standby
                or self.migrating.locked()
                or not self.map_ready.is_set()
                or not self.maps_r2.enabled
            ):
                continue
            try:
                res = self.sync_maps_from_r2(reason="periodic", timeout=20.0)
                if not res.get("ok"):
                    continue
                added = res.get("added") or []
                updated = res.get("updated") or []
                removed = res.get("removed") or []
                if not (added or updated or removed):
                    continue
                ok_st, _, humans = self._query_local_getstatus(timeout=1.5)
                if ok_st and not humans and not self.migrating.locked() and not self.standby:
                    self._reload_current_map_for_pk3s(reason="periodic-empty")
                elif ok_st and humans:
                    self.broadcast_status(
                        f"^5[Maps] ^7Synced +{len(added)}/~{len(updated)}/-{len(removed)} map pk3(s) from R2 "
                        f"(loadable after next map change, or ^3rcon syncmaps reload^7)."
                    )
            except Exception as e:
                log(f"[R2-maps] Periodic sync error: {e}")

    def prefetch_db_from_r2_async(self) -> None:
        """On standby boot, use persistent local volume immediately (0B R2 download) or prefetch from R2 on empty volume."""
        def _worker():
            db_path = self.db_path
            try:
                if self.has_volume and os.path.isfile(db_path) and os.path.getsize(db_path) > 0:
                    t0 = time.monotonic()
                    info = self._compute_and_cache_local_db_hashes()
                    dt_ms = (time.monotonic() - t0) * 1000
                    self.r2_volume_cache_hit = True
                    log(
                        f"[volume] Standby using local persistent enhanced.db "
                        f"({info.get('size', 0)}B, sha256={info.get('sha256', '')[:12]}, "
                        f"hashed in {dt_ms:.0f} ms, 0B R2 download)"
                    )
                    return
                if self.r2.enabled:
                    self._restore_r2_db(
                        db_path,
                        retries=1,
                        timeout=6.0,
                        only_if_not_peer_staged=True,
                        label="Standby prefetched",
                    )
            except Exception as e:
                log(f"[R2] Standby DB prefetch note (will sync from peer): {e}")
            finally:
                # Warm block-hash cache while waiting for peer's /db_hashes request
                try:
                    if os.path.exists(db_path):
                        self._compute_and_cache_local_db_hashes()
                except Exception:
                    pass
                self.db_prefetch_done.set()

        threading.Thread(target=_worker, name="r2-db-prefetch", daemon=True).start()

    def _compute_and_cache_local_db_hashes(self) -> dict:
        db_path = self.db_path
        with self.db_hash_lock:
            if not os.path.exists(db_path):
                self._db_hash_cache = None
                return {"size": 0, "block_size": DB_BLOCK_SIZE, "sha256": "", "hashes_b64": ""}
            st = os.stat(db_path)
            if self._db_hash_cache and self._db_hash_cache[0] == st.st_mtime_ns and self._db_hash_cache[1] == st.st_size:
                _, size, sha256_hex, bsz, hashes_b64 = self._db_hash_cache
                return {"size": size, "block_size": bsz, "sha256": sha256_hex, "hashes_b64": hashes_b64}
            size, sha256_hex, hashes = compute_file_block_hashes(db_path, DB_BLOCK_SIZE)
            hashes_b64 = base64.b64encode(hashes).decode("ascii")
            self._db_hash_cache = (st.st_mtime_ns, size, sha256_hex, DB_BLOCK_SIZE, hashes_b64)
            return {"size": size, "block_size": DB_BLOCK_SIZE, "sha256": sha256_hex, "hashes_b64": hashes_b64}

    def get_local_db_hashes(self, wait_s: float = 4.0) -> dict:
        if not self._db_staged_by_peer:
            self.db_prefetch_done.wait(timeout=wait_s)
        return self._compute_and_cache_local_db_hashes()

    def handle_stage_db(self, mode: str, expected_sha256: str, raw: bytes) -> tuple[int, str]:
        self.standby_last_activity_ts = time.monotonic()
        db_path = self.db_path
        with self.db_hash_lock:
            if mode == "delta":
                ok, detail = apply_db_delta(db_path, raw, db_path, expected_sha256)
                if not ok:
                    return 409, detail
            elif mode == "full":
                ok, detail = apply_db_full(raw, db_path, expected_sha256)
                if not ok:
                    return 400, detail
            else:
                return 400, f"unsupported X-DB-Mode: {mode}"
            self._db_staged_by_peer = True
            self._staged_db_sha256 = expected_sha256 or ""
            self._db_hash_cache = None
            self._db_dirty_vs_r2 = (not expected_sha256) or (expected_sha256 != self._last_r2_db_sha256)
            self.db_prefetch_done.set()
            log(f"Staged enhanced.db ({mode}): {detail}")
            return 200, detail

    def broadcast_status(self, msg: str) -> None:
        if self.shutting_down or self.standby or not self.engine_ready.is_set():
            return
        safe = msg.replace("\r", " ").replace("\n", " ").strip()
        if safe:
            self.send_cmd(f"svsay {safe}")

    def sync_wt_cert_to_r2(self, reason: str = "init", force: bool = False) -> None:
        if not self.r2.enabled or not self.wt_enabled or (self.wt_cert_override and self.wt_key_override):
            return
        for key, local_path in (("config/wt_cert.pem", self.wt_cert_path), ("config/wt_key.pem", self.wt_key_path)):
            if not force and key in self.r2_seeded_keys:
                continue
            if os.path.exists(local_path):
                try:
                    data = open(local_path, "rb").read()
                    if data and self.r2.put_bytes(key, data):
                        self.r2_seeded_keys.add(key)
                        log(f"[R2] Synced {key} ({len(data)} bytes, reason={reason})")
                except Exception as e:
                    log(f"[R2] Failed syncing {key}: {e}")

    def seed_initial_files_to_r2(self) -> None:
        """After cold boot initializes map/keys/DB, seed any missing config/DB files into R2."""
        if not self.r2.enabled:
            return
        time.sleep(6.0)
        if self.shutting_down or self.standby:
            return
        for key, local_path in self._config_file_paths():
            if key not in self.r2_seeded_keys and os.path.exists(local_path):
                try:
                    data = open(local_path, "rb").read()
                    if data and self.r2.put_bytes(key, data):
                        self.r2_seeded_keys.add(key)
                        log(f"[R2] Seeded {key} ({len(data)} bytes)")
                except Exception as e:
                    log(f"[R2] Failed seeding {key}: {e}")
        if "db/enhanced.db" not in self.r2_seeded_keys:
            self.enqueue_db_backup_to_r2(reason="initial-seed")

    def backup_db(
        self,
        dest_path: str,
        timeout: float = 15.0,
        if_changed: bool = False,
        sync: bool = False,
    ) -> tuple[bool, str, bool]:
        with self.db_backup_lock:
            if not self.engine_ready.is_set() or not self.proc or self.proc.poll() is not None:
                return False, "engine not running", False
            while not self.db_backup_queue.empty():
                self.db_backup_queue.get_nowait()
            flags = []
            if if_changed:
                flags.append("if_changed")
            if sync:
                flags.append("sync")
            suffix = (" " + " ".join(flags)) if flags else ""
            self.send_cmd(f'migrate_db_backup "{dest_path}"{suffix}')
            try:
                status, detail = self.db_backup_queue.get(timeout=timeout)
            except queue.Empty:
                return False, "timeout waiting for MIGRATE_DB_BACKUP_OK", False
            unchanged = (status == "ok") and ("unchanged=1" in detail)
            return (status == "ok"), detail, unchanged

    def _schedule_match_end_compact(self, reason: str, delay_s: float = 2.0) -> None:
        if not self.r2.enabled or self.standby or self.shutting_down or self.migrating.locked():
            return
        now = time.monotonic()
        with self._compact_sched_lock:
            if now - self._last_compact_sched < 15.0:
                return
            self._last_compact_sched = now
        # Map changes reload DB in C++ (resetting g_dbWriteSeq=0), so check SHA once at match-end/map-change
        self._db_dirty_vs_r2 = True
        threading.Timer(
            delay_s,
            self.enqueue_db_backup_to_r2,
            kwargs={"reason": reason, "compact": True},
        ).start()

    def enqueue_db_backup_to_r2(self, reason: str = "periodic", compact: bool = False) -> None:
        if not self.r2.enabled or self.standby or self.shutting_down or self.migrating.locked():
            return
        snap_path = os.path.join(self.db_tmp_dir, f"r2_db_{int(time.time() * 1000)}.sqlite")
        need_compact = bool(compact and self._r2_has_delta)
        use_if_changed = (
            not self._db_dirty_vs_r2
            and not need_compact
            and DB_R2_BASE_KEY in self.r2_seeded_keys
            and reason != "initial-seed"
        )
        ok, detail, unchanged = self.backup_db(snap_path, if_changed=use_if_changed)
        if not ok:
            log(f"[R2] DB backup ({reason}) skipped/failed: {detail}")
            return
        if unchanged:
            log(f"[R2] DB backup ({reason}) skipped: unchanged ({detail})")
            return
        kind = "db_compact" if (compact or reason == "initial-seed") else "db"
        self.r2_queue.put((kind, DB_R2_BASE_KEY, snap_path, reason))

    def _upload_db_snapshot_to_r2(
        self,
        local_path: str,
        reason: str,
        force_compact: bool = False,
        retries: int = 3,
    ) -> bool:
        """Upload a cumulative JKD2 delta to R2, or compact to full db/enhanced.db when triggered."""
        t0 = time.monotonic()
        with self.db_hash_lock:
            base_sha = self._r2_base_sha256
            base_hashes = self._r2_base_block_hashes
            last_sha = self._last_r2_db_sha256
            has_delta = self._r2_has_delta
            delta_since = self._r2_delta_since
            base_seeded = DB_R2_BASE_KEY in self.r2_seeded_keys

        can_delta = bool(base_seeded and base_sha and base_hashes and not force_compact)
        if can_delta:
            gz_delta, cur_sha, n_changed, n_total = build_r2_db_delta(
                local_path, base_sha, base_hashes, DB_BLOCK_SIZE
            )
            if cur_sha == last_sha:
                with self.db_hash_lock:
                    self._db_dirty_vs_r2 = False
                log(f"[R2] Skipped redundant DB upload (unchanged sha256={cur_sha[:12]}, reason={reason})")
                self._persist_local_db_file(local_path, move=True)
                return True

            if cur_sha == base_sha:
                if has_delta:
                    self.r2.delete_object(DB_R2_DELTA_KEY)
                with self.db_hash_lock:
                    self._last_r2_db_sha256 = cur_sha
                    self._r2_has_delta = False
                    self._r2_delta_since = 0.0
                    self._db_dirty_vs_r2 = False
                self._save_cached_r2_base_meta()
                log(f"[R2] DB matches compacted base ({cur_sha[:12]}); cleared delta (reason={reason})")
                self._persist_local_db_file(local_path, move=True)
                return True

            too_large = len(gz_delta) > DB_R2_DELTA_MAX_BYTES
            too_many_blocks = n_total > 0 and (n_changed / n_total) > DB_R2_DELTA_MAX_BLOCK_RATIO
            too_old = (
                reason != "shutdown"
                and has_delta
                and delta_since > 0.0
                and (time.monotonic() - delta_since) >= DB_R2_COMPACT_MAX_AGE_S
            )
            if not (too_large or too_many_blocks or too_old):
                delta_sha = hashlib.sha256(gz_delta).hexdigest()
                ok = self.r2.put_bytes(
                    DB_R2_DELTA_KEY,
                    gz_delta,
                    content_type="application/octet-stream",
                    retries=retries,
                    payload_sha256=delta_sha,
                )
                dt_ms = (time.monotonic() - t0) * 1000
                if ok:
                    with self.db_hash_lock:
                        self.r2_uploaded_db_deltas += 1
                        self._last_r2_db_sha256 = cur_sha
                        if not self._r2_has_delta:
                            self._r2_delta_since = time.monotonic()
                        self._r2_has_delta = True
                        self._db_dirty_vs_r2 = False
                    self._persist_local_db_file(local_path, move=True)
                    self._save_cached_r2_base_meta()
                    log(
                        f"[R2] Uploaded {DB_R2_DELTA_KEY} ({n_changed}/{n_total} blocks, "
                        f"{len(gz_delta)}B gz in {dt_ms:.0f} ms, reason={reason})"
                    )
                    return True
                self.r2_last_error = f"PUT {DB_R2_DELTA_KEY} failed"
                return False

            compact_why = "size" if too_large else ("ratio" if too_many_blocks else "age")
            log(
                f"[R2] Promoting DB delta to full compaction ({compact_why}: "
                f"{n_changed}/{n_total} blocks, {len(gz_delta)}B gz, reason={reason})"
            )

        data = open(local_path, "rb").read()
        if not data:
            return False
        cur_sha, cur_block_hashes = compute_bytes_block_hashes(data, DB_BLOCK_SIZE)
        if base_seeded and cur_sha == base_sha:
            if has_delta:
                self.r2.delete_object(DB_R2_DELTA_KEY)
            with self.db_hash_lock:
                self._last_r2_db_sha256 = cur_sha
                self._r2_has_delta = False
                self._r2_delta_since = 0.0
                self._db_dirty_vs_r2 = False
            self._persist_local_db_file(local_path, move=True)
            self._save_cached_r2_base_meta()
            log(f"[R2] Skipped redundant compaction {DB_R2_BASE_KEY} (matches base {cur_sha[:12]}, reason={reason})")
            return True

        ok = self.r2.put_bytes(
            DB_R2_BASE_KEY,
            data,
            content_type="application/octet-stream",
            retries=retries,
            payload_sha256=cur_sha,
            meta={"db-sha256": cur_sha},
        )
        dt_ms = (time.monotonic() - t0) * 1000
        if ok:
            with self.db_hash_lock:
                self.r2_uploaded_dbs += 1
                self.r2_seeded_keys.add(DB_R2_BASE_KEY)
                self._r2_base_sha256 = cur_sha
                self._r2_base_block_hashes = cur_block_hashes
                self._last_r2_db_sha256 = cur_sha
                had_delta = self._r2_has_delta
                self._r2_has_delta = False
                self._r2_delta_since = 0.0
                self._db_dirty_vs_r2 = False
            if had_delta or reason != "initial-seed":
                self.r2.delete_object(DB_R2_DELTA_KEY)
            self._persist_local_db_file(local_path, move=True)
            self._save_cached_r2_base_meta()
            log(f"[R2] Compacted {DB_R2_BASE_KEY} ({len(data)} bytes in {dt_ms:.0f} ms, reason={reason})")
            return True
        self.r2_last_error = f"PUT {DB_R2_BASE_KEY} failed"
        return False

    def _enqueue_closed_demo(self, relpath: str) -> None:
        norm = sanitize_demo_relpath(relpath)
        if not norm:
            return
        # If migration is currently orchestrating demo handoff, leave it for handle_migrate_request
        if self.migrating.locked():
            return
        src = os.path.join(self.homepath, "base", norm)
        if not os.path.exists(src):
            return
        try:
            sz = os.path.getsize(src)
            if sz <= 16:
                return
            staged = os.path.join(self.pending_dir, norm)
            os.makedirs(os.path.dirname(staged), exist_ok=True)
            shutil.move(src, staged)
            demos_stop = self.volume_demos_dir if (self.has_volume and self.volume_demos_dir) else os.path.join(self.homepath, "base", "demos")
            self._prune_empty_dirs(os.path.dirname(os.path.realpath(src)), demos_stop)
            self._enforce_volume_free_space()
            if self.r2.enabled:
                self._enqueue_pending_upload("demo", norm, staged, "closed")
            else:
                log(f"[demo] Closed & staged locally (R2 disabled): {norm} ({sz} bytes)")
        except Exception as e:
            log(f"[demo] Failed staging closed demo {norm}: {e}")

    def _prune_empty_dirs(self, start_dir: str, stop_dir: str) -> None:
        cur = os.path.abspath(start_dir)
        stop = os.path.abspath(stop_dir)
        while cur.startswith(stop) and cur != stop:
            try:
                os.rmdir(cur)
            except OSError:
                break
            cur = os.path.dirname(cur)

    def _r2_upload_worker(self) -> None:
        while True:
            kind, key, local_path, reason = self.r2_queue.get()
            try:
                if not self.r2.enabled or not os.path.exists(local_path):
                    continue
                if kind in ("db", "db_compact"):
                    self._upload_db_snapshot_to_r2(
                        local_path,
                        reason=reason,
                        force_compact=(kind == "db_compact"),
                        retries=3,
                    )
                    continue
                t0 = time.monotonic()
                data = open(local_path, "rb").read()
                if not data:
                    continue
                content_type = "text/plain; charset=utf-8" if kind == "log" else "application/octet-stream"
                ok = self.r2.put_bytes(key, data, content_type=content_type)
                dt_ms = (time.monotonic() - t0) * 1000
                if ok:
                    if kind == "demo":
                        self.r2_uploaded_demos += 1
                    elif kind == "log":
                        self.r2_uploaded_logs += 1
                    log(f"[R2] Uploaded {key} ({len(data)} bytes in {dt_ms:.0f} ms, reason={reason})")
                    try:
                        os.remove(local_path)
                        if kind in ("demo", "log"):
                            self._prune_empty_dirs(os.path.dirname(local_path), self.pending_dir)
                    except OSError:
                        pass
                else:
                    self.r2_last_error = f"PUT {key} failed"
            except Exception as e:
                self.r2_last_error = str(e)
                log(f"[R2] Upload worker error for {key}: {e}")
            finally:
                if kind in ("demo", "log") and local_path:
                    with self._pending_enqueue_lock:
                        self._enqueued_pending_paths.discard(os.path.abspath(local_path))
                self.r2_queue.task_done()

    def _redact_console_line(self, line: str) -> str:
        s = line
        if s.startswith("SECRET="):
            return "SECRET=[REDACTED]"
        for secret in (
            self.rcon_password,
            self.private_password,
            self.join_password,
            self.webhook_id,
            self.webhook_token,
            self.wt_reset_key,
            MIGRATE_TOKEN,
        ):
            if secret and len(secret) >= 4 and secret in s:
                s = s.replace(secret, "[REDACTED]")
        return s

    @staticmethod
    def _is_heartbeat_noise(line: str) -> bool:
        return (
            line.startswith("Sending heartbeat to ")
            or line.startswith("Resolving master")
            or (" resolved to " in line and "master" in line)
        )

    def _open_new_log_locked(self) -> None:
        now_utc = time.gmtime()
        date_dir = time.strftime("%Y/%m/%d", now_utc)
        stamp = time.strftime("%Y-%m-%d_%H-%M-%S", now_utc)
        rel = f"logs/{date_dir}/console_{stamp}_{self.region}.log"
        full = os.path.join(self.homepath, rel)
        while rel == self.last_closed_log_rel or os.path.exists(full) or os.path.exists(os.path.join(self.pending_dir, rel)):
            self.log_seq += 1
            rel = f"logs/{date_dir}/console_{stamp}_{self.region}_{self.log_seq}.log"
            full = os.path.join(self.homepath, rel)
        os.makedirs(os.path.dirname(full), exist_ok=True)
        self.active_log_fp = open(full, "ab")
        self.active_log_rel = rel
        self.active_log_path = full
        self.active_log_opened_at = time.monotonic()
        self.active_log_utc_date = date_dir
        self.active_log_bytes = 0
        self.active_log_has_activity = False

    def append_console_log(self, source: str, line: str, counts_as_activity: bool = True) -> None:
        should_rotate_size = False
        with self.log_lock:
            if self.active_log_fp is None:
                self._open_new_log_locked()
            utc_ts = time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime())
            redacted = self._redact_console_line(line)
            raw = f"{utc_ts} [{source}] {redacted}\n".encode("utf-8", errors="replace")
            self.active_log_fp.write(raw)
            self.active_log_fp.flush()
            self.active_log_bytes += len(raw)
            if counts_as_activity and not self._is_heartbeat_noise(line):
                self.active_log_has_activity = True
            if self.active_log_bytes >= LOG_MAX_BYTES and not self.standby and not self.migrating.locked():
                should_rotate_size = True
        if should_rotate_size:
            self.rotate_console_log(reason="size-limit", enqueue_r2=True)

    def rotate_console_log(self, reason: str, enqueue_r2: bool = True) -> tuple[str, str] | None:
        with self.log_lock:
            if self.active_log_fp is None or self.active_log_bytes == 0:
                return None
            try:
                self.active_log_fp.flush()
                self.active_log_fp.close()
            except OSError:
                pass
            rel = self.active_log_rel
            src = self.active_log_path
            self.last_closed_log_rel = rel
            self.active_log_fp = None
            self.active_log_rel = ""
            self.active_log_path = ""
            self.active_log_opened_at = 0.0
            self.active_log_utc_date = ""
            self.active_log_bytes = 0
            self.active_log_has_activity = False

        if not os.path.exists(src):
            return None
        staged = os.path.join(self.pending_dir, rel)
        os.makedirs(os.path.dirname(staged), exist_ok=True)
        shutil.move(src, staged)
        self._prune_empty_dirs(os.path.dirname(src), os.path.join(self.homepath, "logs"))
        if enqueue_r2 and self.r2.enabled:
            self._enqueue_pending_upload("log", rel, staged, reason)
        return rel, staged

    def _periodic_log_flush_loop(self) -> None:
        while not self.shutting_down:
            time.sleep(min(30, max(2, LOG_FLUSH_INTERVAL_S // 2)))
            if self.shutting_down or self.standby or not self.r2.enabled:
                continue
            if self.migrating.locked():
                continue
            reason = None
            with self.log_lock:
                if self.active_log_fp is not None and self.active_log_bytes > 0:
                    now_utc_date = time.strftime("%Y/%m/%d", time.gmtime())
                    age = time.monotonic() - self.active_log_opened_at
                    if now_utc_date != self.active_log_utc_date:
                        reason = "utc-day-rollover"
                    elif self.active_log_has_activity and age >= LOG_FLUSH_INTERVAL_S:
                        reason = "periodic"
                    elif self.active_log_bytes >= LOG_MAX_BYTES:
                        reason = "size-limit"
            if reason:
                self.rotate_console_log(reason=reason, enqueue_r2=True)

    def _periodic_db_backup_loop(self) -> None:
        while not self.shutting_down:
            time.sleep(max(30, DB_BACKUP_INTERVAL_S))
            if self.shutting_down or self.standby:
                continue
            if self.migrating.locked():
                continue
            self.refresh_available_regions()
            if self.r2.enabled:
                self.enqueue_db_backup_to_r2(reason="periodic")

    def _refresh_machines_cache(self) -> list[dict]:
        machines = list_game_machines()
        if machines:
            with self._machines_cache_lock:
                self._machines_cache = list(machines)
                self._machines_cache_ts = time.monotonic()
        return machines

    @staticmethod
    def _strip_jka_colors(name: str) -> str:
        return re.sub(r"\^[0-9a-zA-Z]", "", name or "").strip()

    @staticmethod
    def _parse_infostring(infostr: str) -> dict[str, str]:
        parts = infostr.lstrip("\\").split("\\")
        out: dict[str, str] = {}
        for i in range(0, len(parts) - 1, 2):
            if parts[i]:
                out[parts[i]] = parts[i + 1]
        return out

    def _local_udp_target(self) -> tuple[str, int]:
        ip = self._udp_ip if self._udp_ip and self._udp_ip != "0.0.0.0" else "127.0.0.1"
        return ip, self.udp_port

    def _query_local_getstatus(self, timeout: float = 1.5) -> tuple[bool, str, list[str]]:
        """Query local openjkded via UDP getstatus; returns (ok, infostring, human_player_names)."""
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(timeout)
        try:
            sock.sendto(b"\xff\xff\xff\xffgetstatus\n", self._local_udp_target())
            data, _ = sock.recvfrom(8192)
        except OSError:
            return False, "", []
        finally:
            try:
                sock.close()
            except OSError:
                pass
        if not data.startswith(b"\xff\xff\xff\xffstatusResponse\n"):
            return False, "", []
        lines = data[len(b"\xff\xff\xff\xffstatusResponse\n"):].decode("latin1", errors="replace").splitlines()
        infostr = lines[0] if lines else ""
        humans: list[str] = []
        for ln in lines[1:]:
            ln = ln.strip()
            if not ln:
                continue
            m = re.match(r'^-?\d+\s+-?\d+\s+"(.*)"$', ln)
            pname = m.group(1) if m else ln
            clean_name = self._strip_jka_colors(pname).lower()
            if clean_name in IDLE_IGNORE_NAMES:
                continue
            humans.append(pname)
        return True, infostr, humans

    def _query_local_getinfo(self, timeout: float = 1.5) -> dict[str, str]:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(timeout)
        try:
            sock.sendto(b"\xff\xff\xff\xffgetinfo\n", self._local_udp_target())
            data, _ = sock.recvfrom(4096)
        except OSError:
            return {}
        finally:
            try:
                sock.close()
            except OSError:
                pass
        if not data.startswith(b"\xff\xff\xff\xffinfoResponse\n"):
            return {}
        raw_info = data[len(b"\xff\xff\xff\xffinfoResponse\n"):].decode("latin1", errors="replace").strip()
        fields = self._parse_infostring(raw_info)
        for transient in ("challenge", "clients", "g_humanplayers"):
            fields.pop(transient, None)
        return fields

    def _self_stop(self, reason: str, exit_code: int = 0) -> None:
        """Cleanly terminate openjkded, request Fly Machine stop, and exit daemon."""
        log(f"[self-heal] Stopping {self.region} machine (reason={reason})")
        self.shutting_down = True
        if self.proc and self.proc.poll() is None:
            try:
                self.proc.kill()
            except OSError:
                pass
        app = os.environ.get("FLY_APP_NAME", "").strip()
        my_id = os.environ.get("FLY_MACHINE_ID", "").strip()
        if app and my_id and os.environ.get("FLY_API_TOKEN", "").strip():
            try:
                fly_api_request("POST", f"/apps/{app}/machines/{my_id}/stop", timeout=5.0)
            except Exception as e:
                log(f"[self-heal] Self-stop API note ({reason}): {e}")
        self._exit_fn(exit_code)

    def _check_orphan_standby_once(self) -> bool:
        """Stop this VM if it stayed in standby with no migration handover beyond STANDBY_IDLE_TIMEOUT_S."""
        if self.shutting_down or not self.standby or self.migrating.locked():
            return False
        app = os.environ.get("FLY_APP_NAME", "").strip()
        my_id = os.environ.get("FLY_MACHINE_ID", "").strip()
        if not app or not my_id or not os.environ.get("FLY_API_TOKEN", "").strip():
            return False
        idle_for = time.monotonic() - self.standby_last_activity_ts
        if idle_for < STANDBY_IDLE_TIMEOUT_S:
            return False

        log(
            f"[self-heal] Machine {my_id} ({self.region}) stayed in STANDBY for {idle_for:.0f}s "
            f"(limit={STANDBY_IDLE_TIMEOUT_S:.0f}s) with no migration handover; draining pending uploads and stopping..."
        )
        # Opportunistically flush any locally-stashed demos/logs on this volume before stopping
        if self.r2.enabled:
            self._recover_pending_r2_uploads()
            drain_deadline = time.monotonic() + 90.0
            while self.r2_queue.unfinished_tasks > 0 and time.monotonic() < drain_deadline:
                if self.shutting_down or not self.standby or self.migrating.locked():
                    return False
                if (time.monotonic() - self.standby_last_activity_ts) < STANDBY_IDLE_TIMEOUT_S:
                    log("[self-heal] Aborting standby self-stop: migration activity arrived during R2 drain")
                    return False
                time.sleep(0.5)

        if self.shutting_down or not self.standby or self.migrating.locked():
            return False
        if (time.monotonic() - self.standby_last_activity_ts) < STANDBY_IDLE_TIMEOUT_S:
            return False
        self._self_stop(reason="orphan-standby-timeout", exit_code=0)
        return True

    def _standby_watchdog_loop(self) -> None:
        poll_s = max(1.0, STANDBY_POLL_INTERVAL_S)
        while not self.shutting_down:
            time.sleep(poll_s)
            if self.shutting_down:
                return
            if not self.standby:
                # A machine only transitions standby -> live, never back to standby
                return
            try:
                if self._check_orphan_standby_once():
                    return
            except Exception as e:
                log(f"[self-heal] Standby watchdog error: {e}")

    def _check_exclusivity_once(self) -> bool:
        """Enforce single-active-VM invariant while LIVE: stop stale idle VM and resolve any live split-brain."""
        if (
            self.shutting_down
            or self.standby
            or self.migrating.locked()
            or not self.map_ready.is_set()
        ):
            return False
        if (time.monotonic() - self.live_since_ts) < EXCLUSIVITY_LIVE_GRACE_S:
            return False
        app = os.environ.get("FLY_APP_NAME", "").strip()
        my_id = os.environ.get("FLY_MACHINE_ID", "").strip()
        if not app or not my_id or not os.environ.get("FLY_API_TOKEN", "").strip():
            return False

        try:
            machines = list_app_machines()
        except Exception as e:
            log(f"[self-heal] Exclusivity check Fly API note: {e}")
            return False

        # 1. Stop stale idle responder if still running alongside a live game VM
        for m in machines:
            if is_idle_machine(m) and m.get("state") in ("started", "starting"):
                try:
                    log(f"[self-heal] Stopping stale idle responder {m['id']} while {self.region} is live")
                    fly_api_request("POST", f"/apps/{app}/machines/{m['id']}/stop", timeout=8.0)
                except Exception as e:
                    log(f"[self-heal] Stale idle stop note: {e}")

        # 2. Check for another LIVE game VM (split-brain)
        for m in machines:
            if is_idle_machine(m):
                continue
            peer_id = (m.get("id") or "").strip()
            if not peer_id or peer_id == my_id or m.get("state") != "started":
                continue
            peer_ip = m.get("private_ip", "")
            peer_port = int(m.get("control_port", CONTROL_PORT))
            peer_reg = (m.get("region") or "").strip().lower()
            peer_h = query_peer_health(peer_ip, peer_port, timeout=1.5)
            if not peer_h or peer_h.get("standby") or not peer_h.get("ready") or not peer_h.get("map_ready"):
                continue

            ok_st, _, humans = self._query_local_getstatus(timeout=1.5)
            my_humans = len(humans) if ok_st else self._last_human_players
            peer_humans = int(peer_h.get("human_players", 0))
            my_rank = _region_machine_rank(self.region, my_id, my_humans)
            peer_rank = _region_machine_rank(peer_reg, peer_id, peer_humans)
            if peer_rank <= my_rank:
                continue

            log(
                f"[self-heal] Split-brain detected: peer {peer_id} ({peer_reg}, humans={peer_humans}) "
                f"outranks {my_id} ({self.region}, humans={my_humans}); confirming in {EXCLUSIVITY_CONFIRM_DELAY_S:.1f}s..."
            )
            if EXCLUSIVITY_CONFIRM_DELAY_S > 0:
                time.sleep(EXCLUSIVITY_CONFIRM_DELAY_S)
            if self.shutting_down or self.standby or self.migrating.locked():
                return False

            peer_h2 = query_peer_health(peer_ip, peer_port, timeout=1.5)
            if not peer_h2 or peer_h2.get("standby") or not peer_h2.get("ready") or not peer_h2.get("map_ready"):
                log(f"[self-heal] Split-brain cleared on re-check (peer {peer_id} no longer live)")
                continue
            ok_st2, _, humans2 = self._query_local_getstatus(timeout=1.5)
            my_humans2 = len(humans2) if ok_st2 else self._last_human_players
            peer_humans2 = int(peer_h2.get("human_players", 0))
            if _region_machine_rank(peer_reg, peer_id, peer_humans2) <= _region_machine_rank(self.region, my_id, my_humans2):
                log(f"[self-heal] Split-brain rank changed on re-check (my_humans={my_humans2}, peer_humans={peer_humans2}); staying live")
                continue

            if not self.migrating.acquire(blocking=False):
                return False
            try:
                log(
                    f"[self-heal] Confirmed split-brain: yielding {my_id} ({self.region}, humans={my_humans2}) "
                    f"to live peer {peer_id} ({peer_reg}, humans={peer_humans2}) (preserving peer's R2 DB)"
                )
                # Flush console log without overwriting the winning peer's authoritative R2 enhanced.db
                if self.r2.enabled:
                    self.append_console_log(
                        f"daemon:{self.region}",
                        f"Split-brain yield to {peer_reg} ({peer_id}); stopping self",
                    )
                    rotated = self.rotate_console_log(reason="split-brain-yield", enqueue_r2=False)
                    if rotated:
                        rel, staged = rotated
                        if os.path.exists(staged):
                            data = open(staged, "rb").read()
                            if data and self.r2.put_bytes(rel, data, content_type="text/plain; charset=utf-8", retries=1):
                                self.r2_uploaded_logs += 1
                                try:
                                    os.remove(staged)
                                except OSError:
                                    pass
                self._self_stop(reason=f"split-brain-yield-to-{peer_reg}", exit_code=0)
                return True
            finally:
                self.migrating.release()
        return False

    def _exclusivity_watchdog_loop(self) -> None:
        poll_s = max(2.0, EXCLUSIVITY_POLL_INTERVAL_S)
        while not self.shutting_down:
            time.sleep(poll_s)
            if self.shutting_down:
                return
            try:
                if self._check_exclusivity_once():
                    return
            except Exception as e:
                log(f"[self-heal] Exclusivity watchdog error: {e}")

    def _stop_idle_if_running(self) -> None:
        """Self-healing: if the tiny idle responder is still started after we are live, stop it."""
        app = os.environ.get("FLY_APP_NAME", "").strip()
        if not app or not os.environ.get("FLY_API_TOKEN", "").strip():
            return
        try:
            idle_m = find_idle_machine()
            if idle_m and idle_m.get("state") in ("started", "starting"):
                log(f"[self-heal] Stopping idle responder {idle_m['id']} now that {self.region} is live")
                fly_api_request("POST", f"/apps/{app}/machines/{idle_m['id']}/stop", timeout=8.0)
        except Exception as e:
            log(f"[self-heal] Stop idle note: {e}")

    def _watch_cold_boot_map_ready(self) -> None:
        if not self.engine_ready.wait(timeout=30.0):
            return
        deadline = time.monotonic() + 45.0
        while not self.shutting_down and not self.standby and time.monotonic() < deadline:
            ok, infostr, humans = self._query_local_getstatus(timeout=1.0)
            if ok:
                self._last_status_info = infostr
                self._last_human_players = len(humans)
                self._last_info_fields = self._query_local_getinfo(timeout=1.0)
                if humans:
                    self.ever_had_player = True
                    self.last_player_activity_ts = time.monotonic()
                self.map_ready.set()
                log(f"Engine map_ready confirmed via local getstatus (humans={len(humans)})")
                # Allow idle responder a short grace window to self-stop on normal wake, then self-heal if still up
                time.sleep(3.5)
                if not self.shutting_down and not self.standby and not self.migrating.locked():
                    self._stop_idle_if_running()
                return
            time.sleep(0.2)

    def _idle_sleep_loop(self) -> None:
        poll_s = max(5, IDLE_POLL_INTERVAL_S)
        while not self.shutting_down:
            time.sleep(poll_s)
            if self.shutting_down or self.standby or self.migrating.locked() or not self.map_ready.is_set():
                continue
            ok, infostr, humans = self._query_local_getstatus(timeout=1.5)
            if not ok:
                continue
            self._last_status_info = infostr
            self._last_human_players = len(humans)
            if humans:
                self.ever_had_player = True
                self.last_player_activity_ts = time.monotonic()
                continue
            if self.r2_queue.unfinished_tasks > 0:
                continue
            threshold = IDLE_SLEEP_SECONDS if self.ever_had_player else IDLE_BOOT_GRACE_SECONDS
            idle_for = time.monotonic() - self.last_player_activity_ts
            if idle_for >= threshold:
                log(
                    f"[idle] 0 human players for {idle_for:.0f}s "
                    f"(threshold={threshold}s, ever_had_player={self.ever_had_player}); initiating idle sleep..."
                )
                self._enter_idle_sleep(reason="idle-timeout")

    def _enter_idle_sleep(self, reason: str = "idle-timeout") -> tuple[bool, str]:
        """Flush DB + logs to R2, hand off status metadata to the 256MB idle responder, and stop self."""
        if not self.migrating.acquire(blocking=False):
            return False, "migration or sleep already in progress"
        started_idle_id = None
        peer_http: PeerHTTPClient | None = None
        db_snap = os.path.join(self.db_tmp_dir, "idle_sleep_db.sqlite")
        try:
            app = os.environ.get("FLY_APP_NAME", "").strip()
            my_id = os.environ.get("FLY_MACHINE_ID", "").strip()
            if not app or not my_id:
                return False, "FLY_APP_NAME / FLY_MACHINE_ID not configured"

            # Authoritative check #1: never sleep while any human player is connected or R2 uploads are active
            ok_st, infostr, humans = self._query_local_getstatus(timeout=1.5)
            if not ok_st:
                return False, "local getstatus unavailable"
            if humans:
                self.ever_had_player = True
                self.last_player_activity_ts = time.monotonic()
                self._last_human_players = len(humans)
                return False, f"aborted: {len(humans)} human player(s) connected"
            if self.r2_queue.unfinished_tasks > 0:
                return False, f"deferred: {self.r2_queue.unfinished_tasks} pending R2 upload(s)"

            idle_m = find_idle_machine()
            if not idle_m:
                return False, "no idle responder machine (metadata.jka_role=idle) found in app"

            # twice: after a region move there is no earlier answer to fall back on
            info_fields = (
                self._query_local_getinfo(timeout=1.5)
                or self._query_local_getinfo(timeout=1.5)
                or dict(self._last_info_fields)
            )
            parsed_status = self._parse_infostring(infostr)
            idle_state = {
                "wake_region": self.region,
                "hostname": info_fields.get("hostname") or parsed_status.get("sv_hostname") or self.hostname_for_region(),
                "mapname": info_fields.get("mapname") or parsed_status.get("mapname") or self.default_map,
                "status_infostring": infostr,
                "info_fields": info_fields,
                "updated_at": int(time.time()),
            }

            # Flush & compact enhanced.db to R2 so next wake gets a 0B volume HIT
            if self.r2.enabled:
                with self.db_hash_lock:
                    need_flush = self._db_dirty_vs_r2 or self._r2_has_delta
                ok_bk, bk_detail, unchanged = self.backup_db(
                    db_snap,
                    timeout=10.0,
                    if_changed=(not need_flush),
                    sync=True,
                )
                if ok_bk and not unchanged and os.path.exists(db_snap):
                    self._upload_db_snapshot_to_r2(db_snap, reason="idle-sleep", force_compact=True, retries=2)
                elif ok_bk and unchanged:
                    log(f"[idle] DB already synced & compacted ({bk_detail})")

                # Persist idle_state.json to R2 for idle cold-boot resilience
                state_bytes = json.dumps(idle_state).encode("utf-8")
                self.r2.put_bytes(IDLE_STATE_R2_KEY, state_bytes, content_type="application/json", retries=2)

                # Rotate & flush final console log synchronously before sleeping
                self.append_console_log(f"daemon:{self.region}", f"Entering idle sleep ({reason}) -> idle responder")
                rotated = self.rotate_console_log(reason="idle-sleep", enqueue_r2=False)
                if rotated:
                    rel, staged = rotated
                    if os.path.exists(staged):
                        data = open(staged, "rb").read()
                        if data and self.r2.put_bytes(rel, data, content_type="text/plain; charset=utf-8", retries=2):
                            self.r2_uploaded_logs += 1
                            log(f"[R2] Uploaded {rel} ({len(data)} bytes, reason=idle-sleep)")
                            try:
                                os.remove(staged)
                                self._prune_empty_dirs(os.path.dirname(staged), self.pending_dir)
                            except OSError:
                                pass

            # Authoritative check #2 right before starting idle machine (in case someone connected during flush!)
            ok_st2, _, humans2 = self._query_local_getstatus(timeout=1.5)
            if ok_st2 and humans2:
                self.ever_had_player = True
                self.last_player_activity_ts = time.monotonic()
                self._last_human_players = len(humans2)
                log(f"[idle] Aborting sleep: {len(humans2)} player(s) joined during flush!")
                return False, "player joined during flush"

            idle_id = idle_m["id"]
            idle_ip = idle_m["private_ip"]
            idle_port = int(idle_m.get("control_port", CONTROL_PORT))
            if idle_m.get("state") not in ("started", "starting"):
                log(f"[idle] Starting idle responder {idle_id} ({idle_m.get('region')})...")
                fly_api_request("POST", f"/apps/{app}/machines/{idle_id}/start")
                started_idle_id = idle_id

            peer_http = PeerHTTPClient(idle_ip, idle_port, default_timeout=10.0)
            t_wait = time.monotonic()
            idle_ready = False
            while time.monotonic() - t_wait < 25.0:
                try:
                    st_code, h_body = peer_http.request("GET", "/health", timeout=1.5)
                    if st_code == 200 and json.loads(h_body.decode("utf-8")).get("ready"):
                        idle_ready = True
                        break
                except Exception:
                    pass
                time.sleep(0.05)

            if not idle_ready:
                raise RuntimeError(f"Idle responder {idle_id} did not become ready within 25s")

            st_code, resp_body = peer_http.request(
                "POST",
                "/sleep_handoff",
                body=json.dumps(idle_state).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                timeout=10.0,
            )
            if st_code != 200:
                raise RuntimeError(f"Idle /sleep_handoff failed ({st_code}): {resp_body.decode('utf-8', errors='replace')}")

            log(
                f"[idle] Handed off to idle responder {idle_id} in {(time.monotonic() - t_wait)*1000:.0f} ms! "
                f"Stopping {self.region} game server..."
            )
            self.shutting_down = True
            if self.proc and self.proc.poll() is None:
                self.proc.kill()
            try:
                fly_api_request("POST", f"/apps/{app}/machines/{my_id}/stop", timeout=5.0)
            except Exception as e:
                log(f"[idle] Self-stop API note: {e}")
            os._exit(0)
        except Exception as e:
            log(f"[idle] Sleep handoff failed ({e}); staying live on {self.region}")
            if os.path.exists(db_snap):
                try:
                    os.remove(db_snap)
                except OSError:
                    pass
            if started_idle_id:
                try:
                    app = os.environ.get("FLY_APP_NAME", "").strip()
                    fly_api_request("POST", f"/apps/{app}/machines/{started_idle_id}/stop", timeout=5.0)
                except Exception:
                    pass
            return False, str(e)
        finally:
            if peer_http is not None:
                peer_http.close()
            self.migrating.release()

    def _get_cached_target_machine(self, target_region: str, my_id: str, max_age_s: float = 600.0) -> dict | None:
        with self._machines_cache_lock:
            if not self._machines_cache or (time.monotonic() - self._machines_cache_ts) > max_age_s:
                return None
            for m in self._machines_cache:
                if m.get("region") == target_region and m.get("id") != my_id:
                    return dict(m)
        return None

    def discover_available_regions(self) -> str:
        forced = os.environ.get("JKA_MIGRATE_REGIONS", "").strip()
        if forced:
            return forced
        regions = set()
        try:
            for m in self._refresh_machines_cache():
                reg = (m.get("region") or "").strip().lower()
                if reg:
                    regions.add(reg)
        except Exception as e:
            log(f"Warning: could not discover Fly regions: {e}")
        if self.region and self.region != "local":
            regions.add(self.region.lower())
        return " ".join(sorted(regions))

    def refresh_available_regions(self) -> None:
        regions = self.discover_available_regions()
        if regions and regions != getattr(self, "_last_regions_str", ""):
            self._last_regions_str = regions
            self.send_cmd(f'set sv_migrateRegions "{regions}"')
            log(f"Updated sv_migrateRegions -> '{regions}'")

    def resolve_udp_ip(self) -> str:
        forced = os.environ.get("JKA_NET_IP", "").strip()
        if forced:
            return forced
        try:
            ip = socket.gethostbyname("fly-global-services")
            log(f"Resolved fly-global-services -> {ip}")
            return ip
        except OSError:
            return "0.0.0.0"

    def hostname_for_region(self) -> str:
        tag = REGION_LABELS.get(self.region, f"^3{self.region.upper()}")
        return f"{self.server_name} ^7[{tag}^7] ^1| ^7jactf.com"

    @staticmethod
    def _cfg_escape(val: str) -> str:
        return val.replace("\\", "\\\\").replace('"', "").replace("\r", "").replace("\n", "")

    def _write_secrets_cfg(self, standby: bool = False) -> None:
        """Write externalized passwords/tokens to a 0600 runtime-only cfg (never in Docker image, argv, or logs)."""
        base_dir = os.path.join(self.homepath, "base")
        os.makedirs(base_dir, exist_ok=True)
        path = os.path.join(base_dir, "secrets.cfg")
        lines = [
            "// Runtime-only externalized secrets (generated from Fly secrets by migrate_daemon.py)",
            f'set rconpassword "{self._cfg_escape(self.rcon_password)}"',
        ]
        if self.private_password:
            lines.append(f'set sv_privatepassword "{self._cfg_escape(self.private_password)}"')
        if self.join_password:
            lines.append(f'set g_password "{self._cfg_escape(self.join_password)}"')
        else:
            lines.append('set g_password ""')
        if self.webhook_id:
            lines.append(f'set g_webhookId "{self._cfg_escape(self.webhook_id)}"')
        if self.webhook_token:
            lines.append(f'set g_webhookToken "{self._cfg_escape(self.webhook_token)}"')
        if self.wt_enabled and self.wt_reset_key:
            lines.append(f'set net_wtResetKey "{self._cfg_escape(self.wt_reset_key)}"')
        if self.wt_enabled and not standby:
            # Cold boot: unlatch net_wtResetKey + net_wtEnable=1 via net_restart AFTER secrets.cfg runs.
            # Standby boots keep net_wtEnable=0 until /import (after /prepare installs source's WT cert).
            lines.append("set net_wtEnable 1")
            lines.append("net_restart")

        data = ("\n".join(lines) + "\n").encode("utf-8")
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.fchmod(fd, 0o600)
            os.write(fd, data)
        finally:
            os.close(fd)

    def start_engine(self, standby: bool, sync_volume_db: bool = True) -> None:
        self.standby = standby
        now = time.monotonic()
        if standby:
            self.standby_last_activity_ts = now
        else:
            self.live_since_ts = now
        os.makedirs(os.path.join(self.homepath, "base"), exist_ok=True)
        if self.wt_enabled:
            os.makedirs(self.wt_dir, exist_ok=True)
        self._write_secrets_cfg(standby=standby)
        net_ip = self.resolve_udp_ip()
        self._udp_ip = net_ip
        regions_str = self.discover_available_regions()
        self._last_regions_str = regions_str

        cmd = [
            self.engine_bin,
            "+set", "dedicated", "2",
            "+set", "net_ip", net_ip,
            "+set", "net_port", str(self.udp_port),
            "+set", "net_wtEnable", "0",
            "+set", "fs_basepath", self.basepath,
            "+set", "fs_homepath", self.homepath,
            "+set", "sv_migrateRegion", self.region,
            "+set", "sv_migrateRegions", regions_str,
            "+set", "sv_migrateStandby", "1" if standby else "0",
        ]
        if self.wt_enabled:
            if self.wt_cert_override and self.wt_key_override:
                cmd += [
                    "+set", "net_wtCert", self.wt_cert_override,
                    "+set", "net_wtKey", self.wt_key_override,
                ]
            else:
                cmd += [
                    "+set", "net_wtDevCert", self.wt_cert_path,
                    "+set", "net_wtDevKey", self.wt_key_path,
                    "+set", "net_wtDevHashFile", self.wt_hash_path,
                ]
            if self.wt_public_ip:
                cmd += ["+set", "net_wtSanIps", self.wt_public_ip]
            if self.wt_san_dns:
                cmd += ["+set", "net_wtSanDns", self.wt_san_dns]
            if self.wt_allow_origins:
                cmd += ["+set", "net_wtAllowOrigins", self.wt_allow_origins]
            if self.wt_max_sessions > 0:
                cmd += ["+set", "net_wtMaxSessions", str(self.wt_max_sessions)]
            if self.wt_max_mtu > 0:
                cmd += ["+set", "net_wtMaxMtu", str(self.wt_max_mtu)]

        cmd += [
            "+exec", "server.cfg",
            "+exec", "secrets.cfg",
            "+set", "sv_hostname", self.hostname_for_region(),
            "+sets", "sv_location", self.region,
        ]
        if not standby:
            if sync_volume_db:
                self._sync_volume_db_to_engine()
            cmd += ["+map", self.default_map]

        log(f"Starting OpenJK (standby={standby}): {' '.join(cmd)}")
        r_fd, w_fd = os.pipe()
        child_env = os.environ.copy()
        child_env["JKA_IPC_FD"] = str(w_fd)
        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
            bufsize=1,
            cwd=self.basepath,
            env=child_env,
            pass_fds=(w_fd,),
        )
        os.close(w_fd)
        ipc_reader = os.fdopen(r_fd, "r", encoding="utf-8", errors="replace", buffering=1)
        self.proc = proc
        self._ipc_reader = ipc_reader
        threading.Thread(target=self._read_ipc, args=(ipc_reader,), daemon=True).start()
        threading.Thread(target=self._read_stdout, args=(proc,), daemon=True).start()
        if not standby:
            threading.Thread(target=self.seed_initial_files_to_r2, daemon=True).start()
            threading.Thread(target=self._watch_cold_boot_map_ready, name="map-ready-watch", daemon=True).start()

    def send_cmd(self, command: str) -> None:
        with self.stdin_lock:
            if self.proc and self.proc.stdin and self.proc.poll() is None:
                self.proc.stdin.write(command.rstrip("\n") + "\n")
                self.proc.stdin.flush()

    def _read_ipc(self, ipc_reader=None) -> None:
        """Read authenticated engine control messages strictly from the private OS pipe FD."""
        reader = ipc_reader or self._ipc_reader
        try:
            for raw_line in reader:
                line = raw_line.rstrip("\r\n")
                if not line:
                    continue
                if line == "ENGINE_READY":
                    self.engine_ready.set()
                elif line.startswith("MIGRATE_PREPARE_OK"):
                    self.prepare_queue.put(("ok", line))
                elif line.startswith("MIGRATE_PREPARE_ERR"):
                    self.prepare_queue.put(("err", line))
                elif line.startswith("MIGRATE_EXPORT_OK"):
                    self.export_queue.put(("ok", line))
                elif line.startswith("MIGRATE_EXPORT_ERR"):
                    self.export_queue.put(("err", line))
                elif line.startswith("MIGRATE_IMPORT_OK"):
                    self.standby = False
                    self.live_since_ts = time.monotonic()
                    self.map_ready.set()
                    self.last_player_activity_ts = time.monotonic()
                    m_cl = re.search(r"\bclients=(\d+)\b", line)
                    if m_cl and int(m_cl.group(1)) > 0:
                        self.ever_had_player = True
                    self.import_queue.put(("ok", line))
                elif line.startswith("MIGRATE_IMPORT_ERR"):
                    self.import_queue.put(("err", line))
                elif line.startswith("MIGRATE_DB_BACKUP_OK"):
                    self.db_backup_queue.put(("ok", line))
                elif line.startswith("MIGRATE_DB_BACKUP_ERR"):
                    self.db_backup_queue.put(("err", line))
                elif line.startswith("SV_DEMO_CLOSED "):
                    rel = line[len("SV_DEMO_CLOSED "):].strip()
                    threading.Thread(target=self._enqueue_closed_demo, args=(rel,), daemon=True).start()
                elif line.startswith("MIGRATE_REQUEST "):
                    rest = line[len("MIGRATE_REQUEST "):].strip()
                    meta = {}
                    tokens = rest.split()
                    for tok in tokens:
                        if "=" in tok:
                            k, v = tok.split("=", 1)
                            meta[k] = v
                    if "target" not in meta and tokens:
                        meta["target"] = tokens[0]
                    threading.Thread(target=self.handle_migrate_request, args=(meta,), daemon=True).start()
        finally:
            try:
                reader.close()
            except OSError:
                pass

    @staticmethod
    def _check_sqlite_ok(path: str) -> bool:
        if not path or not os.path.isfile(path) or os.path.getsize(path) <= 0:
            return False
        conn = None
        try:
            conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True, timeout=2.0)
            row = conn.execute("PRAGMA quick_check").fetchone()
            return bool(row and str(row[0]).lower() == "ok")
        except Exception:
            return False
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass

    def _failover_to_idle_on_crash(self) -> None:
        """Best-effort wake the idle responder before exiting on a crash loop so the server isn't dark."""
        app = os.environ.get("FLY_APP_NAME", "").strip()
        if not app:
            return
        try:
            idle_m = find_idle_machine()
            if not idle_m:
                log("[crash] No idle responder machine found for crash-loop failover")
                return
            idle_id = idle_m["id"]
            if idle_m.get("state") not in ("started", "starting"):
                log(f"[crash] Starting idle responder {idle_id} ({idle_m.get('region')}) for crash-loop failover...")
                fly_api_request("POST", f"/apps/{app}/machines/{idle_id}/start", timeout=8.0)
            idle_ip = idle_m.get("private_ip")
            idle_port = int(idle_m.get("control_port", CONTROL_PORT))
            if idle_ip:
                peer_http = PeerHTTPClient(idle_ip, idle_port, default_timeout=3.0)
                try:
                    t0 = time.monotonic()
                    while time.monotonic() - t0 < 15.0:
                        try:
                            st_code, body = peer_http.request("GET", "/health", timeout=1.5)
                            if st_code == 200 and json.loads(body.decode("utf-8")).get("ready"):
                                log(f"[crash] Idle responder {idle_id} is ready; safe to exit")
                                return
                        except Exception:
                            pass
                        time.sleep(0.2)
                finally:
                    peer_http.close()
        except Exception as e:
            log(f"[crash] Idle failover note: {e}")

    def _handle_unexpected_engine_exit(self, proc, rc: int | None) -> None:
        with self._crash_lock:
            if self.shutting_down or proc is not self.proc:
                return
            if self.standby or self.migrating.locked():
                log(f"[crash] openjkded exited during standby/migration (code={rc}); exiting daemon")
                os._exit(rc if isinstance(rc, int) and rc > 0 else 1)

            now = time.monotonic()
            self._crash_timestamps = [t for t in self._crash_timestamps if (now - t) <= CRASH_WINDOW_S]
            self._crash_timestamps.append(now)
            n_recent = len(self._crash_timestamps)
            log(f"[crash] openjkded exited unexpectedly (code={rc}, crash #{n_recent} in {int(CRASH_WINDOW_S)}s)")

            # Flush crash log and stash/upload any closed/orphaned demos to reclaim /data space
            self.append_console_log(f"daemon:{self.region}", f"openjkded crashed unexpectedly (code={rc})")
            self.rotate_console_log(reason="crash", enqueue_r2=True)
            if self.has_volume:
                stashed_cnt, stashed_bytes = self._stash_local_demos_to_pending(
                    enqueue_r2=True, reason="crash-recover"
                )
                if stashed_cnt:
                    log(
                        f"[crash] Stashed {stashed_cnt} demo(s) ({stashed_bytes}B) to pending R2 queue "
                        f"and enforced volume headroom"
                    )

            # Preserve engine's working enhanced.db if it saved cleanly before exit (e.g. ShutdownGame)
            engine_db_valid = self._check_sqlite_ok(self.engine_db_path)
            if engine_db_valid:
                try:
                    os.makedirs(self.db_tmp_dir, exist_ok=True)
                    crash_snap = os.path.join(self.db_tmp_dir, f"crash_db_{int(time.time() * 1000)}.sqlite")
                    shutil.copyfile(self.engine_db_path, crash_snap)
                    if self.r2.enabled:
                        self._db_dirty_vs_r2 = True
                        self.r2_queue.put(("db_compact", DB_R2_BASE_KEY, crash_snap, "crash-recover"))
                    else:
                        self._persist_local_db_file(crash_snap, move=True)
                    log(f"[crash] Preserved valid working DB from {self.engine_db_path} for R2/volume sync")
                except Exception as e:
                    log(f"[crash] Warning preserving working DB: {e}")

            if n_recent > CRASH_MAX_RESTARTS_WINDOW:
                log(
                    f"[crash] Crash loop detected ({n_recent} exits in {int(CRASH_WINDOW_S)}s); "
                    f"attempting failover to idle responder before exiting"
                )
                self._failover_to_idle_on_crash()
                os._exit(rc if isinstance(rc, int) and rc > 0 else 1)

            delay_s = min(2.0 * n_recent, 10.0)
            log(f"[crash] Restarting openjkded in-place in {delay_s:.1f}s (sync_volume_db={not engine_db_valid})...")
            time.sleep(delay_s)
            if self.shutting_down:
                return
            self.engine_ready.clear()
            self.map_ready.clear()
            self.seen_server_init = False
            try:
                self.start_engine(standby=False, sync_volume_db=(not engine_db_valid))
            except Exception as e:
                log(f"[crash] Failed to restart openjkded ({e}); failing over to idle responder")
                self._failover_to_idle_on_crash()
                os._exit(1)

    def _read_stdout(self, proc=None) -> None:
        p = proc or self.proc
        assert p and p.stdout
        for raw_line in p.stdout:
            line = raw_line.rstrip("\r\n")
            print(f"[jka:{self.region}] {self._redact_console_line(line)}", flush=True)

            if line == "------ Server Initialization ------":
                if self.seen_server_init and not self.standby and not self.migrating.locked():
                    self.rotate_console_log(reason="map-change", enqueue_r2=True)
                    self._schedule_match_end_compact(reason="map-change", delay_s=2.0)
                self.seen_server_init = True
            elif line.startswith("Exit: "):
                if self.seen_server_init and not self.standby and not self.migrating.locked():
                    self._schedule_match_end_compact(reason="match-end", delay_s=4.0)
            elif "Embedded WebTransport active on " in line and "cert_sha256=" in line:
                part = line.split("cert_sha256=", 1)[1].split(")", 1)[0].strip().split()[0]
                if part:
                    self.wt_cert_sha256 = part
                threading.Thread(target=self.sync_wt_cert_to_r2, kwargs={"reason": "wt-init", "force": False}, daemon=True).start()
            elif "[WT-DED] Rotated self-signed ECDSA cert" in line and "SHA-256=" in line:
                part = line.split("SHA-256=", 1)[1].strip().split()[0]
                if part:
                    self.wt_cert_sha256 = part
                threading.Thread(target=self.sync_wt_cert_to_r2, kwargs={"reason": "wt-rotate", "force": True}, daemon=True).start()
            elif line.startswith("ClientConnect:") or line.startswith("ClientBegin:"):
                m_nm = re.search(r"\(([^)]+)\)", line)
                cname = self._strip_jka_colors(m_nm.group(1)).lower() if m_nm else ""
                if cname not in IDLE_IGNORE_NAMES:
                    self.last_player_activity_ts = time.monotonic()
                    self.ever_had_player = True
            elif line.startswith("ClientDisconnect:"):
                self.last_player_activity_ts = time.monotonic()
            elif line.startswith("Rcon from ") and "): " in line:
                rcmd = line.split("): ", 1)[1].strip().lower()
                if rcmd == "syncmaps" or rcmd.startswith("syncmaps "):
                    if not self.standby and not self.migrating.locked():
                        reload_now = "reload" in rcmd.split()[1:]
                        threading.Thread(
                            target=self._handle_rcon_syncmaps,
                            kwargs={"reload_now": reload_now},
                            name="rcon-syncmaps",
                            daemon=True,
                        ).start()
                elif (
                    rcmd.startswith("map ")
                    or rcmd.startswith("devmap ")
                    or rcmd.startswith("map_restart")
                    or rcmd.startswith("vstr ")
                ):
                    if self.seen_server_init and not self.standby and not self.migrating.locked():
                        self.rotate_console_log(reason="map-change", enqueue_r2=True)

            self.append_console_log(f"jka:{self.region}", line)

        try:
            rc = p.wait(timeout=5.0)
        except subprocess.TimeoutExpired:
            rc = p.poll()
        log(f"openjkded exited with code {rc}")
        if not self.shutting_down:
            threading.Thread(
                target=self._handle_unexpected_engine_exit,
                args=(p, rc),
                name="crash-recover",
                daemon=True,
            ).start()

    def handle_prepare(self, payload: dict) -> tuple[bool, str]:
        self.standby_last_activity_ts = time.monotonic()
        t_enter = time.monotonic()
        if not self.engine_ready.wait(timeout=20.0):
            return False, "engine not ready"
        t_pw0 = time.monotonic()
        if not self._db_staged_by_peer:
            self.db_prefetch_done.wait(timeout=4.0)
        t_pw_ms = (time.monotonic() - t_pw0) * 1000

        # Install synced enhanced.db and NewMod crypto keys BEFORE migrate_prepare runs SV_SpawnServer
        db_gz_b64 = payload.get("enhanced_db_gz", "")
        db_b64 = payload.get("enhanced_db", "")
        if db_gz_b64 or db_b64:
            db_path = self.db_path
            raw_db = gzip.decompress(base64.b64decode(db_gz_b64)) if db_gz_b64 else base64.b64decode(db_b64)
            tmp_db = db_path + ".prep.tmp"
            os.makedirs(os.path.dirname(db_path), exist_ok=True)
            with open(tmp_db, "wb") as f:
                f.write(raw_db)
            with self.db_hash_lock:
                os.replace(tmp_db, db_path)
                self._db_hash_cache = None
                self._staged_db_sha256 = hashlib.sha256(raw_db).hexdigest()
            log(f"Installed pre-synced enhanced.db ({len(raw_db)} bytes, gzip={bool(db_gz_b64)})")

        # Adopt source's cached R2 base hashes so target continues emitting tiny R2 deltas without re-fetching R2
        peer_r2_base_sha = (payload.get("r2_base_sha256") or "").strip().lower()
        if peer_r2_base_sha:
            peer_r2_last_sha = (payload.get("r2_last_db_sha256") or "").strip().lower()
            peer_r2_has_delta = bool(payload.get("r2_has_delta", False))
            peer_r2_hashes_b64 = payload.get("r2_base_block_hashes_b64") or ""
            peer_r2_hashes = base64.b64decode(peer_r2_hashes_b64) if peer_r2_hashes_b64 else b""
            with self.db_hash_lock:
                self._r2_base_sha256 = peer_r2_base_sha
                if peer_r2_hashes and (len(peer_r2_hashes) % 8 == 0):
                    self._r2_base_block_hashes = peer_r2_hashes
                if peer_r2_last_sha:
                    self._last_r2_db_sha256 = peer_r2_last_sha
                self._r2_has_delta = peer_r2_has_delta
                if peer_r2_has_delta and self._r2_delta_since <= 0.0:
                    self._r2_delta_since = time.monotonic()
                self.r2_seeded_keys.add(DB_R2_BASE_KEY)
                cur_local_sha = self._staged_db_sha256
                if not cur_local_sha and self._db_hash_cache:
                    cur_local_sha = self._db_hash_cache[2]
                if cur_local_sha and self._last_r2_db_sha256:
                    self._db_dirty_vs_r2 = (cur_local_sha != self._last_r2_db_sha256)
            self._save_cached_r2_base_meta()

        for field, dest in (
            ("public_key_bin", os.path.join(self.basepath, "public_key.bin")),
            ("secret_key_bin", os.path.join(self.basepath, "secret_key.bin")),
            ("pepper_bin", os.path.join(self.homepath, "base", "pepper.bin")),
            ("wt_cert_pem", self.wt_cert_path),
            ("wt_key_pem", self.wt_key_path),
        ):
            b64 = payload.get(field, "")
            if b64:
                os.makedirs(os.path.dirname(dest), exist_ok=True)
                with open(dest, "wb") as f:
                    f.write(base64.b64decode(b64))
                if dest.endswith("key.pem"):
                    os.chmod(dest, 0o600)

        # Copy synced /data/enhanced.db -> basepath/enhanced.db BEFORE migrate_prepare runs SV_SpawnServer -> DB::Load()
        self._sync_volume_db_to_engine()

        # Ensure custom R2 .pk3s are synced & symlinked BEFORE migrate_prepare runs SV_SpawnServer -> FS_Restart()
        if self.maps_r2.enabled:
            if not self.maps_sync_done.is_set():
                self.maps_sync_done.wait(timeout=25.0)
            elif self._maps_last_sync_mono <= 0.0 or (time.monotonic() - self._maps_last_sync_mono) > 15.0:
                self.sync_maps_from_r2(reason="prepare", timeout=15.0)

        while not self.prepare_queue.empty():
            self.prepare_queue.get_nowait()

        mapname = payload.get("map", self.default_map)
        gametype = payload.get("gametype", "8")
        maxclients = payload.get("maxclients", "32")
        server_id = payload.get("serverId", "0")
        restarted_id = payload.get("restartedServerId", server_id)
        checksum_feed = payload.get("checksumFeed", "0")
        sv_time = payload.get("svTime", "0")
        snap_bit = payload.get("snapFlagServerBit", "0")
        pure = payload.get("pure", "0")
        fps = payload.get("fps", "30")
        cheats = payload.get("cheats", "0")

        t_eng0 = time.monotonic()
        self.send_cmd(f'set sv_hostname "{self.hostname_for_region()}"')
        self.send_cmd(f'sets sv_location "{self.region}"')
        self.send_cmd(
            f'migrate_prepare "{mapname}" {gametype} {maxclients} {server_id} '
            f'{restarted_id} {checksum_feed} {sv_time} {snap_bit} {pure} {fps} {cheats}'
        )

        try:
            status, detail = self.prepare_queue.get(timeout=55.0)
        except queue.Empty:
            return False, "timeout waiting for MIGRATE_PREPARE_OK"
        log(f"[PROFILE] target /prepare: prefetch_wait={t_pw_ms:.0f}ms engine_prepare={(time.monotonic()-t_eng0)*1000:.0f}ms total={(time.monotonic()-t_enter)*1000:.0f}ms")

        if status != "ok":
            return False, detail
        return True, detail

    def handle_stage_demo(self, relpath: str, offset: int, data: bytes) -> tuple[bool, str]:
        self.standby_last_activity_ts = time.monotonic()
        norm = sanitize_archive_relpath(relpath)
        if not norm:
            return False, f"invalid archive relpath: {relpath}"
        dest = os.path.join(self.pending_dir, ".staging", norm)
        os.makedirs(os.path.dirname(dest), exist_ok=True)
        mode = "wb" if offset == 0 or not os.path.exists(dest) else "r+b"
        with open(dest, mode) as f:
            if offset > 0:
                f.seek(offset)
            f.write(data)
        return True, f"staged {norm} +{len(data)}B @ {offset}"

    def handle_import(self, payload: dict) -> tuple[bool, str]:
        self.standby_last_activity_ts = time.monotonic()
        t_enter = time.monotonic()
        if not self.engine_ready.wait(timeout=20.0):
            return False, "engine not ready"

        engine_b64 = payload.get("engine_bin", "")
        game_b64 = payload.get("game_bin", "")
        session_b64 = payload.get("session_dat", "")

        engine_path = os.path.join(self.homepath, "migrate_engine.bin")
        base_dir = os.path.join(self.homepath, "base")
        os.makedirs(base_dir, exist_ok=True)
        game_filename = "migrate_game.bin"

        with open(engine_path, "wb") as f:
            f.write(base64.b64decode(engine_b64))
        if game_b64:
            with open(os.path.join(base_dir, game_filename), "wb") as f:
                f.write(base64.b64decode(game_b64))
        if session_b64:
            with open(os.path.join(base_dir, "session.dat"), "wb") as f:
                f.write(base64.b64decode(session_b64))

        while not self.import_queue.empty():
            self.import_queue.get_nowait()

        # Unblock single-socket UDP + embedded WebTransport in a SINGLE frame (zero extra frame delay!).
        # net_restart runs synchronously in Cbuf_Execute BEFORE migrate_import so wt_handle is live
        # (using source's synced cert + shared net_wtResetKey) when migrate_import calls NET_WTImportResetDCIDs().
        import_cmds = []
        if self.wt_enabled:
            import_cmds.append("set net_wtEnable 1")
            import_cmds.append("net_restart")
        import_cmds.append(f'set sv_hostname "{self._cfg_escape(self.hostname_for_region())}"')
        import_cmds.append(f'sets sv_location "{self._cfg_escape(self.region)}"')
        import_cmds.append(f'migrate_import "{engine_path}" "{game_filename}"')
        t_imp0 = time.monotonic()
        self.send_cmd("; ".join(import_cmds))

        try:
            status, detail = self.import_queue.get(timeout=20.0)
        except queue.Empty:
            return False, "timeout waiting for MIGRATE_IMPORT_OK"
        t_imp_ms = (time.monotonic() - t_imp0) * 1000

        if status != "ok":
            return False, detail

        # Finalize handed-off demos & console logs locally (~1ms) BEFORE returning 200 so
        # source can stop immediately while we upload them to R2 asynchronously.
        def _finalize_tails(tails_map: dict, kind: str, sanitizer) -> int:
            count = 0
            for rel, info in tails_map.items():
                norm = sanitizer(rel)
                if not norm:
                    continue
                offset = int(info.get("offset", 0))
                tail_bytes = base64.b64decode(info.get("tail", "")) if info.get("tail") else b""
                staged = os.path.join(self.pending_dir, ".staging", norm)
                dest = os.path.join(self.pending_dir, norm)
                os.makedirs(os.path.dirname(dest), exist_ok=True)
                if offset > 0 and os.path.exists(staged):
                    shutil.move(staged, dest)
                    self._prune_empty_dirs(os.path.dirname(staged), os.path.join(self.pending_dir, ".staging"))
                    with open(dest, "r+b") as f:
                        f.seek(offset)
                        f.write(tail_bytes)
                        f.truncate(offset + len(tail_bytes))
                else:
                    if os.path.exists(staged):
                        try:
                            os.remove(staged)
                        except OSError:
                            pass
                    with open(dest, "wb") as f:
                        f.write(tail_bytes)
                count += 1
                if self.r2.enabled:
                    self._enqueue_pending_upload(kind, norm, dest, "migrated")
            return count

        handed_demos = _finalize_tails(payload.get("demo_tails") or {}, "demo", sanitize_demo_relpath)
        handed_logs = _finalize_tails(payload.get("log_tails") or {}, "log", sanitize_log_relpath)
        if handed_demos or handed_logs:
            log(f"Accepted {handed_demos} handed-off demo(s) + {handed_logs} log(s) for async R2 upload")
        log(f"[PROFILE] target /import: write+decode={(t_imp0-t_enter)*1000:.0f}ms engine_import={t_imp_ms:.0f}ms total={(time.monotonic()-t_enter)*1000:.0f}ms")

        self.append_console_log(
            f"daemon:{self.region}",
            f"Live migration received from {payload.get('from_region', '?')} ({detail})",
        )

        # Refresh available regions asynchronously so newly cloned Fly regions are immediately votable
        threading.Thread(target=self.refresh_available_regions, daemon=True).start()

        # Schedule async R2 DB backup + compaction, and drain any locally-stashed demos from prior runs on this volume
        if self.r2.enabled:
            threading.Timer(
                3.0,
                self.enqueue_db_backup_to_r2,
                kwargs={"reason": "post-migrate", "compact": True},
            ).start()
            threading.Timer(5.0, self._recover_pending_r2_uploads).start()

        return True, detail

    def _collect_local_demos(self) -> dict[str, str]:
        """Return {relpath: full_os_path} for all .dm_26 files in demos/ and pending_dir."""
        found: dict[str, str] = {}
        for root_base in (os.path.join(self.homepath, "base"), self.pending_dir):
            demos_root = os.path.join(root_base, "demos")
            if not os.path.isdir(demos_root):
                continue
            for dirpath, _, filenames in os.walk(demos_root):
                for fn in filenames:
                    if ".dm_" not in fn:
                        continue
                    full = os.path.join(dirpath, fn)
                    rel = os.path.relpath(full, root_base).replace("\\", "/")
                    norm = sanitize_demo_relpath(rel)
                    if norm and os.path.isfile(full):
                        found[norm] = full
        return found

    def _collect_local_logs(self) -> dict[str, str]:
        """Return {relpath: full_os_path} for all active/pending console .log files."""
        with self.log_lock:
            if self.active_log_fp is not None:
                try:
                    self.active_log_fp.flush()
                except OSError:
                    pass
        found: dict[str, str] = {}
        for root_base in (self.homepath, self.pending_dir):
            logs_root = os.path.join(root_base, "logs")
            if not os.path.isdir(logs_root):
                continue
            for dirpath, _, filenames in os.walk(logs_root):
                for fn in filenames:
                    if not fn.endswith(".log"):
                        continue
                    full = os.path.join(dirpath, fn)
                    rel = os.path.relpath(full, root_base).replace("\\", "/")
                    norm = sanitize_log_relpath(rel)
                    if norm and os.path.isfile(full):
                        found[norm] = full
        return found

    def _sync_db_to_target(
        self,
        target_region: str,
        peer_http: PeerHTTPClient,
        db_snap: str,
        precomputed_src: tuple[int, str, bytes] | None = None,
    ) -> None:
        """Sync enhanced.db to target using R2 prefetch + 16 KB block delta over warm HTTP/1.1 keep-alive."""
        t0 = time.monotonic()
        if precomputed_src is not None:
            src_size, src_sha256, _ = precomputed_src
        else:
            src_size, src_sha256, _ = compute_file_block_hashes(db_snap, DB_BLOCK_SIZE)
        if src_sha256 and src_sha256 != self._last_r2_db_sha256:
            self._db_dirty_vs_r2 = True

        dst_info = {}
        try:
            st_code, body = peer_http.request("GET", "/db_hashes", timeout=15.0)
            if st_code == 200:
                dst_info = json.loads(body.decode("utf-8"))
        except Exception as e:
            log(f"Note: target /db_hashes unavailable ({e}); using full raw DB upload")

        dst_sha256 = dst_info.get("sha256", "")
        if dst_sha256 and dst_sha256 == src_sha256:
            log(f"Target {target_region} enhanced.db already matches ({src_size}B, 0B transferred in {(time.monotonic() - t0)*1000:.0f} ms)")
            return

        dst_size = int(dst_info.get("size", 0) or 0)
        dst_bsize = int(dst_info.get("block_size", 0) or 0)
        dst_hashes_b64 = dst_info.get("hashes_b64", "")
        if dst_size > 0 and dst_bsize == DB_BLOCK_SIZE and dst_hashes_b64:
            try:
                dst_hashes = base64.b64decode(dst_hashes_b64)
                gz_patch, n_changed, n_total = build_db_delta(db_snap, dst_hashes, DB_BLOCK_SIZE)
                if n_total > 0 and n_changed <= max(1, int(n_total * 0.65)):
                    st_code, _ = peer_http.request(
                        "POST",
                        "/stage_db",
                        body=gz_patch,
                        headers={
                            "Content-Type": "application/octet-stream",
                            "X-DB-Mode": "delta",
                            "X-DB-Sha256": src_sha256,
                        },
                        timeout=30.0,
                    )
                    if st_code == 200:
                        log(
                            f"Synced enhanced.db delta to {target_region}: {n_changed}/{n_total} blocks "
                            f"({len(gz_patch)}B gz in {(time.monotonic() - t0)*1000:.0f} ms)"
                        )
                        return
                    log(f"DB delta rejected (HTTP {st_code}); falling back to full binary upload")
                else:
                    log(f"DB delta too large ({n_changed}/{n_total} blocks changed); falling back to full binary upload")
            except Exception as e:
                log(f"DB delta sync error ({e}); falling back to full binary upload")

        # Full raw gzip binary fallback (compresslevel=1, no base64/JSON overhead)
        t_full = time.monotonic()
        with open(db_snap, "rb") as f:
            db_gz = gzip.compress(f.read(), compresslevel=1)
        st_code, body = peer_http.request(
            "POST",
            "/stage_db",
            body=db_gz,
            headers={
                "Content-Type": "application/octet-stream",
                "X-DB-Mode": "full",
                "X-DB-Sha256": src_sha256,
            },
            timeout=60.0,
        )
        if st_code != 200:
            raise RuntimeError(f"Target /stage_db failed ({st_code}): {body.decode('utf-8', errors='replace')}")
        log(
            f"Synced full enhanced.db to {target_region} ({src_size} -> {len(db_gz)}B gz "
            f"in {(time.monotonic() - t_full)*1000:.0f} ms)"
        )

    def handle_migrate_request(self, req_meta: dict) -> None:
        if not self.migrating.acquire(blocking=False):
            log("Migration already in progress, ignoring duplicate request")
            return
        started_target = None
        frozen = False
        peer_http: PeerHTTPClient | None = None
        db_prep_thread: threading.Thread | None = None
        stage_thread: threading.Thread | None = None
        stage_cancel = threading.Event()
        target_region = req_meta.get("target", "")
        db_snap = os.path.join(self.db_tmp_dir, "migrate_db_export.sqlite")
        try:
            if not target_region:
                raise RuntimeError("Missing target region in MIGRATE_REQUEST")
            app = os.environ.get("FLY_APP_NAME", "").strip()
            my_id = os.environ.get("FLY_MACHINE_ID", "").strip()
            log(f"Starting live migration: {self.region} -> {target_region} (meta={req_meta})")

            # 1. Locate target machine in target_region (cached from startup/refresh; live fallback on miss)
            t_req0 = time.monotonic()
            target_m = self._get_cached_target_machine(target_region, my_id)
            from_cache = target_m is not None
            if target_m is None:
                machines = self._refresh_machines_cache()
                for m in machines:
                    if m.get("region") == target_region and m.get("id") != my_id:
                        target_m = m
                        break
            t_list_ms = (time.monotonic() - t_req0) * 1000
            if not target_m:
                raise RuntimeError(f"No Fly Machine found in region '{target_region}'")

            target_id = target_m["id"]
            target_ip = target_m["private_ip"]
            target_port = int(target_m.get("control_port", CONTROL_PORT))
            log(
                f"Found target machine {target_id} ({target_region}) at 6PN [{target_ip}]:{target_port} "
                f"(state={target_m.get('state')}, cache={from_cache}, list_api={t_list_ms:.0f}ms)"
            )

            # 2. Launch incremental DB snapshot + block-hashing IN PARALLEL with Fly VM boot & /health wait!
            self.broadcast_status(f"^3[Migrate] Booting ^2{target_region}^3 and syncing state...")
            db_prep_res: dict = {"ok": False, "detail": "", "bk_ms": 0.0, "hash_ms": 0.0, "src_info": None}

            def _prep_source_db() -> None:
                t_b0 = time.monotonic()
                ok, detail, _ = self.backup_db(db_snap)
                db_prep_res["ok"] = ok
                db_prep_res["detail"] = detail
                db_prep_res["bk_ms"] = (time.monotonic() - t_b0) * 1000
                if ok and os.path.exists(db_snap):
                    t_h0 = time.monotonic()
                    try:
                        db_prep_res["src_info"] = compute_file_block_hashes(db_snap, DB_BLOCK_SIZE)
                    except Exception as exc:
                        log(f"Warning pre-hashing DB snapshot: {exc}")
                    db_prep_res["hash_ms"] = (time.monotonic() - t_h0) * 1000

            db_prep_thread = threading.Thread(target=_prep_source_db, name="migrate-db-prep", daemon=True)
            db_prep_thread.start()

            t_start = time.monotonic()
            t_start_api_ms = 0.0
            if from_cache or target_m.get("state") != "started":
                log(f"Starting target machine {target_id}...")
                try:
                    fly_api_request("POST", f"/apps/{app}/machines/{target_id}/start")
                    t_start_api_ms = (time.monotonic() - t_start) * 1000
                    started_target = target_id
                except urllib.error.HTTPError as he:
                    if from_cache:
                        log(f"Cached /start for {target_id} returned HTTP {he.code}; refreshing machine list...")
                        machines = self._refresh_machines_cache()
                        refreshed = None
                        for m in machines:
                            if m.get("region") == target_region and m.get("id") != my_id:
                                refreshed = m
                                break
                        if not refreshed:
                            raise RuntimeError(f"No Fly Machine found in region '{target_region}' after refresh") from he
                        target_m = refreshed
                        target_id = target_m["id"]
                        target_ip = target_m["private_ip"]
                        target_port = int(target_m.get("control_port", CONTROL_PORT))
                        if target_m.get("state") not in ("started", "starting"):
                            fly_api_request("POST", f"/apps/{app}/machines/{target_id}/start")
                            started_target = target_id
                        t_start_api_ms = (time.monotonic() - t_start) * 1000
                    else:
                        raise

            # 3. Poll target /health at 50ms intervals over persistent HTTP/1.1 keep-alive connection
            peer_http = PeerHTTPClient(target_ip, target_port, default_timeout=15.0)
            ready = False
            while time.monotonic() - t_start < 60.0:
                try:
                    st_code, h_body = peer_http.request("GET", "/health", timeout=1.5)
                    if st_code == 200:
                        info = json.loads(h_body.decode("utf-8"))
                        if info.get("ready"):
                            ready = True
                            break
                except Exception:
                    pass
                time.sleep(0.05)

            if not ready:
                raise RuntimeError(f"Target {target_region} ({target_id}) did not become ready within 60s")
            t_health_ms = (time.monotonic() - t_start) * 1000
            log(f"Target {target_region} engine ready in {t_health_ms:.0f} ms")

            # Wait for background DB snapshot + hashing (normally already done during VM boot -> 0ms!)
            t_dbj0 = time.monotonic()
            db_prep_thread.join(timeout=20.0)
            t_dbj_ms = (time.monotonic() - t_dbj0) * 1000
            ok_db = db_prep_res["ok"]
            db_detail = db_prep_res["detail"]
            log(
                f"[PROFILE] source: fly_list={t_list_ms:.0f}ms (cache={from_cache}) "
                f"fly_start={t_start_api_ms:.0f}ms backup_db={db_prep_res['bk_ms']:.0f}ms "
                f"db_hash={db_prep_res['hash_ms']:.0f}ms db_join_wait={t_dbj_ms:.0f}ms "
                f"health_ready={t_health_ms:.0f}ms (ok={ok_db}, {db_detail})"
            )
            if not ok_db:
                log(f"Note: DB pre-sync skipped ({db_detail})")

            # 3.5a. Sync enhanced.db via fast block-delta over warm peer_http, and persist onto source's local volume
            if ok_db and os.path.exists(db_snap):
                self._sync_db_to_target(target_region, peer_http, db_snap, precomputed_src=db_prep_res["src_info"])
                self._persist_local_db_file(db_snap, move=True)

            # 3.5b. Overlap archive pre-staging concurrently with gzipped /prepare (0ms freeze!).
            # When a persistent /data volume is mounted, NEVER ship .dm_26 demos across 6PN:
            # closed demos are atomically stashed locally on /data/r2_pending (<1ms rename) and
            # uploaded to R2 next time this region boots. Only tiny console logs are handed off.
            staged_offsets: dict[str, int] = {}
            stage_stats = {"bytes": 0, "ms": 0.0}
            pre_files = {}
            if not self.has_volume:
                pre_files.update(self._collect_local_demos())
            pre_files.update(self._collect_local_logs())

            def _prestage_archives() -> None:
                if not pre_files:
                    return
                t_st0 = time.monotonic()
                stage_http = PeerHTTPClient(target_ip, target_port, default_timeout=15.0)
                total_staged = 0
                try:
                    for rel, full in pre_files.items():
                        if stage_cancel.is_set():
                            break
                        try:
                            sz = os.path.getsize(full)
                            if sz <= 0:
                                continue
                            with open(full, "rb") as f:
                                chunk = f.read(sz)
                            if stage_cancel.is_set():
                                break
                            st_code, _ = stage_http.request(
                                "POST",
                                "/stage_demo",
                                body=chunk,
                                headers={
                                    "Content-Type": "application/octet-stream",
                                    "X-Demo-Relpath": urllib.parse.quote(rel, safe="/"),
                                    "X-Demo-Offset": "0",
                                },
                                timeout=15.0,
                            )
                            if st_code == 200:
                                staged_offsets[rel] = len(chunk)
                                total_staged += len(chunk)
                        except Exception as e:
                            log(f"Warning pre-staging {rel}: {e}")
                finally:
                    stage_http.close()
                stage_stats["bytes"] = total_staged
                stage_stats["ms"] = (time.monotonic() - t_st0) * 1000

            if pre_files:
                stage_thread = threading.Thread(target=_prestage_archives, name="migrate-prestage", daemon=True)
                stage_thread.start()

            prep_payload = dict(req_meta)
            with self.db_hash_lock:
                if DB_R2_BASE_KEY in self.r2_seeded_keys and self._r2_base_sha256:
                    prep_payload["r2_base_sha256"] = self._r2_base_sha256
                    prep_payload["r2_last_db_sha256"] = self._last_r2_db_sha256
                    prep_payload["r2_has_delta"] = self._r2_has_delta
                    if self._r2_base_block_hashes:
                        prep_payload["r2_base_block_hashes_b64"] = base64.b64encode(
                            self._r2_base_block_hashes
                        ).decode("ascii")
            for field, src_path in (
                ("public_key_bin", os.path.join(self.basepath, "public_key.bin")),
                ("secret_key_bin", os.path.join(self.basepath, "secret_key.bin")),
                ("pepper_bin", os.path.join(self.homepath, "base", "pepper.bin")),
                ("wt_cert_pem", self.wt_cert_path),
                ("wt_key_pem", self.wt_key_path),
            ):
                if os.path.exists(src_path):
                    prep_payload[field] = base64.b64encode(open(src_path, "rb").read()).decode("ascii")

            if "map" in prep_payload:
                self.broadcast_status(f"^3[Migrate] Loading map on ^2{target_region}^3...")
                t_prep = time.monotonic()
                prep_raw = json.dumps(prep_payload).encode("utf-8")
                prep_gz = gzip.compress(prep_raw, compresslevel=1)
                st_code, prep_body = peer_http.request(
                    "POST",
                    "/prepare",
                    body=prep_gz,
                    headers={
                        "Content-Type": "application/json",
                        "Content-Encoding": "gzip",
                    },
                    timeout=60.0,
                )
                if st_code != 200:
                    raise RuntimeError(
                        f"Target /prepare failed ({st_code}): {prep_body.decode('utf-8', errors='replace')}"
                    )
                log(
                    f"Target {target_region} keys+map pre-warmed in {(time.monotonic() - t_prep)*1000:.0f} ms "
                    f"({len(prep_raw)}B -> {len(prep_gz)}B gz, source still live!)"
                )
            del prep_payload

            if stage_thread is not None:
                t_sj0 = time.monotonic()
                join_budget = 5.0 if self.has_volume else PRESTAGE_JOIN_TIMEOUT_S
                stage_thread.join(timeout=join_budget)
                if stage_thread.is_alive():
                    stage_cancel.set()
                    stage_thread.join(timeout=1.0)
                t_sj_ms = (time.monotonic() - t_sj0) * 1000
                log(
                    f"Pre-staged {len(staged_offsets)} archive file(s) ({stage_stats['bytes']} bytes, "
                    f"demos_local={self.has_volume}) in {stage_stats['ms']:.0f} ms "
                    f"(join_wait={t_sj_ms:.0f} ms, overlapped with /prepare!)"
                )

            # Notify players right before freeze so they know cutover is happening now
            self.broadcast_status(f"^2[Migrate] Switching to ^7{target_region}^2 now!")
            time.sleep(0.03)

            # 4. Export state on source (flushes/closes all active demos synchronously + freezes UDP)
            while not self.export_queue.empty():
                self.export_queue.get_nowait()

            engine_path = os.path.join(self.homepath, "migrate_engine.bin")
            game_filename = "migrate_game.bin"
            t_freeze = time.monotonic()
            # from here on a failure must unfreeze: an export that times out still freezes the engine when it finishes
            frozen = True
            self.send_cmd(f'migrate_export "{engine_path}" "{game_filename}"')
            try:
                status, detail = self.export_queue.get(timeout=10.0)
            except queue.Empty:
                raise RuntimeError("Timeout waiting for MIGRATE_EXPORT_OK")
            if status != "ok":
                raise RuntimeError(f"Export failed: {detail}")
            log(f"Source frozen & exported in {(time.monotonic() - t_freeze)*1000:.0f} ms: {detail}")

            # Finalize active console log segment right after export so zero lines are lost
            self.append_console_log(f"daemon:{self.region}", f"Live migration handover -> {target_region}")
            self.rotate_console_log(reason="migrate-freeze", enqueue_r2=False)

            # 5. Collect exported state + tiny console log tails (demos stay local on /data when has_volume=True!)
            base_dir = os.path.join(self.homepath, "base")
            with open(engine_path, "rb") as f:
                engine_bytes = f.read()
            game_path = os.path.join(base_dir, game_filename)
            game_bytes = open(game_path, "rb").read() if os.path.exists(game_path) else b""
            sess_path = os.path.join(base_dir, "session.dat")
            sess_bytes = open(sess_path, "rb").read() if os.path.exists(sess_path) else b""

            def _collect_tails(
                file_map: dict[str, str],
                min_size: int,
                max_total_bytes: int = 0,
            ) -> tuple[dict, int, int]:
                tails = {}
                tbytes = 0
                skipped = 0
                for rel, full in file_map.items():
                    try:
                        data = open(full, "rb").read()
                        if len(data) <= min_size:
                            continue
                        off = staged_offsets.get(rel, 0)
                        if off > len(data):
                            off = 0
                        tail = data[off:]
                        if max_total_bytes > 0 and (tbytes + len(tail)) > max_total_bytes:
                            skipped += 1
                            continue
                        tails[rel] = {
                            "offset": off,
                            "tail": base64.b64encode(tail).decode("ascii"),
                        }
                        tbytes += len(tail)
                    except Exception as e:
                        log(f"Warning reading tail {rel}: {e}")
                return tails, tbytes, skipped

            local_logs_final = self._collect_local_logs()
            log_tails, log_tail_bytes, _ = _collect_tails(local_logs_final, min_size=0)
            stashed_demos = 0
            stashed_demo_bytes = 0
            skipped_demo_tails = 0
            if self.has_volume:
                t_stash0 = time.monotonic()
                stashed_demos, stashed_demo_bytes = self._stash_local_demos_to_pending(
                    enqueue_r2=False, reason="migrate-stash"
                )
                t_stash_ms = (time.monotonic() - t_stash0) * 1000
                if stashed_demos:
                    log(
                        f"[volume] Stashed {stashed_demos} closed demo(s) ({stashed_demo_bytes}B) "
                        f"locally to {self.pending_dir} in {t_stash_ms:.1f} ms (0B over 6PN)"
                    )
                demo_tails: dict = {}
                demo_tail_bytes = 0
                handed_candidates = list(local_logs_final.values())
            else:
                local_demos_final = self._collect_local_demos()
                demo_tails, demo_tail_bytes, skipped_demo_tails = _collect_tails(
                    local_demos_final,
                    min_size=16,
                    max_total_bytes=IMPORT_MAX_DEMO_TAIL_BYTES,
                )
                if skipped_demo_tails:
                    log(
                        f"Warning: skipped {skipped_demo_tails} oversized demo tail(s) "
                        f"(>{IMPORT_MAX_DEMO_TAIL_BYTES}B cap) to keep /import freeze sub-second"
                    )
                handed_candidates = [
                    full for rel, full in local_demos_final.items() if rel in demo_tails
                ] + list(local_logs_final.values())

            total_tail_bytes = demo_tail_bytes + log_tail_bytes
            pending_root_abs = os.path.abspath(self.pending_dir)
            handed_pending_files = [
                full
                for full in handed_candidates
                if os.path.abspath(full).startswith(pending_root_abs + os.sep)
            ]

            payload = {
                "from_region": self.region,
                "engine_bin": base64.b64encode(engine_bytes).decode("ascii"),
                "game_bin": base64.b64encode(game_bytes).decode("ascii"),
                "session_dat": base64.b64encode(sess_bytes).decode("ascii"),
                "demo_tails": demo_tails,
                "log_tails": log_tails,
            }
            t_ser0 = time.monotonic()
            imp_raw = json.dumps(payload).encode("utf-8")
            imp_gz = gzip.compress(imp_raw, compresslevel=1)
            t_ser_ms = (time.monotonic() - t_ser0) * 1000

            t_post0 = time.monotonic()
            st_code, resp_bytes = peer_http.request(
                "POST",
                "/import",
                body=imp_gz,
                headers={
                    "Content-Type": "application/json",
                    "Content-Encoding": "gzip",
                },
                timeout=20.0,
            )
            t_post_ms = (time.monotonic() - t_post0) * 1000
            if st_code != 200:
                raise RuntimeError(
                    f"Target /import failed ({st_code}): {resp_bytes.decode('utf-8', errors='replace')}"
                )

            log(
                f"[PROFILE] source /import: serialize+gz={t_ser_ms:.0f}ms ({len(imp_raw)}B -> {len(imp_gz)}B gz) "
                f"post_rtt={t_post_ms:.0f}ms freeze_total={(time.monotonic() - t_freeze)*1000:.0f}ms"
            )
            log(
                f"Target {target_region} imported state (+{len(demo_tails)} handed demos, "
                f"{stashed_demos} local-volume demos, +{len(log_tails)} logs, {total_tail_bytes}B tail) "
                f"in {(time.monotonic() - t_freeze)*1000:.0f} ms! Stopping source..."
            )

            # 6. Kill frozen source openjkded immediately (no disconnect packets!), clean handed-off pending logs on /data, and stop
            self.shutting_down = True
            if self.proc and self.proc.poll() is None:
                self.proc.kill()
            for full in handed_pending_files:
                try:
                    if os.path.exists(full):
                        os.remove(full)
                        self._prune_empty_dirs(os.path.dirname(full), self.pending_dir)
                except OSError:
                    pass
            try:
                fly_api_request("POST", f"/apps/{app}/machines/{my_id}/stop", timeout=5.0)
            except Exception as e:
                log(f"Self-stop API note: {e}")
            os._exit(0)

        except Exception as e:
            log(f"MIGRATION FAILED: {e}")
            stage_cancel.set()
            if frozen:
                self.send_cmd("migrate_unfreeze")
            else:
                self.broadcast_status(f"^1[Migrate] Migration to ^7{target_region}^1 failed; staying on ^7{self.region}^1.")
            if db_prep_thread is not None and db_prep_thread.is_alive():
                db_prep_thread.join(timeout=3.0)
            if stage_thread is not None and stage_thread.is_alive():
                stage_thread.join(timeout=3.0)
            if os.path.exists(db_snap):
                try:
                    os.remove(db_snap)
                except OSError:
                    pass
            if self.r2.enabled:
                self._recover_pending_r2_uploads()
            if started_target:
                try:
                    app = os.environ.get("FLY_APP_NAME", "").strip()
                    fly_api_request("POST", f"/apps/{app}/machines/{started_target}/stop", timeout=5.0)
                except Exception:
                    pass
        finally:
            if peer_http is not None:
                peer_http.close()
            self.migrating.release()


class IPv6ThreadingHTTPServer(ThreadingHTTPServer):
    address_family = socket.AF_INET6


def make_handler(sup: OpenJKSupervisor):
    class ControlHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        disable_nagle_algorithm = True

        def log_message(self, fmt, *args):
            log(f"HTTP {self.address_string()} - {fmt % args}")

        def _send_reply(self, code: int, body: bytes | str = b"", content_type: str = "text/plain; charset=utf-8") -> None:
            raw = body.encode("utf-8") if isinstance(body, str) else body
            self.send_response(code)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Connection", "close" if self.close_connection else "keep-alive")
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
                body = json.dumps({
                    "region": sup.region,
                    "ready": sup.engine_ready.is_set(),
                    "map_ready": sup.map_ready.is_set(),
                    "standby": sup.standby,
                    "human_players": sup._last_human_players,
                    "idle_for_s": round(time.monotonic() - sup.last_player_activity_ts, 1),
                    "r2_enabled": sup.r2.enabled,
                    "r2_uploaded_demos": sup.r2_uploaded_demos,
                    "r2_uploaded_logs": sup.r2_uploaded_logs,
                    "r2_uploaded_dbs": sup.r2_uploaded_dbs,
                    "r2_uploaded_db_deltas": sup.r2_uploaded_db_deltas,
                    "r2_has_delta": sup._r2_has_delta,
                    "has_volume": sup.has_volume,
                    "r2_volume_cache_hit": sup.r2_volume_cache_hit,
                    "r2_queue_size": sup.r2_queue.qsize(),
                    "r2_last_error": sup.r2_last_error,
                    "r2_maps_enabled": sup.maps_r2.enabled,
                    "r2_maps_bucket": sup.maps_r2.bucket if sup.maps_r2.enabled else "",
                    "r2_maps_count": sup.r2_maps_count,
                    "r2_maps_total_bytes": sup.r2_maps_total_bytes,
                    "r2_maps_last_error": sup.r2_maps_last_error,
                    "wt_enabled": sup.wt_enabled,
                    "wt_mode": "embedded",
                    "wt_port": sup.udp_port,
                    "wt_cert_sha256": sup.wt_cert_sha256,
                }).encode("utf-8")
                self._send_reply(200, body, content_type="application/json")
                return
            if self.path == "/db_hashes":
                try:
                    info = sup.get_local_db_hashes(wait_s=4.0)
                    body = json.dumps(info).encode("utf-8")
                    self._send_reply(200, body, content_type="application/json")
                except Exception as e:
                    self._send_reply(500, str(e))
                return
            self._send_reply(404, b"not found")

        def do_POST(self):
            if not self._check_auth():
                return
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length) if length > 0 else b""
            if (self.headers.get("Content-Encoding") or "").strip().lower() == "gzip" and raw:
                try:
                    raw = gzip.decompress(raw)
                except Exception as e:
                    self._send_reply(400, f"invalid gzip body: {e}")
                    return
            if self.path == "/stage_db":
                try:
                    mode = (self.headers.get("X-DB-Mode") or "full").strip().lower()
                    expected_sha256 = (self.headers.get("X-DB-Sha256") or "").strip().lower()
                    code, detail = sup.handle_stage_db(mode, expected_sha256, raw)
                    self._send_reply(code, detail)
                except Exception as e:
                    self._send_reply(500, str(e))
                return
            if self.path == "/stage_demo":
                try:
                    rel = urllib.parse.unquote(self.headers.get("X-Demo-Relpath", ""))
                    offset = int(self.headers.get("X-Demo-Offset", "0"))
                    ok, detail = sup.handle_stage_demo(rel, offset, raw)
                    self._send_reply(200 if ok else 400, detail)
                except Exception as e:
                    self._send_reply(500, str(e))
                return
            if self.path == "/prepare":
                try:
                    payload = json.loads(raw.decode("utf-8"))
                    ok, detail = sup.handle_prepare(payload)
                    self._send_reply(200 if ok else 500, detail)
                except Exception as e:
                    self._send_reply(500, str(e))
                return
            if self.path == "/import":
                try:
                    payload = json.loads(raw.decode("utf-8"))
                    ok, detail = sup.handle_import(payload)
                    self._send_reply(200 if ok else 500, detail)
                except Exception as e:
                    self._send_reply(500, str(e))
                return
            if self.path == "/sync_maps":
                try:
                    req_body = json.loads(raw.decode("utf-8")) if raw else {}
                    reload_now = bool(req_body.get("reload", False)) if isinstance(req_body, dict) else False
                    res = sup.sync_maps_from_r2(reason="http-api", timeout=20.0)
                    if reload_now and res.get("ok") and not sup.standby and not sup.migrating.locked():
                        res["reloaded_map"] = sup._reload_current_map_for_pk3s(reason="http-api")
                    self._send_reply(200 if res.get("ok") else 502, json.dumps(res), content_type="application/json")
                except Exception as e:
                    self._send_reply(500, str(e))
                return
            if self.path == "/sleep":
                try:
                    ok_st, _, humans = sup._query_local_getstatus(timeout=1.5)
                    if ok_st and humans:
                        self._send_reply(409, json.dumps({"sleeping": False, "error": f"{len(humans)} player(s) connected"}), content_type="application/json")
                        return
                    if sup.r2_queue.unfinished_tasks > 0:
                        self._send_reply(409, json.dumps({"sleeping": False, "error": "pending R2 uploads in progress"}), content_type="application/json")
                        return
                    threading.Thread(target=sup._enter_idle_sleep, kwargs={"reason": "http-api"}, daemon=True).start()
                    self._send_reply(200, json.dumps({"sleeping": True}), content_type="application/json")
                except Exception as e:
                    self._send_reply(500, str(e))
                return
            self._send_reply(404, b"not found")

    return ControlHandler


def main():
    sup = OpenJKSupervisor()

    def on_signal(signum, _frame):
        log(f"Received signal {signum}, shutting down...")
        sup.shutting_down = True
        if not sup.standby and sup.r2.enabled and not sup.migrating.locked():
            try:
                snap = os.path.join(sup.db_tmp_dir, "r2_shutdown_db.sqlite")
                ok, detail, unchanged = sup.backup_db(
                    snap,
                    timeout=2.5,
                    if_changed=(not sup._db_dirty_vs_r2),
                    sync=True,
                )
                if ok and not unchanged and os.path.exists(snap):
                    sup._upload_db_snapshot_to_r2(snap, reason="shutdown", force_compact=False, retries=1)
                elif ok and unchanged:
                    log(f"[R2] Shutdown DB flush skipped: unchanged ({detail})")
            except Exception as e:
                log(f"[R2] Shutdown DB flush warning: {e}")
            try:
                sup.append_console_log(f"daemon:{sup.region}", f"Server shutdown (signal {signum})")
                rotated = sup.rotate_console_log(reason="shutdown", enqueue_r2=False)
                if rotated:
                    rel, staged = rotated
                    if os.path.exists(staged):
                        data = open(staged, "rb").read()
                        if data and sup.r2.put_bytes(rel, data, content_type="text/plain; charset=utf-8", retries=1):
                            log(f"[R2] Flushed {rel} ({len(data)} bytes) on shutdown")
                            try:
                                os.remove(staged)
                            except OSError:
                                pass
            except Exception as e:
                log(f"[R2] Shutdown log flush warning: {e}")
        if sup.proc and sup.proc.poll() is None:
            sup.proc.terminate()
            try:
                sup.proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                sup.proc.kill()
        sys.exit(0)

    signal.signal(signal.SIGTERM, on_signal)
    signal.signal(signal.SIGINT, on_signal)

    standby_env = os.environ.get("JKA_FORCE_STANDBY", "").strip()
    if standby_env == "1":
        standby = True
    elif standby_env == "0":
        standby = False
    else:
        standby = another_machine_is_running()

    if not standby:
        sup.bootstrap_from_r2()
    else:
        sup.prefetch_db_from_r2_async()
        sup.prefetch_maps_from_r2_async()

    sup.start_engine(standby=standby)

    server = IPv6ThreadingHTTPServer(("::", CONTROL_PORT), make_handler(sup))
    log(
        f"Control server listening on [::]:{CONTROL_PORT} "
        f"(region={sup.region}, standby={standby}, r2={sup.r2.enabled}, r2_maps={sup.maps_r2.enabled})"
    )
    server.serve_forever()


if __name__ == "__main__":
    main()
