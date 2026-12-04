#!/usr/bin/env python3
"""
End-to-end local verification for persistent /data volume support in migrate_daemon.py:
- Cold boot 0-byte skip (matching compacted base via x-amz-meta-db-sha256 AND legacy ETag MD5)
- Cold boot 0-byte base skip (matching base+delta target_sha256, keeping cached base hashes)
- Cold boot base HIT + tiny delta-only apply (0-byte base download)
- Cold boot volume MISS fallback when another region compacted R2
- Standby migration boot with 0 R2 network calls + /prepare base-hash handoff
- Persistent /data/r2_pending demo/log crash recovery on restart
"""

import base64
import hashlib
import os
import sqlite3
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

REPO_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, REPO_DIR)


class MockR2ServerWithMeta:
    def __init__(self):
        self.objects: dict[str, bytes] = {}
        self.meta: dict[str, dict[str, str]] = {}
        self.ops: list[tuple[str, str, int]] = []
        self.lock = threading.Lock()
        parent = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                pass

            def _key(self) -> str:
                parts = self.path.split("?", 1)[0].lstrip("/").split("/", 1)
                return parts[1] if len(parts) > 1 else ""

            def do_GET(self):
                key = self._key()
                with parent.lock:
                    data = parent.objects.get(key)
                    hdrs = dict(parent.meta.get(key, {}))
                    parent.ops.append(("GET", key, len(data) if data is not None else 0))
                if data is None:
                    self.send_response(404)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                self.send_response(200)
                self.send_header("Content-Length", str(len(data)))
                self.send_header("ETag", f'"{hashlib.md5(data).hexdigest()}"')
                for hk, hv in hdrs.items():
                    self.send_header(hk, hv)
                self.end_headers()
                self.wfile.write(data)

            def do_PUT(self):
                key = self._key()
                length = int(self.headers.get("Content-Length", "0"))
                body = self.rfile.read(length) if length > 0 else b""
                saved_meta = {
                    k.lower(): v for k, v in self.headers.items() if k.lower().startswith("x-amz-meta-")
                }
                with parent.lock:
                    parent.objects[key] = body
                    parent.meta[key] = saved_meta
                    parent.ops.append(("PUT", key, len(body)))
                self.send_response(200)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def do_DELETE(self):
                key = self._key()
                with parent.lock:
                    existed = key in parent.objects
                    parent.objects.pop(key, None)
                    parent.meta.pop(key, None)
                    parent.ops.append(("DELETE", key, 0))
                self.send_response(204 if existed else 404)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def do_HEAD(self):
                key = self._key()
                with parent.lock:
                    data = parent.objects.get(key)
                    hdrs = dict(parent.meta.get(key, {}))
                    parent.ops.append(("HEAD", key, 0))
                if data is None:
                    self.send_response(404)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                self.send_response(200)
                self.send_header("Content-Length", str(len(data)))
                self.send_header("ETag", f'"{hashlib.md5(data).hexdigest()}"')
                for hk, hv in hdrs.items():
                    self.send_header(hk, hv)
                self.end_headers()

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    @property
    def endpoint(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def stop(self):
        self.httpd.shutdown()
        self.httpd.server_close()


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(65536):
            h.update(chunk)
    return h.hexdigest()


def create_db(path: str, num_rows: int = 8000) -> None:
    conn = sqlite3.connect(path)
    conn.execute("PRAGMA journal_mode=OFF;")
    conn.execute("PRAGMA synchronous=OFF;")
    conn.execute("CREATE TABLE metadata (key TEXT PRIMARY KEY, value TEXT);")
    conn.execute("CREATE TABLE stats (id INTEGER PRIMARY KEY, payload TEXT);")
    conn.executemany(
        "INSERT INTO stats (id, payload) VALUES (?, ?);",
        [(i, f"row-{i:06d}-" + ("z" * 200)) for i in range(num_rows)],
    )
    conn.execute("INSERT INTO metadata (key, value) VALUES ('ver', 'v0');")
    conn.commit()
    conn.close()


def mutate_db(path: str, key: str, value: str, extra_rows: int = 5) -> None:
    conn = sqlite3.connect(path)
    conn.execute("PRAGMA journal_mode=OFF;")
    conn.execute("PRAGMA synchronous=OFF;")
    conn.execute("INSERT OR REPLACE INTO metadata (key, value) VALUES (?, ?);", (key, value))
    cur_max = conn.execute("SELECT COALESCE(MAX(id), 0) FROM stats;").fetchone()[0]
    conn.executemany(
        "INSERT INTO stats (id, payload) VALUES (?, ?);",
        [(cur_max + 1 + i, f"extra-{i:06d}-" + ("q" * 200)) for i in range(extra_rows)],
    )
    conn.commit()
    conn.close()


def query_db(path: str) -> tuple[str, dict[str, str], int]:
    conn = sqlite3.connect(path)
    chk = conn.execute("PRAGMA integrity_check;").fetchone()[0]
    meta = dict(conn.execute("SELECT key, value FROM metadata;").fetchall())
    cnt = conn.execute("SELECT COUNT(*) FROM stats;").fetchone()[0]
    conn.close()
    return chk, meta, cnt


def make_sup(m, base_dir: str, home_dir: str, data_dir: str, r2_ep: str):
    os.environ["JKA_BASEPATH"] = base_dir
    os.environ["JKA_HOMEPATH"] = home_dir
    os.environ["JKA_DATA_DIR"] = data_dir
    os.environ["R2_ENDPOINT"] = r2_ep
    os.environ["R2_BUCKET"] = "vol-bucket"
    os.environ["R2_ACCESS_KEY_ID"] = "ak"
    os.environ["R2_SECRET_ACCESS_KEY"] = "sk"
    os.environ.pop("R2_PENDING_DIR", None)
    os.environ["WT_ENABLED"] = "0"
    sup = m.OpenJKSupervisor()
    sup.shutting_down = True
    return sup


def run_tests() -> None:
    mock_r2 = MockR2ServerWithMeta()
    try:
        with tempfile.TemporaryDirectory(prefix="r2_vol_test_") as td:
            os.environ["R2_ENDPOINT"] = mock_r2.endpoint
            os.environ["R2_BUCKET"] = "vol-bucket"
            os.environ["R2_ACCESS_KEY_ID"] = "ak"
            os.environ["R2_SECRET_ACCESS_KEY"] = "sk"
            import migrate_daemon as m

            vol_ewr = os.path.join(td, "vol_ewr")
            vol_lhr = os.path.join(td, "vol_lhr")
            os.makedirs(vol_ewr, exist_ok=True)
            os.makedirs(vol_lhr, exist_ok=True)

            live_db = os.path.join(td, "live.sqlite")
            create_db(live_db, num_rows=8000)
            v0_sha = sha256_file(live_db)

            # 1. Seed initial compacted DB with x-amz-meta-db-sha256 on ewr
            b1, h1 = os.path.join(td, "ewr_b1"), os.path.join(td, "ewr_h1")
            sup1 = make_sup(m, b1, h1, vol_ewr, mock_r2.endpoint)
            assert sup1.has_volume is True
            assert not os.path.islink(os.path.join(b1, "enhanced.db")), "engine DB must not symlink /data/enhanced.db"
            sup1.bootstrap_from_r2()
            snap0 = os.path.join(sup1.db_tmp_dir, "snap0.sqlite")
            with open(live_db, "rb") as s, open(snap0, "wb") as d:
                d.write(s.read())
            assert sup1._upload_db_snapshot_to_r2(snap0, reason="initial-seed", force_compact=True)
            assert mock_r2.meta[m.DB_R2_BASE_KEY].get("x-amz-meta-db-sha256") == v0_sha
            assert sha256_file(os.path.join(vol_ewr, "enhanced.db")) == v0_sha
            assert os.path.isfile(os.path.join(vol_ewr, "r2_db_base.json"))
            assert os.path.isfile(os.path.join(vol_ewr, "r2_db_base.hashes"))
            # Prepare engine working copy and simulate DB::Unload() mutating basepath/enhanced.db on shutdown
            sup1._sync_volume_db_to_engine()
            eng_db = os.path.join(b1, "enhanced.db")
            assert os.path.isfile(eng_db) and not os.path.islink(eng_db)
            assert sha256_file(eng_db) == v0_sha
            with open(eng_db, "r+b") as f:
                f.seek(24)
                f.write(b"\xff\xff\xff\xff")
            assert sha256_file(os.path.join(vol_ewr, "enhanced.db")) == v0_sha, "engine mutation must not touch /data/enhanced.db"
            print("[PASS 1] Initial compaction stored x-amz-meta-db-sha256 + persisted isolated /data DB & base hashes")

            # 2. Cold boot on ewr with matching compacted DB -> 0 GETs for db/enhanced.db!
            b2, h2 = os.path.join(td, "ewr_b2"), os.path.join(td, "ewr_h2")
            ops0 = len(mock_r2.ops)
            sup2 = make_sup(m, b2, h2, vol_ewr, mock_r2.endpoint)
            sup2.bootstrap_from_r2()
            base_gets = [op for op in mock_r2.ops[ops0:] if op[0] == "GET" and op[1] == m.DB_R2_BASE_KEY]
            assert len(base_gets) == 0, f"should NOT GET base DB on cache hit: {base_gets}"
            assert sup2.r2_volume_cache_hit is True
            assert sup2._r2_base_sha256 == v0_sha
            assert len(sup2._r2_base_block_hashes) > 0
            print("[PASS 2] Cold boot volume HIT (compacted via x-amz-meta-db-sha256): 0B downloaded")

            # 3. Cold boot volume HIT with legacy R2 object (no x-amz-meta-db-sha256, ETag MD5 fallback)
            saved_meta = mock_r2.meta[m.DB_R2_BASE_KEY]
            mock_r2.meta[m.DB_R2_BASE_KEY] = {}
            ops0 = len(mock_r2.ops)
            sup2b = make_sup(m, os.path.join(td, "ewr_b2b"), os.path.join(td, "ewr_h2b"), vol_ewr, mock_r2.endpoint)
            sup2b.bootstrap_from_r2()
            base_gets = [op for op in mock_r2.ops[ops0:] if op[0] == "GET" and op[1] == m.DB_R2_BASE_KEY]
            assert len(base_gets) == 0
            assert sup2b.r2_volume_cache_hit is True
            mock_r2.meta[m.DB_R2_BASE_KEY] = saved_meta
            print("[PASS 3] Cold boot volume HIT (legacy ETag MD5 fallback): 0B downloaded")

            # 4. Upload small delta v0 -> v1; reboot ewr -> volume matches base+delta (0B base GET!)
            mutate_db(live_db, "k1", "val1", extra_rows=6)
            v1_sha = sha256_file(live_db)
            snap1 = os.path.join(sup2.db_tmp_dir, "snap1.sqlite")
            with open(live_db, "rb") as s, open(snap1, "wb") as d:
                d.write(s.read())
            assert sup2._upload_db_snapshot_to_r2(snap1, reason="periodic", force_compact=False)
            assert sha256_file(os.path.join(vol_ewr, "enhanced.db")) == v1_sha

            ops0 = len(mock_r2.ops)
            sup3 = make_sup(m, os.path.join(td, "ewr_b3"), os.path.join(td, "ewr_h3"), vol_ewr, mock_r2.endpoint)
            sup3.bootstrap_from_r2()
            base_gets = [op for op in mock_r2.ops[ops0:] if op[0] == "GET" and op[1] == m.DB_R2_BASE_KEY]
            assert len(base_gets) == 0, f"unexpected base GET: {base_gets}"
            assert sup3.r2_volume_cache_hit is True
            assert sup3._r2_has_delta is True
            assert sup3._r2_base_sha256 == v0_sha and len(sup3._r2_base_block_hashes) > 0
            # Verify sup3 can STILL emit a tiny delta for v2 without compacting!
            mutate_db(live_db, "k2", "val2", extra_rows=4)
            v2_sha = sha256_file(live_db)
            snap2 = os.path.join(sup3.db_tmp_dir, "snap2.sqlite")
            with open(live_db, "rb") as s, open(snap2, "wb") as d:
                d.write(s.read())
            ops0 = len(mock_r2.ops)
            assert sup3._upload_db_snapshot_to_r2(snap2, reason="periodic", force_compact=False)
            puts = [op[1] for op in mock_r2.ops[ops0:] if op[0] == "PUT"]
            assert puts == [m.DB_R2_DELTA_KEY]
            print("[PASS 4] Cold boot volume HIT on base+delta (0B base GET) + cached base hashes enabled next tiny delta")

            # 5. Cold boot volume base HIT + tiny delta catchup (lhr volume has v0, R2 has base v0 + delta v2)
            with open(os.path.join(vol_lhr, "enhanced.db"), "wb") as f:
                f.write(mock_r2.objects[m.DB_R2_BASE_KEY])
            ops0 = len(mock_r2.ops)
            sup_lhr = make_sup(m, os.path.join(td, "lhr_b1"), os.path.join(td, "lhr_h1"), vol_lhr, mock_r2.endpoint)
            sup_lhr.bootstrap_from_r2()
            base_gets = [op for op in mock_r2.ops[ops0:] if op[0] == "GET" and op[1] == m.DB_R2_BASE_KEY]
            assert len(base_gets) == 0, f"should NOT GET base when volume==base: {base_gets}"
            assert sup_lhr.r2_volume_cache_hit is True
            assert sha256_file(os.path.join(vol_lhr, "enhanced.db")) == v2_sha
            chk, meta, cnt = query_db(os.path.join(vol_lhr, "enhanced.db"))
            assert chk == "ok" and meta.get("k1") == "val1" and meta.get("k2") == "val2" and cnt == 8010
            print("[PASS 5] Cold boot volume base HIT + tiny delta catchup (0B base GET -> exact v2)")

            # 6. Standby migration boot with existing volume -> ZERO R2 network calls!
            ops0 = len(mock_r2.ops)
            sup_sb = make_sup(m, os.path.join(td, "lhr_b2"), os.path.join(td, "lhr_h2"), vol_lhr, mock_r2.endpoint)
            sup_sb.prefetch_db_from_r2_async()
            assert sup_sb.db_prefetch_done.wait(timeout=5.0)
            r2_calls = mock_r2.ops[ops0:]
            assert len(r2_calls) == 0, f"standby with volume must make 0 R2 calls, got: {r2_calls}"
            assert sup_sb.r2_volume_cache_hit is True
            hinfo = sup_sb.get_local_db_hashes()
            assert hinfo["sha256"] == v2_sha and len(hinfo["hashes_b64"]) > 0
            print("[PASS 6] Standby boot with persistent volume made 0 R2 network calls and warmed block hashes locally")

            # 7. Cold boot volume MISS when another region compacted R2 to new base v3
            mutate_db(live_db, "k3", "compacted_elsewhere", extra_rows=10)
            v3_sha = sha256_file(live_db)
            snap3 = os.path.join(sup3.db_tmp_dir, "snap3.sqlite")
            with open(live_db, "rb") as s, open(snap3, "wb") as d:
                d.write(s.read())
            assert sup3._upload_db_snapshot_to_r2(snap3, reason="match-end", force_compact=True)

            # Now lhr's volume still has v2 while R2 compacted to v3 -> cold boot must detect MISS & fetch v3
            ops0 = len(mock_r2.ops)
            sup_miss = make_sup(m, os.path.join(td, "lhr_b3"), os.path.join(td, "lhr_h3"), vol_lhr, mock_r2.endpoint)
            sup_miss.bootstrap_from_r2()
            base_gets = [op for op in mock_r2.ops[ops0:] if op[0] == "GET" and op[1] == m.DB_R2_BASE_KEY]
            assert len(base_gets) == 1
            assert sup_miss.r2_volume_cache_hit is False
            assert sha256_file(os.path.join(vol_lhr, "enhanced.db")) == v3_sha
            print("[PASS 7] Cold boot volume MISS cleanly fell back to downloading compacted v3 base")

            # 8. Pending demo/log recovery from persistent /data/r2_pending on restart
            pending_demo = os.path.join(vol_lhr, "r2_pending", "demos", "autorecord", "2026", "12", "03", "m", "test.dm_26")
            pending_log = os.path.join(vol_lhr, "r2_pending", "logs", "2026", "12", "03", "console_test_lhr.log")
            os.makedirs(os.path.dirname(pending_demo), exist_ok=True)
            os.makedirs(os.path.dirname(pending_log), exist_ok=True)
            open(pending_demo, "wb").write(b"fake-demo-bytes")
            open(pending_log, "wb").write(b"fake-log-line\n")
            sup_rec = make_sup(m, os.path.join(td, "lhr_b4"), os.path.join(td, "lhr_h4"), vol_lhr, mock_r2.endpoint)
            sup_rec._recover_pending_r2_uploads()
            sup_rec.r2_queue.join()
            demo_key = "demos/autorecord/2026/12/03/m/test.dm_26"
            log_key = "logs/2026/12/03/console_test_lhr.log"
            assert mock_r2.objects.get(demo_key) == b"fake-demo-bytes", f"missing recovered demo in R2: {list(mock_r2.objects.keys())}"
            assert mock_r2.objects.get(log_key) == b"fake-log-line\n", f"missing recovered log in R2: {list(mock_r2.objects.keys())}"
            assert not os.path.exists(pending_demo), "recovered demo should be removed after upload"
            assert not os.path.exists(pending_log), "recovered log should be removed after upload"
            print("[PASS 8] Persistent /data/r2_pending recovered & uploaded leftover demo + log on restart")

            # 9. Source -> Target /prepare R2 base-hash handoff + post-migrate compaction
            # Simulate ewr uploading a small delta (v3 -> v4), then handing off R2 base hashes to standby lhr
            mutate_db(live_db, "k4", "pre_handover", extra_rows=5)
            v4_sha = sha256_file(live_db)
            snap4 = os.path.join(sup3.db_tmp_dir, "snap4.sqlite")
            with open(live_db, "rb") as s, open(snap4, "wb") as d:
                d.write(s.read())
            assert sup3._upload_db_snapshot_to_r2(snap4, reason="periodic", force_compact=False)
            assert m.DB_R2_DELTA_KEY in mock_r2.objects

            # Copy v4 onto lhr volume (as 6PN /stage_db would), then adopt source's R2 base metadata
            sup_target = make_sup(m, os.path.join(td, "lhr_b5"), os.path.join(td, "lhr_h5"), vol_lhr, mock_r2.endpoint)
            with open(live_db, "rb") as s, open(os.path.join(vol_lhr, "enhanced.db"), "wb") as d:
                d.write(s.read())
            sup_target._r2_base_sha256 = sup3._r2_base_sha256
            sup_target._r2_base_block_hashes = sup3._r2_base_block_hashes
            sup_target._last_r2_db_sha256 = sup3._last_r2_db_sha256
            sup_target._r2_has_delta = sup3._r2_has_delta
            sup_target.r2_seeded_keys.add(m.DB_R2_BASE_KEY)
            sup_target._save_cached_r2_base_meta()

            # Target runs post-migrate compact -> collapses R2 delta into full v4 base & clears delta
            snap4_t = os.path.join(sup_target.db_tmp_dir, "snap4_t.sqlite")
            with open(live_db, "rb") as s, open(snap4_t, "wb") as d:
                d.write(s.read())
            assert sup_target._upload_db_snapshot_to_r2(snap4_t, reason="post-migrate", force_compact=True)
            assert m.DB_R2_DELTA_KEY not in mock_r2.objects
            assert mock_r2.meta[m.DB_R2_BASE_KEY].get("x-amz-meta-db-sha256") == v4_sha

            # Now non-live ewr cold-boots: its /data/enhanced.db (v4) matches R2's compacted v4 base -> 0B downloaded!
            ops0 = len(mock_r2.ops)
            sup_ewr_after = make_sup(m, os.path.join(td, "ewr_b4"), os.path.join(td, "ewr_h4"), vol_ewr, mock_r2.endpoint)
            sup_ewr_after.bootstrap_from_r2()
            base_gets = [op for op in mock_r2.ops[ops0:] if op[0] == "GET" and op[1] == m.DB_R2_BASE_KEY]
            assert len(base_gets) == 0, f"expected 0B download on non-live VM after post-migrate compact, got {base_gets}"
            assert sup_ewr_after.r2_volume_cache_hit is True
            print("[PASS 9] Post-migrate compaction synced R2 to handover DB -> non-live VM cold boot got 0B HIT!")

            print("\nALL 9 PERSISTENT VOLUME + R2 DELTA TESTS PASSED!")
    finally:
        mock_r2.stop()


if __name__ == "__main__":
    run_tests()
