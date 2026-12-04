#!/usr/bin/env python3
"""
End-to-end local verification for R2 cumulative DB deltas (JKD2) and compaction
in migrate_daemon.py using a real local mock S3/R2 HTTP server and real SQLite DBs.
"""

import hashlib
import os
import sqlite3
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

REPO_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, REPO_DIR)


class MockR2Server:
    def __init__(self):
        self.objects: dict[str, bytes] = {}
        self.ops: list[tuple[str, str, int]] = []  # (method, key, body_len)
        self.lock = threading.Lock()
        parent = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                pass

            def _key(self) -> str:
                # path is /<bucket>/<key>
                parts = self.path.split("?", 1)[0].lstrip("/").split("/", 1)
                return parts[1] if len(parts) > 1 else ""

            def do_GET(self):
                key = self._key()
                with parent.lock:
                    data = parent.objects.get(key)
                    parent.ops.append(("GET", key, len(data) if data is not None else 0))
                if data is None:
                    self.send_response(404)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                self.send_response(200)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_PUT(self):
                key = self._key()
                length = int(self.headers.get("Content-Length", "0"))
                body = self.rfile.read(length) if length > 0 else b""
                with parent.lock:
                    parent.objects[key] = body
                    parent.ops.append(("PUT", key, len(body)))
                self.send_response(200)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def do_DELETE(self):
                key = self._key()
                with parent.lock:
                    existed = key in parent.objects
                    parent.objects.pop(key, None)
                    parent.ops.append(("DELETE", key, 0))
                self.send_response(204 if existed else 404)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def do_HEAD(self):
                key = self._key()
                with parent.lock:
                    data = parent.objects.get(key)
                    parent.ops.append(("HEAD", key, 0))
                self.send_response(200 if data is not None else 404)
                self.send_header("Content-Length", str(len(data)) if data is not None else "0")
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


def create_large_sqlite_db(path: str, num_rows: int = 8000) -> None:
    conn = sqlite3.connect(path)
    conn.execute("PRAGMA journal_mode=OFF;")
    conn.execute("PRAGMA synchronous=OFF;")
    conn.execute("CREATE TABLE metadata (key TEXT PRIMARY KEY, value TEXT);")
    conn.execute("CREATE TABLE stats (id INTEGER PRIMARY KEY, payload TEXT);")
    conn.executemany(
        "INSERT INTO stats (id, payload) VALUES (?, ?);",
        [(i, f"row-{i:06d}-" + ("x" * 200)) for i in range(num_rows)],
    )
    conn.execute("INSERT INTO metadata (key, value) VALUES ('version', 'v0');")
    conn.commit()
    conn.close()


def mutate_sqlite_db(path: str, key: str, value: str, extra_rows: int = 0) -> None:
    conn = sqlite3.connect(path)
    conn.execute("PRAGMA journal_mode=OFF;")
    conn.execute("PRAGMA synchronous=OFF;")
    conn.execute("INSERT OR REPLACE INTO metadata (key, value) VALUES (?, ?);", (key, value))
    if extra_rows > 0:
        cur_max = conn.execute("SELECT COALESCE(MAX(id), 0) FROM stats;").fetchone()[0]
        conn.executemany(
            "INSERT INTO stats (id, payload) VALUES (?, ?);",
            [(cur_max + 1 + i, f"extra-{i:06d}-" + ("y" * 200)) for i in range(extra_rows)],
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


def make_supervisor(m, base_dir: str, home_dir: str, r2_endpoint: str):
    os.environ["JKA_BASEPATH"] = base_dir
    os.environ["JKA_HOMEPATH"] = home_dir
    os.environ["R2_ENDPOINT"] = r2_endpoint
    os.environ["R2_BUCKET"] = "test-bucket"
    os.environ["R2_ACCESS_KEY_ID"] = "test-ak"
    os.environ["R2_SECRET_ACCESS_KEY"] = "test-sk"
    os.environ["R2_PENDING_DIR"] = os.path.join(home_dir, "pending")
    os.environ["WT_ENABLED"] = "0"
    sup = m.OpenJKSupervisor()
    # Prevent background periodic loops from firing during deterministic test
    sup.shutting_down = True
    return sup


def run_tests() -> None:
    mock_r2 = MockR2Server()
    try:
        with tempfile.TemporaryDirectory(prefix="r2_delta_test_") as td:
            # Configure env BEFORE importing migrate_daemon so module constants initialize cleanly
            os.environ["R2_ENDPOINT"] = mock_r2.endpoint
            os.environ["R2_BUCKET"] = "test-bucket"
            os.environ["R2_ACCESS_KEY_ID"] = "test-ak"
            os.environ["R2_SECRET_ACCESS_KEY"] = "test-sk"
            os.environ["R2_PENDING_DIR"] = os.path.join(td, "pending0")
            import migrate_daemon as m

            base1 = os.path.join(td, "node1_base")
            home1 = os.path.join(td, "node1_home")
            os.makedirs(base1, exist_ok=True)
            os.makedirs(home1, exist_ok=True)

            # Create ~2 MB SQLite DB on node 1
            live_db = os.path.join(td, "live.sqlite")
            create_large_sqlite_db(live_db, num_rows=9000)
            v0_size = os.path.getsize(live_db)
            v0_sha = sha256_file(live_db)
            assert v0_size > 1_500_000, f"expected >1.5MB DB, got {v0_size}"

            # 1. Cold boot with empty R2 + initial full seed
            sup1 = make_supervisor(m, base1, home1, mock_r2.endpoint)
            sup1.bootstrap_from_r2()
            assert sup1._db_dirty_vs_r2 is True
            assert m.DB_R2_BASE_KEY not in sup1.r2_seeded_keys

            snap0 = os.path.join(home1, "snap0.sqlite")
            with open(live_db, "rb") as src, open(snap0, "wb") as dst:
                dst.write(src.read())
            assert sup1._upload_db_snapshot_to_r2(snap0, reason="initial-seed", force_compact=True)
            assert m.DB_R2_BASE_KEY in mock_r2.objects
            assert m.DB_R2_DELTA_KEY not in mock_r2.objects
            assert sup1._r2_base_sha256 == v0_sha
            assert sup1._last_r2_db_sha256 == v0_sha
            assert sup1._r2_has_delta is False
            assert sup1.r2_uploaded_dbs == 1
            assert sup1.r2_uploaded_db_deltas == 0
            print(f"[PASS 1] Initial seed uploaded full base ({v0_size:,} B, sha={v0_sha[:12]})")

            # 2. Small DB write #1 -> periodic backup uploads ONLY tiny delta
            mutate_sqlite_db(live_db, "last_match", "ctf_kejim_1", extra_rows=5)
            v1_sha = sha256_file(live_db)
            snap1 = os.path.join(home1, "snap1.sqlite")
            with open(live_db, "rb") as src, open(snap1, "wb") as dst:
                dst.write(src.read())

            ops_before = len(mock_r2.ops)
            assert sup1._upload_db_snapshot_to_r2(snap1, reason="periodic", force_compact=False)
            new_puts = [(k, sz) for op, k, sz in mock_r2.ops[ops_before:] if op == "PUT"]
            assert len(new_puts) == 1 and new_puts[0][0] == m.DB_R2_DELTA_KEY, f"unexpected PUTs: {new_puts}"
            delta1_bytes = new_puts[0][1]
            assert delta1_bytes < v0_size * 0.05, f"delta too large: {delta1_bytes} vs {v0_size}"
            assert sup1._r2_has_delta is True
            assert sup1._last_r2_db_sha256 == v1_sha
            assert sup1.r2_uploaded_db_deltas == 1
            print(f"[PASS 2] Write #1 uploaded ONLY delta ({delta1_bytes:,} B vs {v0_size:,} B = {delta1_bytes*100/v0_size:.2f}%)")

            # 3. Duplicate upload with no further DB changes -> 0 PUTs
            snap1_dup = os.path.join(home1, "snap1_dup.sqlite")
            with open(live_db, "rb") as src, open(snap1_dup, "wb") as dst:
                dst.write(src.read())
            ops_before = len(mock_r2.ops)
            assert sup1._upload_db_snapshot_to_r2(snap1_dup, reason="periodic", force_compact=False)
            assert not any(op == "PUT" for op, _, _ in mock_r2.ops[ops_before:])
            assert not os.path.exists(snap1_dup)
            print("[PASS 3] Duplicate unchanged snapshot skipped (0 PUTs)")

            # 4. Write #2 (more rows + grows file) -> cumulative delta still tiny
            mutate_sqlite_db(live_db, "last_match", "ctf_kejim_2", extra_rows=25)
            v2_sha = sha256_file(live_db)
            snap2 = os.path.join(home1, "snap2.sqlite")
            with open(live_db, "rb") as src, open(snap2, "wb") as dst:
                dst.write(src.read())
            ops_before = len(mock_r2.ops)
            assert sup1._upload_db_snapshot_to_r2(snap2, reason="periodic", force_compact=False)
            new_puts = [(k, sz) for op, k, sz in mock_r2.ops[ops_before:] if op == "PUT"]
            assert len(new_puts) == 1 and new_puts[0][0] == m.DB_R2_DELTA_KEY
            delta2_bytes = new_puts[0][1]
            assert delta2_bytes < v0_size * 0.05
            assert sup1._last_r2_db_sha256 == v2_sha
            print(f"[PASS 4] Write #2 cumulative delta ({delta2_bytes:,} B gz, base still untouched)")

            # 5. Cold boot recovery on fresh Node 2 from base + cumulative delta
            base2 = os.path.join(td, "node2_base")
            home2 = os.path.join(td, "node2_home")
            os.makedirs(base2, exist_ok=True)
            os.makedirs(home2, exist_ok=True)
            sup2 = make_supervisor(m, base2, home2, mock_r2.endpoint)
            sup2.bootstrap_from_r2()
            restored2 = os.path.join(base2, "enhanced.db")
            assert sha256_file(restored2) == v2_sha, "cold boot reconstructed DB sha256 mismatch!"
            chk, meta, cnt = query_db(restored2)
            assert chk == "ok" and meta.get("last_match") == "ctf_kejim_2" and cnt == 9030
            assert sup2._r2_base_sha256 == v0_sha
            assert sup2._last_r2_db_sha256 == v2_sha
            assert sup2._r2_has_delta is True
            print(f"[PASS 5] Cold boot restored base + delta -> exact v2 (sha={v2_sha[:12]}, rows={cnt}, integrity={chk})")

            # 6. Standby prefetch recovery on fresh Node 3 from base + cumulative delta
            base3 = os.path.join(td, "node3_base")
            home3 = os.path.join(td, "node3_home")
            os.makedirs(base3, exist_ok=True)
            os.makedirs(home3, exist_ok=True)
            sup3 = make_supervisor(m, base3, home3, mock_r2.endpoint)
            sup3.prefetch_db_from_r2_async()
            assert sup3.db_prefetch_done.wait(timeout=5.0)
            restored3 = os.path.join(base3, "enhanced.db")
            assert sha256_file(restored3) == v2_sha
            assert sup3._r2_base_sha256 == v0_sha
            assert sup3._r2_has_delta is True
            # Node 3 can immediately emit a small delta against the SAME base v0!
            mutate_sqlite_db(live_db, "migrated_to", "lhr", extra_rows=3)
            v3_sha = sha256_file(live_db)
            snap3 = os.path.join(home3, "snap3.sqlite")
            with open(live_db, "rb") as src, open(snap3, "wb") as dst:
                dst.write(src.read())
            ops_before = len(mock_r2.ops)
            assert sup3._upload_db_snapshot_to_r2(snap3, reason="post-migrate", force_compact=False)
            new_puts = [(k, sz) for op, k, sz in mock_r2.ops[ops_before:] if op == "PUT"]
            assert len(new_puts) == 1 and new_puts[0][0] == m.DB_R2_DELTA_KEY
            print(f"[PASS 6] Standby prefetch restored v2 & emitted post-migrate delta ({new_puts[0][1]:,} B gz) against v0 base")

            # Save old delta before compaction to test crash-safety (stale delta) later
            saved_old_delta = mock_r2.objects[m.DB_R2_DELTA_KEY]

            # 7. Match-end compaction collapses base + delta into db/enhanced.db and deletes delta
            snap_cmp = os.path.join(home3, "snap_cmp.sqlite")
            with open(live_db, "rb") as src, open(snap_cmp, "wb") as dst:
                dst.write(src.read())
            ops_before = len(mock_r2.ops)
            assert sup3._upload_db_snapshot_to_r2(snap_cmp, reason="match-end", force_compact=True)
            ops_after = mock_r2.ops[ops_before:]
            assert any(op == "PUT" and k == m.DB_R2_BASE_KEY for op, k, _ in ops_after)
            assert any(op == "DELETE" and k == m.DB_R2_DELTA_KEY for op, k, _ in ops_after)
            assert m.DB_R2_DELTA_KEY not in mock_r2.objects
            assert sup3._r2_base_sha256 == v3_sha
            assert sup3._last_r2_db_sha256 == v3_sha
            assert sup3._r2_has_delta is False
            print(f"[PASS 7] Match-end compaction updated base to v3 ({v3_sha[:12]}) & deleted delta")

            # 8. Crash-safety: stale delta left in R2 after compaction is safely ignored
            mock_r2.objects[m.DB_R2_DELTA_KEY] = saved_old_delta
            base4 = os.path.join(td, "node4_base")
            home4 = os.path.join(td, "node4_home")
            os.makedirs(base4, exist_ok=True)
            os.makedirs(home4, exist_ok=True)
            sup4 = make_supervisor(m, base4, home4, mock_r2.endpoint)
            sup4.bootstrap_from_r2()
            assert sha256_file(os.path.join(base4, "enhanced.db")) == v3_sha
            assert sup4._r2_has_delta is False
            print("[PASS 8] Crash-safety: stale delta (old base_sha256) safely ignored on cold boot")

            # 9. Corrupt delta in R2 safely rejected, base preserved intact
            mock_r2.objects[m.DB_R2_DELTA_KEY] = b"not-valid-gzip-garbage"
            base5 = os.path.join(td, "node5_base")
            home5 = os.path.join(td, "node5_home")
            os.makedirs(base5, exist_ok=True)
            os.makedirs(home5, exist_ok=True)
            sup5 = make_supervisor(m, base5, home5, mock_r2.endpoint)
            sup5.bootstrap_from_r2()
            assert sha256_file(os.path.join(base5, "enhanced.db")) == v3_sha
            assert sup5._r2_has_delta is False
            mock_r2.objects.pop(m.DB_R2_DELTA_KEY, None)
            print("[PASS 9] Corrupt delta safely rejected without touching base DB")

            # 10. Delta size cap auto-promotes to full compaction
            orig_max = m.DB_R2_DELTA_MAX_BYTES
            try:
                m.DB_R2_DELTA_MAX_BYTES = 100  # tiny cap to force promotion
                mutate_sqlite_db(live_db, "big_change", "trigger_compact", extra_rows=10)
                v4_sha = sha256_file(live_db)
                snap4 = os.path.join(home5, "snap4.sqlite")
                with open(live_db, "rb") as src, open(snap4, "wb") as dst:
                    dst.write(src.read())
                ops_before = len(mock_r2.ops)
                assert sup5._upload_db_snapshot_to_r2(snap4, reason="periodic", force_compact=False)
                new_puts = [k for op, k, _ in mock_r2.ops[ops_before:] if op == "PUT"]
                assert new_puts == [m.DB_R2_BASE_KEY], f"expected full compaction, got {new_puts}"
                assert sup5._r2_base_sha256 == v4_sha
                assert sup5._r2_has_delta is False
                print("[PASS 10] Delta over size cap auto-promoted to full compaction")
            finally:
                m.DB_R2_DELTA_MAX_BYTES = orig_max

            # 11. Shutdown flush uses fast delta (~KB instead of full DB) and recovers on reboot
            mutate_sqlite_db(live_db, "shutdown_key", "saved_fast", extra_rows=2)
            v5_sha = sha256_file(live_db)
            snap5 = os.path.join(home5, "snap5.sqlite")
            with open(live_db, "rb") as src, open(snap5, "wb") as dst:
                dst.write(src.read())
            ops_before = len(mock_r2.ops)
            assert sup5._upload_db_snapshot_to_r2(snap5, reason="shutdown", force_compact=False, retries=1)
            new_puts = [(k, sz) for op, k, sz in mock_r2.ops[ops_before:] if op == "PUT"]
            assert len(new_puts) == 1 and new_puts[0][0] == m.DB_R2_DELTA_KEY
            base6 = os.path.join(td, "node6_base")
            home6 = os.path.join(td, "node6_home")
            os.makedirs(base6, exist_ok=True)
            os.makedirs(home6, exist_ok=True)
            sup6 = make_supervisor(m, base6, home6, mock_r2.endpoint)
            sup6.bootstrap_from_r2()
            chk6, meta6, _ = query_db(os.path.join(base6, "enhanced.db"))
            assert sha256_file(os.path.join(base6, "enhanced.db")) == v5_sha
            assert chk6 == "ok" and meta6.get("shutdown_key") == "saved_fast"
            print(f"[PASS 11] Shutdown flushed fast delta ({new_puts[0][1]:,} B gz) and next boot recovered exact v5")

            print("\nALL 11 R2 CUMULATIVE DELTA & COMPACTION TESTS PASSED!")
    finally:
        mock_r2.stop()


if __name__ == "__main__":
    run_tests()
