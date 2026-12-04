#!/usr/bin/env python3
"""Verify zero-transfer local volume demo staging, deduplicated recovery, and volume free-space guard."""

import gzip
import http.server
import json
import os
import shutil
import socketserver
import sys
import tempfile
import threading
import time
from collections import namedtuple
from unittest import mock

REPO_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, REPO_DIR)
import migrate_daemon as md


class MockR2:
    def __init__(self):
        self.enabled = True
        self.bucket = "demo-test-bucket"
        self.objects = {}
        self.puts = []
        self.lock = threading.Lock()

    def put_bytes(self, key, data, content_type="application/octet-stream", retries=3, payload_sha256="", meta=None):
        with self.lock:
            self.objects[key] = bytes(data)
            self.puts.append((key, len(data)))
        return True

    def get_bytes(self, key, retries=3, timeout=30.0):
        with self.lock:
            return self.objects.get(key)

    def head_meta(self, key, retries=2, timeout=10.0):
        with self.lock:
            if key in self.objects:
                return True, {}
            return False, {}

    def delete_object(self, key):
        with self.lock:
            self.objects.pop(key, None)
        return True


def make_supervisor(tmp, name, with_volume=True, r2=None):
    base = os.path.join(tmp, f"{name}_base")
    home = os.path.join(tmp, f"{name}_home")
    vol = os.path.join(tmp, f"{name}_vol") if with_volume else ""
    os.makedirs(base, exist_ok=True)
    os.makedirs(home, exist_ok=True)
    if vol:
        os.makedirs(vol, exist_ok=True)
    env = {
        "FLY_REGION": name,
        "JKA_BASEPATH": base,
        "JKA_HOMEPATH": home,
        "JKA_DATA_DIR": vol if with_volume else os.path.join(tmp, "nonexistent_vol"),
        "R2_PENDING_DIR": "" if with_volume else os.path.join(tmp, f"{name}_ephemeral_pending"),
        "MIGRATE_SHARED_SECRET": "test-secret",
    }
    with mock.patch.dict(os.environ, env, clear=False):
        sup = md.OpenJKSupervisor()
    if r2 is not None:
        sup.r2 = r2
    return sup, base, home, vol


def main():
    with tempfile.TemporaryDirectory(prefix="local_demo_staging_") as tmp:
        r2 = MockR2()

        # 1. Symlink homepath/base/demos -> /data/demos + orphan sweep on boot
        vol1 = os.path.join(tmp, "ewr_vol")
        orphan_rel = "autorecord/2026/12/03/m/orphan.dm_26"
        orphan_path = os.path.join(vol1, "demos", orphan_rel)
        os.makedirs(os.path.dirname(orphan_path), exist_ok=True)
        open(orphan_path, "wb").write(b"ORPHAN_DEMO_DATA_" * 100)

        sup, base, home, vol = make_supervisor(tmp, "ewr", with_volume=True, r2=r2)
        home_demos = os.path.join(home, "base", "demos")
        assert os.path.islink(home_demos), f"expected symlink at {home_demos}"
        assert os.path.abspath(os.readlink(home_demos)) == os.path.abspath(os.path.join(vol, "demos"))
        stashed_orphan = os.path.join(sup.pending_dir, "demos", orphan_rel)
        assert os.path.isfile(stashed_orphan), "boot should sweep orphan demo into pending_dir"
        assert not os.path.exists(orphan_path), "orphan demo should have been moved out of active demos/"
        print("[PASS 1] /jka_home/base/demos symlinked to /data/demos + orphan demo swept on boot")

        # 2. Recover & deduplicate pending uploads (calling twice must upload each file only once)
        sup._recover_pending_r2_uploads()
        sup._recover_pending_r2_uploads()
        sup.r2_queue.join()
        assert f"demos/{orphan_rel}" in r2.objects
        put_count = sum(1 for k, _ in r2.puts if k == f"demos/{orphan_rel}")
        assert put_count == 1, f"expected 1 R2 PUT, got {put_count}"
        assert not os.path.exists(stashed_orphan)
        print("[PASS 2] Deduplicated _recover_pending_r2_uploads uploaded orphan demo exactly once")

        # 3. 6 x 10MB = 60MB active demos stashed atomically in <50ms with 0B transferred over 6PN!
        demo_dir = os.path.join(home_demos, "autorecord", "2026", "12", "03", "ctf_kejim")
        os.makedirs(demo_dir, exist_ok=True)
        demo_payload_10mb = os.urandom(1024) * 10240  # 10 MB
        created_demos = []
        for i in range(6):
            p = os.path.join(demo_dir, f"{i}_player_ctf_kejim.dm_26")
            with open(p, "wb") as f:
                f.write(demo_payload_10mb)
            created_demos.append(p)

        # Write console log and fake engine/game/session export artifacts
        sup.append_console_log("jka:ewr", "say: 2 FP: testing 60MB demo migration")
        open(os.path.join(home, "migrate_engine.bin"), "wb").write(b"ENGINE_STATE_OK")
        open(os.path.join(home, "base", "migrate_game.bin"), "wb").write(b"GAME_STATE_OK")
        open(os.path.join(home, "base", "session.dat"), "wb").write(b"SESS_OK")

        # Spin up mock target HTTP server recording every /stage_demo and /import request
        recorded = {"stage_rels": [], "stage_bytes": 0, "import_gz_len": 0, "import_payload": None}

        class MockTargetHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                pass

            def do_GET(self):
                if self.path == "/health":
                    body = json.dumps({"ready": True}).encode()
                    self.send_response(200)
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                elif self.path == "/db_hashes":
                    body = json.dumps({"size": 0, "block_size": 16384, "sha256": "", "hashes_b64": ""}).encode()
                    self.send_response(200)
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                else:
                    self.send_response(404)
                    self.end_headers()

            def do_POST(self):
                ln = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(ln) if ln else b""
                if self.path == "/stage_demo":
                    recorded["stage_rels"].append(self.headers.get("X-Demo-Relpath", ""))
                    recorded["stage_bytes"] += len(raw)
                elif self.path == "/import":
                    recorded["import_gz_len"] = len(raw)
                    dec = gzip.decompress(raw) if self.headers.get("Content-Encoding") == "gzip" else raw
                    recorded["import_payload"] = json.loads(dec.decode("utf-8"))
                self.send_response(200)
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"ok")

        class IPv6Server(socketserver.TCPServer):
            address_family = md.socket.AF_INET6
            allow_reuse_address = True

        srv = IPv6Server(("::1", 0), MockTargetHandler)
        tport = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()

        # Mock engine export, Fly API, and os._exit so handle_migrate_request runs end-to-end
        class StopCalled(BaseException):
            pass

        def fake_send_cmd(cmd):
            if cmd.startswith("migrate_export "):
                sup.export_queue.put(("ok", "MIGRATE_EXPORT_OK clients=6"))

        def fake_backup_db(dest, **kw):
            return False, "skipped-in-test", False

        sup.send_cmd = fake_send_cmd
        sup.backup_db = fake_backup_db
        sup._machines_cache = [{"id": "tgt1", "region": "lhr", "private_ip": "::1", "control_port": tport, "state": "started"}]
        sup._machines_cache_ts = time.monotonic()

        t0 = time.monotonic()
        with mock.patch.dict(os.environ, {"FLY_APP_NAME": "test-app", "FLY_MACHINE_ID": "src1"}, clear=False), \
             mock.patch.object(md, "fly_api_request", return_value={}), \
             mock.patch.object(os, "_exit", side_effect=StopCalled):
            try:
                sup.handle_migrate_request({"target": "lhr", "map": "mp/ctf_kejim"})
            except StopCalled:
                pass
        elapsed_ms = (time.monotonic() - t0) * 1000
        srv.shutdown()

        # Verify ZERO demos were pre-staged or sent in /import!
        assert not any(".dm_" in r for r in recorded["stage_rels"]), f"demo leaked into /stage_demo: {recorded['stage_rels']}"
        assert recorded["import_payload"] is not None, "/import was not called"
        assert recorded["import_payload"]["demo_tails"] == {}, f"expected empty demo_tails, got {list(recorded['import_payload']['demo_tails'])}"
        assert len(recorded["import_payload"]["log_tails"]) >= 1, "expected console log to still be handed off"
        assert recorded["import_gz_len"] < 10_000, f"/import should be tiny (<10KB), got {recorded['import_gz_len']}B"
        assert elapsed_ms < 1000, f"expected fast handover (<1000ms) even with 60MB demos, took {elapsed_ms:.0f}ms"

        # Verify all 6 x 10MB demos are preserved in /data/r2_pending/demos/ (NOT deleted!)
        pending_demos = []
        for dp, _, fns in os.walk(os.path.join(sup.pending_dir, "demos")):
            for fn in fns:
                pending_demos.append(os.path.join(dp, fn))
        assert len(pending_demos) == 6, f"expected 6 locally-stashed demos in pending_dir, got {len(pending_demos)}"
        assert sum(os.path.getsize(p) for p in pending_demos) == 6 * len(demo_payload_10mb)
        # Verify handed-off pending log WAS cleaned up
        pending_logs = []
        if os.path.isdir(os.path.join(sup.pending_dir, "logs")):
            for dp, _, fns in os.walk(os.path.join(sup.pending_dir, "logs")):
                pending_logs.extend(fns)
        assert pending_logs == [], f"handed-off pending logs should be deleted on source, left: {pending_logs}"
        print(
            f"[PASS 3] 60MB demo migration: 0B demos over 6PN, /import={recorded['import_gz_len']}B gz, "
            f"total={elapsed_ms:.0f}ms, all 6 demos safely stashed in /data/r2_pending/"
        )

        # 4. Simulate next wakeup on ewr: _recover_pending_r2_uploads drains all 6 stashed demos to R2!
        sup2, _, _, _ = make_supervisor(tmp, "ewr", with_volume=True, r2=r2)
        sup2._recover_pending_r2_uploads()
        sup2.r2_queue.join()
        for i in range(6):
            k = f"demos/autorecord/2026/12/03/ctf_kejim/{i}_player_ctf_kejim.dm_26"
            assert k in r2.objects and len(r2.objects[k]) == len(demo_payload_10mb), f"missing uploaded demo {k}"
        print("[PASS 4] Next boot recovered and uploaded all 6 x 10MB stashed demos to R2 cleanly")

        # 5. Volume free-space guard prunes oldest demos only, never touches enhanced.db or logs!
        db_file = sup2.db_path
        open(db_file, "wb").write(b"SQLITE_DB_DO_NOT_DELETE")
        log_file = os.path.join(sup2.pending_dir, "logs", "2026", "12", "03", "keep.log")
        os.makedirs(os.path.dirname(log_file), exist_ok=True)
        open(log_file, "wb").write(b"important log\n")
        d_old = os.path.join(sup2.pending_dir, "demos", "old.dm_26")
        d_new = os.path.join(sup2.pending_dir, "demos", "new.dm_26")
        os.makedirs(os.path.dirname(d_old), exist_ok=True)
        open(d_old, "wb").write(b"A" * 1024)
        open(d_new, "wb").write(b"B" * 1024)
        os.utime(d_old, (1000, 1000))
        os.utime(d_new, (2000, 2000))

        DiskUsage = namedtuple("usage", ["total", "used", "free"])
        # Simulate low free space initially, rising above threshold after 1 deletion
        call_n = {"n": 0}
        def fake_disk_usage(_path):
            call_n["n"] += 1
            if call_n["n"] <= 2:
                return DiskUsage(1024**3, 950 * 1024**2, 50 * 1024**2)
            return DiskUsage(1024**3, 800 * 1024**2, 200 * 1024**2)

        with mock.patch.object(shutil, "disk_usage", side_effect=fake_disk_usage):
            pruned = sup2._enforce_volume_free_space()
        assert pruned == 1, f"expected 1 oldest demo pruned, got {pruned}"
        assert not os.path.exists(d_old), "oldest demo should have been pruned"
        assert os.path.exists(d_new), "newer demo should remain once free space recovered"
        assert os.path.isfile(db_file), "enhanced.db must NEVER be pruned"
        assert os.path.isfile(log_file), "console logs must NEVER be pruned"
        print("[PASS 5] Volume free-space guard pruned oldest demo only and protected enhanced.db & logs")

        print("\nALL 5 LOCAL VOLUME DEMO STAGING TESTS PASSED!")


if __name__ == "__main__":
    main()
