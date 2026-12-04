#!/usr/bin/env python3
"""Comprehensive local end-to-end tests for idle_responder.py and migrate_daemon.py idle sleep/wake."""

import json
import os
import socket
import sys
import tempfile
import threading
import time
from unittest import mock

REPO_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, REPO_DIR)
import idle_responder as ir
import migrate_daemon as md


class MockR2:
    def __init__(self):
        self.enabled = True
        self.bucket = "idle-test-bucket"
        self.objects = {}

    def put_bytes(self, key, data, content_type="application/octet-stream", retries=3, payload_sha256="", meta=None):
        self.objects[key] = bytes(data)
        return True

    def get_bytes(self, key, retries=3, timeout=30.0):
        return self.objects.get(key)

    def head_meta(self, key, retries=2, timeout=10.0):
        return (key in self.objects), {}

    def delete_object(self, key):
        self.objects.pop(key, None)
        return True


def run_fake_jka_udp(port_out: list, players_ref: list, stop_ev: threading.Event):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", 0))
    s.settimeout(0.2)
    port_out.append(s.getsockname()[1])
    while not stop_ev.is_set():
        try:
            data, addr = s.recvfrom(4096)
        except socket.timeout:
            continue
        except OSError:
            break
        if data.startswith(b"\xff\xff\xff\xffgetstatus"):
            info = (
                r"\version\JAmp: v1.0.1.0 linux-i386\protocol\26\mapname\mp/ctf_ns_streets"
                r"\sv_location\lhr\sv_hostname\^5Hyper^4space ^7[^5LON^7] ^1| ^7jactf.com"
                r"\sv_maxclients\32\sv_fps\125\gamename\base_enhanced"
            )
            plines = "".join(f'0 50 "{p}"\n' for p in players_ref)
            s.sendto(b"\xff\xff\xff\xffstatusResponse\n" + info.encode() + b"\n" + plines.encode(), addr)
        elif data.startswith(b"\xff\xff\xff\xffgetinfo"):
            info = (
                r"\autodemo\1\fdisable\1\wdisable\0\truejedi\0\needpass\0\gametype\8"
                r"\sv_maxclients\30\g_humanplayers\0\clients\0\mapname\mp/ctf_ns_streets"
                r"\hostname\^5Hyper^4space ^7[^5LON^7] ^1| ^7jactf.com\protocol\26"
            )
            s.sendto(b"\xff\xff\xff\xffinfoResponse\n" + info.encode(), addr)
    s.close()


def main():
    # 1. Idle responder OOB getstatus/getinfo formatting + anti-false-wake checks
    with mock.patch.dict(os.environ, {"JKA_RCON_PASSWORD": "secretpw", "IDLE_HEARTBEATS": "0"}, clear=False):
        idle = ir.IdleResponder()

    wake_calls = []
    idle.trigger_wake = lambda reason, peer="", target_region="": (wake_calls.append((reason, peer, target_region)) or True)

    st_reply = idle.handle_udp_packet(b"\xff\xff\xff\xffgetstatus chal99\n", ("1.2.3.4", 12345))
    assert st_reply and st_reply.startswith(b"\xff\xff\xff\xffstatusResponse\n")
    assert b"\\challenge\\chal99" in st_reply
    assert b"\\protocol\\26" in st_reply
    assert b"\\mapname\\mp/ctf_kejim" in st_reply
    assert st_reply.endswith(b"\n") and len(st_reply.splitlines()) == 2  # 0 players

    info_reply = idle.handle_udp_packet(b"\xff\xff\xff\xffgetinfo chal88\n", ("1.2.3.4", 12345))
    assert info_reply and info_reply.startswith(b"\xff\xff\xff\xffinfoResponse\n")
    assert b"\\challenge\\chal88" in info_reply
    assert b"\\clients\\0" in info_reply and b"\\g_humanplayers\\0" in info_reply
    assert b"\\sv_maxclients\\30" in info_reply

    # Null-terminated, \x02-prefixed (ASE/Q3), and \r-prefixed getinfo/getstatus must all work!
    assert idle.handle_udp_packet(b"\xff\xff\xff\xffgetinfo\x00", ("1.2.3.4", 12345)).startswith(b"\xff\xff\xff\xffinfoResponse\n")
    st_nul = idle.handle_udp_packet(b"\xff\xff\xff\xffgetstatus\x00", ("1.2.3.4", 12345))
    assert st_nul and st_nul.startswith(b"\xff\xff\xff\xffstatusResponse\n")
    st_stx = idle.handle_udp_packet(b"\xff\xff\xff\xff\x02getstatus\n", ("1.2.3.4", 12345))
    assert st_stx and st_stx.startswith(b"\xff\xff\xff\xffstatusResponse\n")
    info_cr = idle.handle_udp_packet(b"\xff\xff\xff\xff\rgetinfo\x00", ("1.2.3.4", 12345))
    assert info_cr and info_cr.startswith(b"\xff\xff\xff\xffinfoResponse\n")
    # Oversized status_infostring (>1023B) must prepend \challenge\ and truncate cleanly on \key\value boundaries
    idle.state["status_infostring"] = "".join(f"\\k{i}\\val{i:04d}" for i in range(120))
    st_big = idle.handle_udp_packet(b"\xff\xff\xff\xffgetstatus c123\n", ("1.2.3.4", 12345))
    info_line = st_big.decode("latin1").splitlines()[1]
    assert len(info_line) <= 1023 and info_line.startswith("\\challenge\\c123\\")
    assert len(info_line.lstrip("\\").split("\\")) % 2 == 0, "odd key/value count after truncation!"
    idle.state = ir.build_default_idle_state()

    # Non-OOB packets (e.g. All-Seeing Eye "ping" probe) reply with 14B \xff\xff\xff\xffdisconnect (OpenJK SV_PacketEvent) & NEVER wake!
    assert idle.handle_udp_packet(b"ping", ("9.9.9.9", 5555)) == b"\xff\xff\xff\xffdisconnect"
    assert idle.handle_udp_packet(b"\x00\x00\x00\x00\x01\x02", ("9.9.9.9", 5555)) == b"\xff\xff\xff\xffdisconnect"
    assert idle.handle_udp_packet(b"\xc0\x00\x00\x00\x01" + b"\x00" * 100, ("9.9.9.9", 5555)) == b"\xff\xff\xff\xffdisconnect"  # < 1200B
    assert idle.handle_udp_packet(b"", ("9.9.9.9", 5555)) is None
    assert idle.handle_udp_packet(b"\xff\xff\xff\xffrcon wrongpw status\n", ("9.9.9.9", 5555)) is None
    assert wake_calls == [], f"false wake triggered: {wake_calls}"
    print("[PASS 1] getstatus/getinfo/ASE-disconnect replies match OpenJK format; non-OOB/wrong-rcon/short-QUIC never wake")

    # 2. Rate limiting blocks query & disconnect floods without crashing or waking
    idle.limiter = ir.LeakyBucketLimiter(per_ip_burst=3.0, per_ip_rate=0.0, global_burst=100.0, global_rate=100.0)
    got = [idle.handle_udp_packet(b"\xff\xff\xff\xffgetinfo x\n", ("5.5.5.5", 9999)) for _ in range(5)]
    assert sum(1 for r in got if r is not None) == 3, f"expected 3 allowed, got {sum(1 for r in got if r)}"
    idle.disconnect_limiter = ir.LeakyBucketLimiter(per_ip_burst=2.0, per_ip_rate=0.0, global_burst=100.0, global_rate=100.0)
    got_d = [idle.handle_udp_packet(b"ping", ("5.5.5.6", 9999)) for _ in range(4)]
    assert sum(1 for r in got_d if r == b"\xff\xff\xff\xffdisconnect") == 2
    assert idle.stats["dropped_ratelimit"] == 4
    assert wake_calls == []
    print("[PASS 2] Per-IP leaky bucket rate-limits getinfo/getstatus and disconnect ping floods")

    # 3. Valid wake triggers: getchallenge, QUIC v1 Initial (>=1200B), authorized rcon
    assert idle.handle_udp_packet(b"\xff\xff\xff\xffgetchallenge 0\n", ("2.2.2.2", 29070)) is None
    assert idle.handle_udp_packet(b"\xc0\x00\x00\x00\x01" + b"\x00" * 1195, ("3.3.3.3", 54321)) is None
    rcon_reply = idle.handle_udp_packet(b"\xff\xff\xff\xffrcon secretpw status\n", ("4.4.4.4", 29070))
    assert rcon_reply and b"waking up" in rcon_reply
    assert [c[0] for c in wake_calls] == ["getchallenge", "quic-initial", "rcon"], f"unexpected wakes: {wake_calls}"
    print("[PASS 3] getchallenge, QUIC v1 Initial (1200B), and authorized rcon all trigger wake cleanly")

    # 4. Machine role filtering: migrate_daemon ignores jka_role=idle for standby detection & region list
    fleet = [
        {"id": "m_ewr", "region": "ewr", "state": "stopped", "private_ip": "::1", "config": {"metadata": {}}},
        {"id": "m_lhr", "region": "lhr", "state": "stopped", "private_ip": "::1", "config": {"metadata": {}}},
        {"id": "m_idle", "region": "ewr", "state": "started", "private_ip": "::1", "config": {"metadata": {"jka_role": "idle"}}},
    ]
    with mock.patch.dict(os.environ, {"FLY_APP_NAME": "test-app", "FLY_API_TOKEN": "tok", "FLY_MACHINE_ID": "m_ewr"}, clear=False), \
         mock.patch.object(md, "fly_api_request", return_value=(200, fleet)):
        assert md.another_machine_is_running() is False, "idle responder must NOT trigger standby boot!"
        assert [m["id"] for m in md.list_game_machines()] == ["m_ewr", "m_lhr"]
        assert md.find_idle_machine()["id"] == "m_idle"
    print("[PASS 4] migrate_daemon ignores jka_role=idle in standby check, region list, and migration targets")

    # 5. Full end-to-end sleep handoff (migrate_daemon -> idle_responder) & wake handoff (idle_responder -> game)
    with tempfile.TemporaryDirectory(prefix="idle_e2e_") as tmp:
        r2 = MockR2()
        port_holder = []
        players_ref = ["^7FP", "elo BOT"]
        stop_ev = threading.Event()
        t_jka = threading.Thread(target=run_fake_jka_udp, args=(port_holder, players_ref, stop_ev), daemon=True)
        t_jka.start()
        while not port_holder:
            time.sleep(0.01)
        jka_port = port_holder[0]

        # Start real idle responder HTTP control server on ephemeral IPv6 port
        idle2 = ir.IdleResponder()
        idle2.ready = True
        idle_srv = ir.IPv6ThreadingHTTPServer(("::1", 0), ir.make_handler(idle2))
        idle_ctrl_port = idle_srv.server_address[1]
        threading.Thread(target=idle_srv.serve_forever, daemon=True).start()

        env = {
            "FLY_REGION": "lhr",
            "FLY_APP_NAME": "test-app",
            "FLY_MACHINE_ID": "m_lhr",
            "FLY_API_TOKEN": "tok",
            "JKA_BASEPATH": os.path.join(tmp, "base"),
            "JKA_HOMEPATH": os.path.join(tmp, "home"),
            "JKA_DATA_DIR": os.path.join(tmp, "vol"),
            "JKA_UDP_PORT": str(jka_port),
            "IDLE_SLEEP_SECONDS": "0",
            "MIGRATE_SHARED_SECRET": md.MIGRATE_TOKEN,
        }
        os.makedirs(env["JKA_BASEPATH"], exist_ok=True)
        os.makedirs(env["JKA_HOMEPATH"], exist_ok=True)
        os.makedirs(env["JKA_DATA_DIR"], exist_ok=True)

        with mock.patch.dict(os.environ, env, clear=False):
            sup = md.OpenJKSupervisor()
        sup.r2 = r2
        sup._udp_ip = "127.0.0.1"
        sup.backup_db = lambda *a, **kw: (True, "unchanged", True)

        fleet2 = [
            {"id": "m_ewr", "region": "ewr", "state": "stopped", "private_ip": "::1", "control_port": 29071, "config": {"metadata": {}}},
            {"id": "m_lhr", "region": "lhr", "state": "started", "private_ip": "::1", "control_port": 29071, "config": {"metadata": {}}},
            {"id": "m_idle", "region": "ewr", "state": "stopped", "private_ip": "::1", "control_port": idle_ctrl_port, "config": {"metadata": {"jka_role": "idle"}}},
        ]
        api_calls = []
        def fake_fly_api(method, path, body=None, timeout=15.0):
            api_calls.append((method, path))
            if method == "GET" and path.endswith("/machines"):
                return 200, fleet2
            return 200, {}

        # 5a. Must REFUSE to sleep while human player FP is connected!
        with mock.patch.dict(os.environ, env, clear=False), \
             mock.patch.object(md, "fly_api_request", side_effect=fake_fly_api):
            ok, msg = sup._enter_idle_sleep(reason="test")
        assert not ok and "1 human player" in msg, f"expected refuse with human connected, got ok={ok} msg={msg}"
        print("[PASS 5a] Game server refused to sleep while human player (^7FP) was connected")

        # 5b. Human disconnects, ONLY elo BOT remains -> MUST allow sleep handoff!
        players_ref[:] = ["elo BOT"]
        class SelfStopped(BaseException):
            pass

        with mock.patch.dict(os.environ, env, clear=False), \
             mock.patch.object(md, "fly_api_request", side_effect=fake_fly_api), \
             mock.patch.object(os, "_exit", side_effect=SelfStopped):
            try:
                sup._enter_idle_sleep(reason="test-empty")
            except SelfStopped:
                pass

        assert ("POST", "/apps/test-app/machines/m_idle/start") in api_calls, f"idle not started: {api_calls}"
        assert ("POST", "/apps/test-app/machines/m_lhr/stop") in api_calls, f"lhr not stopped: {api_calls}"
        assert md.IDLE_STATE_R2_KEY in r2.objects, "config/idle_state.json not saved to R2"
        # Idle responder should now mirror lhr's exact map & hostname!
        st2 = idle2.handle_udp_packet(b"\xff\xff\xff\xffgetstatus z1\n", ("8.8.8.8", 29070))
        assert b"mp/ctf_ns_streets" in st2 and b"LON" in st2, f"idle did not adopt lhr state: {st2}"
        assert idle2.state["wake_region"] == "lhr"
        print("[PASS 5b] Empty (+ ignored elo BOT) game server handed off state to idle responder & stopped itself")

        # 5c. GeoIP nearest-region wake: even though last wake_region=lhr, a US player wakes ewr, and an EU player wakes lhr!
        sup_health_srv = md.IPv6ThreadingHTTPServer(("::1", 0), md.make_handler(sup))
        sup_ctrl_port = sup_health_srv.server_address[1]
        sup.engine_ready.set()
        sup.map_ready.set()
        threading.Thread(target=sup_health_srv.serve_forever, daemon=True).start()

        wake_api_calls = []
        fleet3 = [
            {"id": "m_ewr", "region": "ewr", "state": "stopped", "private_ip": "::1", "control_port": sup_ctrl_port, "config": {"metadata": {}}},
            {"id": "m_lhr", "region": "lhr", "state": "stopped", "private_ip": "::1", "control_port": sup_ctrl_port, "config": {"metadata": {}}},
            {"id": "m_idle", "region": "ewr", "state": "started", "private_ip": "::1", "control_port": idle_ctrl_port, "config": {"metadata": {"jka_role": "idle"}}},
        ]
        def fake_idle_fly_api(method, path, body=None, timeout=15.0):
            wake_api_calls.append((method, path))
            if method == "GET" and path.endswith("/machines"):
                return 200, fleet3
            return 200, {}

        # Test US player IP (mocked city coords in NYC) waking m_ewr even though last active region was lhr!
        idle2.handoff_received_at = 0.0
        idle2.geo.lookup_coords = lambda ip: (40.71, -74.00, "mock:US/NYC") if ip == "198.41.0.4" else (52.23, 21.01, "mock:PL/Warsaw")
        stopped_ev = threading.Event()
        with mock.patch.dict(os.environ, {"FLY_APP_NAME": "test-app", "FLY_MACHINE_ID": "m_idle", "FLY_API_TOKEN": "tok"}, clear=False), \
             mock.patch.object(ir, "fly_api_request", side_effect=fake_idle_fly_api), \
             mock.patch.object(os, "_exit", side_effect=lambda code: (stopped_ev.set(), (_ for _ in ()).throw(SelfStopped()))):
            try:
                idle2._wake_worker("getchallenge", "198.41.0.4:29070", "")
            except SelfStopped:
                pass

        assert stopped_ev.is_set(), "idle responder should have stopped itself after game server map_ready=True"
        assert ("POST", "/apps/test-app/machines/m_ewr/start") in wake_api_calls, f"expected NA player to wake ewr, got: {wake_api_calls}"
        assert ("POST", "/apps/test-app/machines/m_idle/stop") in wake_api_calls, f"idle not stopped: {wake_api_calls}"
        print("[PASS 5c] NA player woke closest region (ewr) even though last active region was lhr")

        # Test EU player IP waking m_lhr even when fallback wake_region=ewr!
        wake_api_calls.clear()
        idle2.state["wake_region"] = "ewr"
        idle2.waking = False
        idle2.shutting_down = False
        stopped_ev.clear()
        with mock.patch.dict(os.environ, {"FLY_APP_NAME": "test-app", "FLY_MACHINE_ID": "m_idle", "FLY_API_TOKEN": "tok"}, clear=False), \
             mock.patch.object(ir, "fly_api_request", side_effect=fake_idle_fly_api), \
             mock.patch.object(os, "_exit", side_effect=lambda code: (stopped_ev.set(), (_ for _ in ()).throw(SelfStopped()))):
            try:
                idle2._wake_worker("getchallenge", "193.0.14.129:29070", "")
            except SelfStopped:
                pass
        assert stopped_ev.is_set()
        assert ("POST", "/apps/test-app/machines/m_lhr/start") in wake_api_calls, f"expected EU player to wake lhr, got: {wake_api_calls}"
        print("[PASS 5d] EU player woke closest region (lhr) even though last active region was ewr")

        # 6. Multi-region Haversine picker tests (including future dfw/lax/fra expansion & fallback on private IP)
        multi_games = [
            {"id": "g_ewr", "region": "ewr"},
            {"id": "g_dfw", "region": "dfw"},
            {"id": "g_lax", "region": "lax"},
            {"id": "g_lhr", "region": "lhr"},
            {"id": "g_fra", "region": "fra"},
        ]
        geo = ir.GeoRegionResolver(db_path="/nonexistent")
        geo._lookup_city_api = lambda ip: {
            "1.1.1.1": (32.78, -96.80, "ip-api:US/Dallas"),
            "2.2.2.2": (34.05, -118.24, "ip-api:US/LA"),
            "3.3.3.3": (52.23, 21.01, "ip-api:PL/Warsaw"),
            "4.4.4.4": (51.50, -0.12, "ip-api:GB/London"),
            "5.5.5.5": (40.71, -74.00, "ip-api:US/NYC"),
        }.get(ip)
        for test_ip, expect_reg in (
            ("1.1.1.1", "dfw"),
            ("2.2.2.2", "lax"),
            ("3.3.3.3", "fra"),
            ("4.4.4.4", "lhr"),
            ("5.5.5.5", "ewr"),
            ("192.168.1.5", "ewr"),  # private IP -> fallback
        ):
            picked, detail = geo.pick_closest_machine(test_ip, multi_games, "ewr")
            assert picked["region"] == expect_reg, f"{test_ip} picked {picked['region']} ({detail}), expected {expect_reg}"
        print("[PASS 6] Multi-region Haversine geo-routing picked dfw/lax/fra/lhr/ewr accurately + private IP fallback")

        stop_ev.set()
        idle_srv.shutdown()
        sup_health_srv.shutdown()

    print("\nALL IDLE RESPONDER + SLEEP/WAKE E2E TESTS PASSED!")


if __name__ == "__main__":
    main()
