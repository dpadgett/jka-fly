#!/usr/bin/env python3
"""Unit tests for single-active-VM safeguards in migrate_daemon.py."""

import os
import sys
import tempfile
import time
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import migrate_daemon as md


def _make_supervisor(region: str, machine_id: str, tmpdir: str) -> md.OpenJKSupervisor:
    os.environ["FLY_APP_NAME"] = "test-app"
    os.environ["FLY_MACHINE_ID"] = machine_id
    os.environ["FLY_REGION"] = region
    os.environ["FLY_API_TOKEN"] = "FlyV1 test-token"
    os.environ["JKA_BASEPATH"] = os.path.join(tmpdir, "base_" + machine_id)
    os.environ["JKA_HOMEPATH"] = os.path.join(tmpdir, "home_" + machine_id)
    os.environ["JKA_DATA_DIR"] = os.path.join(tmpdir, "vol_" + machine_id)
    os.makedirs(os.environ["JKA_DATA_DIR"], exist_ok=True)
    os.environ["IDLE_SLEEP_SECONDS"] = "0"
    os.environ["WT_ENABLED"] = "0"
    sup = md.OpenJKSupervisor()
    sup.stopped_with: list[int] = []
    sup._exit_fn = lambda code: sup.stopped_with.append(code)
    return sup


def test_startup_yields_to_live_non_primary_peer() -> None:
    """If lhr is already LIVE, ewr starting up must yield to STANDBY (never steal from live lhr)."""
    machines = [
        {"id": "m_ewr", "region": "ewr", "state": "starting", "private_ip": "fdaa::1", "control_port": 29071},
        {"id": "m_lhr", "region": "lhr", "state": "started", "private_ip": "fdaa::2", "control_port": 29071},
    ]
    with mock.patch.dict(os.environ, {"FLY_MACHINE_ID": "m_ewr", "FLY_REGION": "ewr"}), \
         mock.patch.object(md, "STARTUP_TIEBREAK_DELAY_S", 0.01), \
         mock.patch.object(md, "list_game_machines", return_value=machines), \
         mock.patch.object(md, "query_peer_health", return_value={"standby": False, "ready": True, "human_players": 6}):
        assert md.another_machine_is_running() is True
    print("[PASS 1] ewr yields to already-live lhr (no disruption to live match)")


def test_simultaneous_cold_boot_tiebreak() -> None:
    """Simultaneous cold boot (e.g. `flyctl deploy`): ewr wins LIVE, lhr yields to STANDBY."""
    machines = [
        {"id": "m_ewr", "region": "ewr", "state": "starting", "private_ip": "fdaa::1", "control_port": 29071},
        {"id": "m_lhr", "region": "lhr", "state": "starting", "private_ip": "fdaa::2", "control_port": 29071},
    ]
    with mock.patch.object(md, "STARTUP_TIEBREAK_DELAY_S", 0.01), \
         mock.patch.object(md, "list_game_machines", return_value=machines), \
         mock.patch.object(md, "query_peer_health", return_value=None):
        with mock.patch.dict(os.environ, {"FLY_MACHINE_ID": "m_ewr", "FLY_REGION": "ewr"}):
            ewr_standby = md.another_machine_is_running()
        with mock.patch.dict(os.environ, {"FLY_MACHINE_ID": "m_lhr", "FLY_REGION": "lhr"}):
            lhr_standby = md.another_machine_is_running()
    assert ewr_standby is False, f"expected ewr to win LIVE, got standby={ewr_standby}"
    assert lhr_standby is True, f"expected lhr to yield STANDBY, got standby={lhr_standby}"
    print("[PASS 2] Simultaneous cold boot tie-break: ewr boots LIVE, lhr boots STANDBY")


def test_orphan_standby_auto_stop_and_prepare_reset() -> None:
    """Orphan standby auto-stops after timeout, but resets if /prepare or /stage_db activity arrives."""
    with tempfile.TemporaryDirectory(prefix="safeguard_sb_") as tmp:
        sup = _make_supervisor("lhr", "m_lhr", tmp)
        sup.standby = True
        sup.standby_last_activity_ts = time.monotonic() - 5.0

        api_calls: list[tuple[str, str]] = []
        with mock.patch.object(md, "STANDBY_IDLE_TIMEOUT_S", 10.0), \
             mock.patch.object(md, "fly_api_request", side_effect=lambda m, p, **kw: api_calls.append((m, p))):
            # Before timeout: should NOT stop
            assert sup._check_orphan_standby_once() is False
            assert sup.stopped_with == []

            # Simulate timeout elapsed, but then /stage_demo refreshes activity
            sup.standby_last_activity_ts = time.monotonic() - 20.0
            ok_st, _ = sup.handle_stage_demo("demos/autorecord/test.dm_26", 0, b"hello")
            assert ok_st is True
            assert sup._check_orphan_standby_once() is False
            assert sup.stopped_with == []

            # Now genuinely idle past timeout -> must self-stop via Fly API
            sup.standby_last_activity_ts = time.monotonic() - 20.0
            assert sup._check_orphan_standby_once() is True
            assert sup.stopped_with == [0]
            assert ("POST", "/apps/test-app/machines/m_lhr/stop") in api_calls
        sup.shutting_down = True
    print("[PASS 3] Orphan standby resets on migration staging and self-stops after timeout")


def test_split_brain_players_always_win_and_preserve_r2_db() -> None:
    """If both ewr (0 humans) and lhr (4 humans) are LIVE, ewr yields to lhr and never overwrites R2 DB."""
    with tempfile.TemporaryDirectory(prefix="safeguard_sb2_") as tmp:
        sup = _make_supervisor("ewr", "m_ewr", tmp)
        sup.standby = False
        sup.map_ready.set()
        sup.live_since_ts = time.monotonic() - 60.0

        machines = [
            {"id": "m_ewr", "region": "ewr", "state": "started", "private_ip": "fdaa::1", "control_port": 29071, "config": {"metadata": {}}},
            {"id": "m_lhr", "region": "lhr", "state": "started", "private_ip": "fdaa::2", "control_port": 29071, "config": {"metadata": {}}},
        ]
        api_calls: list[tuple[str, str]] = []
        r2_puts: list[str] = []
        sup.r2 = mock.Mock(enabled=True, put_bytes=lambda key, data, **kw: (r2_puts.append(key), True)[1])

        with mock.patch.object(md, "EXCLUSIVITY_LIVE_GRACE_S", 10.0), \
             mock.patch.object(md, "EXCLUSIVITY_CONFIRM_DELAY_S", 0.01), \
             mock.patch.object(md, "list_app_machines", return_value=machines), \
             mock.patch.object(md, "query_peer_health", return_value={"standby": False, "ready": True, "map_ready": True, "human_players": 4}), \
             mock.patch.object(sup, "_query_local_getstatus", return_value=(True, "\\mapname\\mp/ctf_kejim", [])), \
             mock.patch.object(md, "fly_api_request", side_effect=lambda m, p, **kw: api_calls.append((m, p))):
            assert sup._check_exclusivity_once() is True
            assert sup.stopped_with == [0]
            assert ("POST", "/apps/test-app/machines/m_ewr/stop") in api_calls
            assert not any(k.startswith("db/") for k in r2_puts), f"must not overwrite peer R2 DB: {r2_puts}"
        sup.shutting_down = True
    print("[PASS 4] Split-brain: 0-player ewr yields to 4-player lhr without touching R2 DB")


def test_split_brain_tie_ewr_wins_and_stops_stale_idle() -> None:
    """When both ewr and lhr have 0 players live + stale idle is up: ewr stays live & stops idle; lhr yields."""
    with tempfile.TemporaryDirectory(prefix="safeguard_sb3_") as tmp:
        ewr = _make_supervisor("ewr", "m_ewr", tmp)
        ewr.standby = False
        ewr.map_ready.set()
        ewr.live_since_ts = time.monotonic() - 60.0

        lhr = _make_supervisor("lhr", "m_lhr", tmp)
        lhr.standby = False
        lhr.map_ready.set()
        lhr.live_since_ts = time.monotonic() - 60.0

        machines = [
            {"id": "m_idle", "region": "ewr", "state": "started", "private_ip": "fdaa::9", "control_port": 29071, "config": {"metadata": {"jka_role": "idle"}}},
            {"id": "m_ewr", "region": "ewr", "state": "started", "private_ip": "fdaa::1", "control_port": 29071, "config": {"metadata": {}}},
            {"id": "m_lhr", "region": "lhr", "state": "started", "private_ip": "fdaa::2", "control_port": 29071, "config": {"metadata": {}}},
        ]
        ewr_api: list[tuple[str, str]] = []
        lhr_api: list[tuple[str, str]] = []

        with mock.patch.object(md, "EXCLUSIVITY_LIVE_GRACE_S", 10.0), \
             mock.patch.object(md, "EXCLUSIVITY_CONFIRM_DELAY_S", 0.01), \
             mock.patch.object(md, "list_app_machines", return_value=machines), \
             mock.patch.object(md, "query_peer_health", return_value={"standby": False, "ready": True, "map_ready": True, "human_players": 0}):
            with mock.patch.dict(os.environ, {"FLY_MACHINE_ID": "m_ewr", "FLY_REGION": "ewr"}), \
                 mock.patch.object(ewr, "_query_local_getstatus", return_value=(True, "\\mapname\\mp/ctf_kejim", [])), \
                 mock.patch.object(md, "fly_api_request", side_effect=lambda m, p, **kw: ewr_api.append((m, p))):
                assert ewr._check_exclusivity_once() is False
                assert ewr.stopped_with == []
                assert ("POST", "/apps/test-app/machines/m_idle/stop") in ewr_api

            with mock.patch.dict(os.environ, {"FLY_MACHINE_ID": "m_lhr", "FLY_REGION": "lhr"}), \
                 mock.patch.object(lhr, "_query_local_getstatus", return_value=(True, "\\mapname\\mp/ctf_kejim", [])), \
                 mock.patch.object(md, "fly_api_request", side_effect=lambda m, p, **kw: lhr_api.append((m, p))):
                assert lhr._check_exclusivity_once() is True
                assert lhr.stopped_with == [0]
                assert ("POST", "/apps/test-app/machines/m_lhr/stop") in lhr_api
        ewr.shutting_down = True
        lhr.shutting_down = True
    print("[PASS 5] Split-brain 0v0 tie: ewr stays live & stops stale idle; lhr yields and stops itself")


if __name__ == "__main__":
    test_startup_yields_to_live_non_primary_peer()
    test_simultaneous_cold_boot_tiebreak()
    test_orphan_standby_auto_stop_and_prepare_reset()
    test_split_brain_players_always_win_and_preserve_r2_db()
    test_split_brain_tie_ewr_wins_and_stops_stale_idle()
    print("\nALL 5 SINGLE-ACTIVE-VM SAFEGUARD TESTS PASSED!")
