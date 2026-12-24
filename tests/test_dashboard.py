"""Tests for Phase 4: telemetry aggregation and Textual dashboard construction."""

from __future__ import annotations

from backrooms.config import ServerConfig
from backrooms.dashboard import BackroomsApp, TelemetryState
from backrooms.tarpit import TarpitPolicy, TarpitTracker


def test_tarpit_lru_bounds_memory() -> None:
    policy = TarpitPolicy(base_delay=0.1, repeat_step=0.5, max_delay=5.0, max_tracked_commands=3)
    tracker = TarpitTracker(policy=policy)

    for idx in range(50):
        tracker.next_delay(f"echo {idx}")

    assert len(tracker._command_counts) == 3


def test_telemetry_state_tracks_session_lifecycle() -> None:
    state = TelemetryState(max_recent_events=3)
    state.handle_event({"event": "auth_attempt", "peer_ip": "1.2.3.4", "username": "root", "accepted": False})
    state.handle_event({"event": "auth_attempt", "peer_ip": "1.2.3.4", "username": "root", "accepted": True})
    state.handle_event({"event": "session_start", "session_id": "s1", "peer_ip": "1.2.3.4", "username": "root"})
    state.handle_event(
        {
            "event": "command",
            "session_id": "s1",
            "peer_ip": "1.2.3.4",
            "username": "root",
            "command": "cd /backups",
            "cwd": "/backups",
            "depth": 1,
            "delay_seconds": 1.25,
            "total_delay_seconds": 1.25,
        }
    )

    assert state.total_auth_attempts == 2
    assert state.total_accepted == 1
    assert state.total_commands == 1
    assert state.total_wasted_seconds == 1.25
    assert state.max_depth == 1
    assert state.active_sessions["s1"].depth == 1
    assert len(state.recent_events) == 3  # bounded by maxlen

    state.handle_event({"event": "session_end", "session_id": "s1", "peer_ip": "1.2.3.4", "username": "root"})
    assert "s1" not in state.active_sessions


async def test_textual_app_starts_and_shuts_down_cleanly() -> None:
    config = ServerConfig(host="127.0.0.1", port=0, auth_attempts=1)
    app = BackroomsApp(config)
    async with app.run_test() as pilot:
        await pilot.pause()
        assert app._server is not None
        assert app.query_one("#banner-art") is not None
        assert app.query_one("#kpi-depth") is not None
