"""Tests for Phase 3: emulated shell, adaptive tarpit, and JSONL audit logger."""

from __future__ import annotations

import json
from pathlib import Path

import asyncssh
import pytest

from backrooms.config import ServerConfig
from backrooms.logger import AuditLogger
from backrooms.shell import ShellSession
from backrooms.ssh_server import start_server
from backrooms.tarpit import TarpitPolicy, TarpitTracker
from backrooms.vfs import VirtualFS


def test_shell_basic_navigation_and_identity() -> None:
    vfs = VirtualFS(global_seed="shell-seed")
    tracker = TarpitTracker(policy=TarpitPolicy(base_delay=0.0, max_delay=0.0))
    shell = ShellSession(username="root", vfs=vfs, tarpit=tracker)

    assert shell.execute("pwd").output == "/home\n"
    assert shell.execute("whoami").output == "root\n"
    assert "uid=0(root)" in shell.execute("id").output
    assert "Linux" in shell.execute("uname -a").output

    shell.execute("cd /backups")
    assert shell.execute("pwd").output == "/backups\n"

    listing = shell.execute("ls -la").output
    assert "total " in listing
    assert "." in listing

    shell.execute("cd ..")
    assert shell.execute("pwd").output == "/\n"


def test_shell_cat_reads_virtual_file_and_handles_missing() -> None:
    vfs = VirtualFS(global_seed="cat-seed")
    tracker = TarpitTracker(policy=TarpitPolicy(base_delay=0.0, max_delay=0.0))
    shell = ShellSession(username="deploy", vfs=vfs, tarpit=tracker)

    shell.execute("cd /backups")
    files = [n for n in vfs.list_dir("/backups") if not n.is_dir]
    assert files

    res = shell.execute(f"cat {files[0].name}")
    assert len(res.output) > 0
    assert "No such file" not in res.output

    missing = shell.execute("cat does_not_exist.env")
    assert "No such file or directory" in missing.output


def test_shell_blocks_command_injection_payloads(tmp_path: Path) -> None:
    marker = tmp_path / "pwned"
    vfs = VirtualFS(global_seed="safe-seed")
    tracker = TarpitTracker(policy=TarpitPolicy(base_delay=0.0, max_delay=0.0))
    shell = ShellSession(username="root", vfs=vfs, tarpit=tracker)

    for payload in [
        f"ls; touch {marker}",
        f"$(touch {marker})",
        f"`touch {marker}`",
        "rm -rf /",
    ]:
        _ = shell.execute(payload)

    assert not marker.exists()


def test_tarpit_escalates_on_repeats_and_large_files() -> None:
    policy = TarpitPolicy(
        base_delay=0.5,
        repeat_step=1.0,
        large_file_threshold=100_000,
        large_file_penalty=2.0,
        max_delay=3.0,
    )
    tracker = TarpitTracker(policy=policy)

    d1 = tracker.next_delay("ls")
    d2 = tracker.next_delay("ls")
    d3 = tracker.next_delay("ls")
    d4 = tracker.next_delay("ls")
    d_large = tracker.next_delay("cat dump.sql", target_size=500_000)

    assert d1 == pytest.approx(0.5)
    assert d2 == pytest.approx(1.5)
    assert d3 == pytest.approx(2.5)
    assert d4 == pytest.approx(3.0)  # capped at max_delay
    assert d_large == pytest.approx(2.5)
    assert tracker.total_delay_seconds == pytest.approx(10.0)


def test_audit_logger_writes_valid_jsonl_and_notifies_listener(tmp_path: Path) -> None:
    log_path = tmp_path / "logs" / "audit.jsonl"
    seen: list[dict[str, object]] = []
    audit = AuditLogger(path=log_path)
    audit.add_listener(seen.append)

    audit.log("command", session_id="abc", command="ls -la", depth=2)

    lines = log_path.read_text(encoding="utf-8").strip().splitlines()
    assert len(lines) == 1
    parsed = json.loads(lines[0])
    assert parsed["event"] == "command"
    assert parsed["command"] == "ls -la"
    assert parsed["depth"] == 2
    assert len(seen) == 1


async def test_ssh_exec_logs_jsonl_events(tmp_path: Path) -> None:
    log_path = tmp_path / "audit.jsonl"
    config = ServerConfig(
        host="127.0.0.1",
        port=0,
        auth_attempts=1,
        audit_log_path=log_path,
        tarpit_base_delay=0.0,
        tarpit_max_delay=0.0,
    )
    server = await start_server(config)

    async with server:
        port = int(server.get_port())
        async with asyncssh.connect(
            "127.0.0.1",
            port=port,
            username="root",
            password="secret",
            known_hosts=None,
            client_keys=None,
        ) as conn:
            result = await conn.run("ls /backups", check=False)

    assert result.stdout is not None and len(result.stdout.strip()) > 0
    events = [json.loads(line)["event"] for line in log_path.read_text(encoding="utf-8").splitlines()]
    assert "auth_attempt" in events
    assert "session_start" in events
    assert "command" in events
    assert "session_end" in events
