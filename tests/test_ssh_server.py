"""Tests for Phase 1: config validation and async SSH server behavior."""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Sequence

import asyncssh
import pytest

from backrooms.config import ServerConfig
from backrooms.ssh_server import (
    CredentialAttempt,
    load_or_generate_host_key,
    start_server,
)


def _get_bound_port(acceptor: asyncssh.SSHAcceptor) -> int:
    return int(acceptor.get_port())


async def _try_password_login(
    port: int,
    username: str,
    passwords: Sequence[str],
) -> tuple[bool, str]:
    """Attempt SSH login using one password per connection or via client callback."""
    password_iter = iter(passwords)

    class _MultiPassClient(asyncssh.SSHClient):
        def password_auth_requested(self) -> str:
            return next(password_iter)

    async with asyncssh.connect(
        "127.0.0.1",
        port=port,
        username=username,
        client_factory=_MultiPassClient,
        known_hosts=None,
        client_keys=None,
        preferred_auth="password",
    ) as conn:
        result = await conn.run("exit\n", check=False)
        return True, result.stdout or ""


def test_config_rejects_invalid_values() -> None:
    with pytest.raises(ValueError, match="port"):
        ServerConfig(port=70000)

    with pytest.raises(ValueError, match="auth_attempts"):
        ServerConfig(auth_attempts=0)

    with pytest.raises(ValueError, match="max_connections"):
        ServerConfig(max_connections=0)


def test_host_key_persists_to_disk(tmp_path: Path) -> None:
    key_path = tmp_path / "host_key"
    first = load_or_generate_host_key(key_path)
    second = load_or_generate_host_key(key_path)

    assert key_path.exists()
    assert first.export_public_key() == second.export_public_key()


async def test_accepts_login_on_nth_attempt() -> None:
    recorded: list[CredentialAttempt] = []
    config = ServerConfig(host="127.0.0.1", port=0, auth_attempts=3)
    server = await start_server(config, on_attempt=recorded.append)

    async with server:
        port = _get_bound_port(server)
        ok, stdout = await _try_password_login(
            port,
            username="root",
            passwords=["wrong1", "wrong2", "123456"],
        )

    assert ok is True
    assert "Welcome to Ubuntu" in stdout
    assert len(recorded) == 3
    assert [a.accepted for a in recorded] == [False, False, True]
    assert [a.password for a in recorded] == ["wrong1", "wrong2", "123456"]
    assert all(a.username == "root" for a in recorded)
    assert all(a.attempt_number == idx for idx, a in enumerate(recorded, start=1))


async def test_accepts_first_attempt_when_configured() -> None:
    recorded: list[CredentialAttempt] = []
    config = ServerConfig(host="127.0.0.1", port=0, auth_attempts=1)
    server = await start_server(config, on_attempt=recorded.append)

    async with server:
        port = _get_bound_port(server)
        ok, _ = await _try_password_login(
            port,
            username="admin",
            passwords=["hunter2"],
        )

    assert ok is True
    assert len(recorded) == 1
    assert recorded[0].accepted is True


async def test_concurrent_connections_do_not_block_each_other() -> None:
    recorded: list[CredentialAttempt] = []
    config = ServerConfig(host="127.0.0.1", port=0, auth_attempts=2)
    server = await start_server(config, on_attempt=recorded.append)

    async with server:
        port = _get_bound_port(server)
        tasks = [
            _try_password_login(
                port,
                username=f"bot{i}",
                passwords=["guess1", "guess2"],
            )
            for i in range(5)
        ]
        results = await asyncio.gather(*tasks)

    assert all(ok for ok, _ in results)
    assert len(recorded) == 10
    assert sum(1 for a in recorded if a.accepted) == 5
