"""Asynchronous SSH server built on asyncssh with zero host command execution."""

from __future__ import annotations

import asyncio
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timezone
import logging
from pathlib import Path
from typing import Any
import uuid

import asyncssh

from backrooms.config import ServerConfig
from backrooms.geoip import GeoIPLookup
from backrooms.logger import AuditLogger
from backrooms.shell import ShellSession
from backrooms.tarpit import TarpitPolicy, TarpitTracker
from backrooms.vfs import VirtualFS

logger = logging.getLogger(__name__)


@dataclass(frozen=True, slots=True)
class CredentialAttempt:
    """Structured record of a single SSH password authentication attempt."""

    timestamp: datetime
    peer_ip: str
    peer_port: int
    username: str
    password: str
    attempt_number: int
    accepted: bool


AttemptCallback = Callable[[CredentialAttempt], None]


class BackroomsSSHServer(asyncssh.SSHServer):
    """SSH server that logs credentials and lets attackers in after N attempts."""

    def __init__(
        self,
        config: ServerConfig,
        audit_logger: AuditLogger,
        geoip: GeoIPLookup,
        on_attempt: AttemptCallback | None = None,
    ) -> None:
        self._config = config
        self._audit_logger = audit_logger
        self._geoip = geoip
        self._on_attempt = on_attempt
        self._peer_ip = "unknown"
        self._peer_port = 0
        self._attempt_count = 0

    def _schedule_geo_lookup(self) -> None:
        if not self._geoip.enabled or self._geoip.get_cached(self._peer_ip) is not None:
            return
        ip = self._peer_ip

        async def _resolve() -> None:
            info = await self._geoip.lookup(ip)
            self._audit_logger.log(
                "geo_resolved",
                peer_ip=info.ip,
                country_code=info.country_code,
                country=info.country,
                city=info.city,
                asn=info.asn,
            )

        try:
            loop = asyncio.get_running_loop()
            loop.create_task(_resolve())
        except RuntimeError:
            pass

    def connection_made(self, conn: asyncssh.SSHServerConnection) -> None:
        peername = conn.get_extra_info("peername")
        if isinstance(peername, tuple) and len(peername) >= 2:
            self._peer_ip = str(peername[0])
            self._peer_port = int(peername[1])
        self._schedule_geo_lookup()
        logger.info("SSH connection opened from %s:%d", self._peer_ip, self._peer_port)

    def connection_lost(self, exc: Exception | None) -> None:
        if exc is not None:
            logger.info(
                "SSH connection closed from %s:%d with error: %s",
                self._peer_ip,
                self._peer_port,
                exc,
            )
        else:
            logger.info("SSH connection closed from %s:%d", self._peer_ip, self._peer_port)

    def begin_auth(self, username: str) -> bool:
        return True

    def password_auth_supported(self) -> bool:
        return True

    def validate_password(self, username: str, password: str) -> bool:
        self._attempt_count += 1
        accepted = self._attempt_count >= self._config.auth_attempts

        attempt = CredentialAttempt(
            timestamp=datetime.now(timezone.utc),
            peer_ip=self._peer_ip,
            peer_port=self._peer_port,
            username=username,
            password=password,
            attempt_number=self._attempt_count,
            accepted=accepted,
        )

        geo = self._geoip.get_cached(attempt.peer_ip)
        self._audit_logger.log(
            "auth_attempt",
            peer_ip=attempt.peer_ip,
            peer_port=attempt.peer_port,
            country_code=geo.country_code if geo is not None else "??",
            username=attempt.username,
            password=attempt.password,
            attempt_number=attempt.attempt_number,
            accepted=attempt.accepted,
        )

        logger.info(
            "AUTH %s peer=%s:%d user=%r pass=%r attempt=%d/%d",
            "ACCEPTED" if accepted else "REJECTED",
            attempt.peer_ip,
            attempt.peer_port,
            attempt.username,
            attempt.password,
            attempt.attempt_number,
            self._config.auth_attempts,
        )

        if self._on_attempt is not None:
            self._on_attempt(attempt)

        return accepted


def load_or_generate_host_key(host_key_path: Path | None) -> asyncssh.SSHKey:
    """Load a persistent Ed25519 host key, or generate an ephemeral one in memory."""
    if host_key_path is None:
        return asyncssh.generate_private_key("ssh-ed25519")

    if host_key_path.exists():
        return asyncssh.read_private_key(str(host_key_path))

    host_key_path.parent.mkdir(parents=True, exist_ok=True)
    key = asyncssh.generate_private_key("ssh-ed25519")
    host_key_path.write_bytes(key.export_private_key())
    host_key_path.chmod(0o600)
    return key


def _crlf(text: str) -> str:
    return text.replace("\n", "\r\n")


async def handle_client_session(
    process: asyncssh.SSHServerProcess[str],
    *,
    vfs: VirtualFS,
    tarpit_policy: TarpitPolicy,
    audit_logger: AuditLogger,
) -> None:
    """Emulated SSH session handler backed by VirtualFS and adaptive tarpit.

    Handles both single exec commands (``ssh host cmd``) and interactive
    streams. Never executes commands on the host OS.
    """
    session_id = uuid.uuid4().hex[:12]
    username = process.get_extra_info("username") or "user"
    peername = process.get_extra_info("peername")
    peer_ip = str(peername[0]) if isinstance(peername, tuple) and len(peername) >= 1 else "unknown"

    tracker = TarpitTracker(policy=tarpit_policy)
    shell = ShellSession(username=username, vfs=vfs, tarpit=tracker)

    audit_logger.log(
        "session_start",
        session_id=session_id,
        peer_ip=peer_ip,
        username=username,
        cwd=shell.cwd,
    )

    try:
        process.stdout.write(
            "Welcome to Ubuntu 24.04.1 LTS (GNU/Linux 6.8.0-45-generic x86_64)\r\n\r\n"
        )

        if process.command is not None:
            command = process.command.strip()
            result = shell.execute(command)
            audit_logger.log(
                "command",
                session_id=session_id,
                peer_ip=peer_ip,
                username=username,
                command=command,
                cwd=result.cwd,
                depth=result.depth,
                delay_seconds=round(result.delay, 3),
                total_delay_seconds=round(tracker.total_delay_seconds, 3),
            )
            if result.delay > 0:
                await asyncio.sleep(result.delay)
            if result.output:
                process.stdout.write(_crlf(result.output))
            return

        process.stdout.write(shell.prompt)
        async for raw_line in process.stdin:
            command = raw_line.strip()
            result = shell.execute(command)
            if command:
                audit_logger.log(
                    "command",
                    session_id=session_id,
                    peer_ip=peer_ip,
                    username=username,
                    command=command,
                    cwd=result.cwd,
                    depth=result.depth,
                    delay_seconds=round(result.delay, 3),
                    total_delay_seconds=round(tracker.total_delay_seconds, 3),
                )
            if result.delay > 0:
                await asyncio.sleep(result.delay)
            if result.output:
                process.stdout.write(_crlf(result.output))
            if result.should_exit:
                break
            process.stdout.write(shell.prompt)
    except (asyncssh.BreakReceived, asyncssh.TerminalSizeChanged, ConnectionError):
        pass
    finally:
        audit_logger.log(
            "session_end",
            session_id=session_id,
            peer_ip=peer_ip,
            username=username,
            total_delay_seconds=round(tracker.total_delay_seconds, 3),
        )
        process.exit(0)


async def start_server(
    config: ServerConfig,
    on_attempt: AttemptCallback | None = None,
    audit_logger: AuditLogger | None = None,
    geoip: GeoIPLookup | None = None,
) -> asyncssh.SSHAcceptor:
    """Start the asyncssh listener with bounded connection concurrency."""
    host_key = load_or_generate_host_key(config.host_key_path)
    semaphore = asyncio.Semaphore(config.max_connections)
    vfs = VirtualFS(global_seed=config.global_seed)
    tarpit_policy = TarpitPolicy(
        base_delay=config.tarpit_base_delay,
        max_delay=config.tarpit_max_delay,
    )
    active_logger = audit_logger if audit_logger is not None else AuditLogger(path=config.audit_log_path)
    active_geoip = geoip if geoip is not None else GeoIPLookup(enabled=config.enable_geoip)

    async def _bounded_session(process: asyncssh.SSHServerProcess[str]) -> None:
        if semaphore.locked():
            process.exit(1)
            return
        async with semaphore:
            await handle_client_session(
                process,
                vfs=vfs,
                tarpit_policy=tarpit_policy,
                audit_logger=active_logger,
            )

    def _server_factory() -> BackroomsSSHServer:
        return BackroomsSSHServer(
            config=config,
            audit_logger=active_logger,
            geoip=active_geoip,
            on_attempt=on_attempt,
        )

    listen_kwargs: dict[str, Any] = {
        "server_host_keys": [host_key],
        "server_version": config.server_version,
        "process_factory": _bounded_session,
        "encoding": "utf-8",
        "errors": "replace",
    }

    acceptor = await asyncssh.create_server(
        _server_factory,
        config.host,
        config.port,
        **listen_kwargs,
    )
    logger.info(
        "backrooms listening on %s:%d (accept after %d attempt(s))",
        config.host,
        config.port,
        config.auth_attempts,
    )
    return acceptor
