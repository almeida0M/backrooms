"""Typed runtime configuration for the backrooms SSH honeypot."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path


DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 2222
DEFAULT_AUTH_ATTEMPTS = 3
DEFAULT_SERVER_VERSION = "OpenSSH_9.6p1 Ubuntu-3ubuntu13.5"
DEFAULT_MAX_CONNECTIONS = 200
DEFAULT_GLOBAL_SEED = "backrooms-default-seed"
DEFAULT_TARPIT_BASE_DELAY = 0.25
DEFAULT_TARPIT_MAX_DELAY = 10.0


@dataclass(frozen=True, slots=True)
class ServerConfig:
    """Immutable configuration for the SSH server."""

    host: str = DEFAULT_HOST
    port: int = DEFAULT_PORT
    auth_attempts: int = DEFAULT_AUTH_ATTEMPTS
    host_key_path: Path | None = None
    server_version: str = DEFAULT_SERVER_VERSION
    max_connections: int = DEFAULT_MAX_CONNECTIONS
    global_seed: str = DEFAULT_GLOBAL_SEED
    audit_log_path: Path | None = None
    tarpit_base_delay: float = DEFAULT_TARPIT_BASE_DELAY
    tarpit_max_delay: float = DEFAULT_TARPIT_MAX_DELAY
    enable_geoip: bool = True

    def __post_init__(self) -> None:
        if not (0 <= self.port <= 65535):
            raise ValueError(f"port must be between 0 and 65535, got {self.port}")
        if self.auth_attempts < 1:
            raise ValueError(f"auth_attempts must be >= 1, got {self.auth_attempts}")
        if self.max_connections < 1:
            raise ValueError(f"max_connections must be >= 1, got {self.max_connections}")
        if self.tarpit_base_delay < 0 or self.tarpit_max_delay < self.tarpit_base_delay:
            raise ValueError("Invalid tarpit delay bounds")
