"""Command-line interface (`bkrm`) for the backrooms SSH honeypot."""

from __future__ import annotations

import argparse
import asyncio
import logging
from pathlib import Path
from typing import Sequence

from backrooms import __version__
from backrooms.config import (
    DEFAULT_AUTH_ATTEMPTS,
    DEFAULT_GLOBAL_SEED,
    DEFAULT_HOST,
    DEFAULT_MAX_CONNECTIONS,
    DEFAULT_PORT,
    DEFAULT_TARPIT_BASE_DELAY,
    DEFAULT_TARPIT_MAX_DELAY,
    ServerConfig,
)
from backrooms.ssh_server import start_server


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="bkrm",
        description="backrooms — async SSH honeypot with an infinite procedural filesystem.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    parser.add_argument(
        "--host",
        default=DEFAULT_HOST,
        help=f"Bind address (default: {DEFAULT_HOST})",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=DEFAULT_PORT,
        help=f"TCP port to listen on (default: {DEFAULT_PORT})",
    )
    parser.add_argument(
        "--auth-attempts",
        type=int,
        default=DEFAULT_AUTH_ATTEMPTS,
        help=f"Accept login on the Nth password attempt (default: {DEFAULT_AUTH_ATTEMPTS})",
    )
    parser.add_argument(
        "--max-connections",
        type=int,
        default=DEFAULT_MAX_CONNECTIONS,
        help=f"Maximum concurrent SSH sessions (default: {DEFAULT_MAX_CONNECTIONS})",
    )
    parser.add_argument(
        "--host-key",
        type=Path,
        default=None,
        help="Optional path to a persistent Ed25519 SSH host key (ephemeral if omitted).",
    )
    parser.add_argument(
        "--seed",
        default=DEFAULT_GLOBAL_SEED,
        help="Global seed for the deterministic infinite filesystem.",
    )
    parser.add_argument(
        "--log-file",
        type=Path,
        default=None,
        help="Optional JSONL path for structured session and command audit logs.",
    )
    parser.add_argument(
        "--tarpit-base",
        type=float,
        default=DEFAULT_TARPIT_BASE_DELAY,
        help=f"Base artificial delay in seconds per command (default: {DEFAULT_TARPIT_BASE_DELAY}).",
    )
    parser.add_argument(
        "--tarpit-max",
        type=float,
        default=DEFAULT_TARPIT_MAX_DELAY,
        help=f"Maximum artificial delay cap in seconds (default: {DEFAULT_TARPIT_MAX_DELAY}).",
    )
    parser.add_argument(
        "--tui",
        action="store_true",
        help="Launch the full-screen Textual live dashboard.",
    )
    parser.add_argument(
        "--no-geoip",
        action="store_true",
        help="Disable public ip-api.com GeoIP lookups (offline mode).",
    )
    parser.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="Enable debug logging.",
    )
    return parser


async def _run(config: ServerConfig) -> None:
    server = await start_server(config)
    async with server:
        await server.wait_closed()


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    config = ServerConfig(
        host=args.host,
        port=args.port,
        auth_attempts=args.auth_attempts,
        host_key_path=args.host_key,
        max_connections=args.max_connections,
        global_seed=args.seed,
        audit_log_path=args.log_file,
        tarpit_base_delay=args.tarpit_base,
        tarpit_max_delay=args.tarpit_max,
        enable_geoip=not args.no_geoip,
    )

    if args.tui:
        from backrooms.dashboard import BackroomsApp

        BackroomsApp(config).run()
        return 0

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )

    try:
        asyncio.run(_run(config))
    except KeyboardInterrupt:
        logging.getLogger(__name__).info("Shutting down backrooms.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
