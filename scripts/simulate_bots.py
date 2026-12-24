"""Async load/demo script that simulates multiple SSH bots hitting backrooms."""

from __future__ import annotations

import argparse
import asyncio
import random

import asyncssh


BOT_COMMANDS: tuple[str, ...] = (
    "whoami",
    "id",
    "uname -a",
    "pwd",
    "ls -la",
    "cd /backups",
    "ls",
    "cd ..",
    "ls /",
    "echo probing",
    "cat /etc/passwd",
)


async def run_bot(bot_id: int, host: str, port: int, auth_attempts: int, rounds: int) -> None:
    passwords = iter([f"guess-{i}" for i in range(auth_attempts)])

    class _BotClient(asyncssh.SSHClient):
        def password_auth_requested(self) -> str:
            return next(passwords, "123456")

    username = random.choice(["root", "admin", "ubuntu", "deploy"])
    try:
        async with asyncssh.connect(
            host,
            port=port,
            username=username,
            client_factory=_BotClient,
            known_hosts=None,
            client_keys=None,
            preferred_auth="password",
        ) as conn:
            async with conn.create_process() as proc:
                await asyncio.sleep(0.2)
                for _ in range(rounds):
                    cmd = random.choice(BOT_COMMANDS)
                    proc.stdin.write(f"{cmd}\n")
                    await asyncio.sleep(random.uniform(0.3, 1.0))
                proc.stdin.write("exit\n")
                await asyncio.sleep(0.2)
        print(f"[bot-{bot_id:02d}] finished ({username})")
    except Exception as exc:
        print(f"[bot-{bot_id:02d}] error: {exc}")


async def main_async() -> None:
    parser = argparse.ArgumentParser(description="Simulate concurrent bots against backrooms.")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=2222)
    parser.add_argument("--bots", type=int, default=5)
    parser.add_argument("--auth-attempts", type=int, default=3)
    parser.add_argument("--rounds", type=int, default=6)
    args = parser.parse_args()

    await asyncio.gather(
        *(
            run_bot(i, args.host, args.port, args.auth_attempts, args.rounds)
            for i in range(1, args.bots + 1)
        )
    )


if __name__ == "__main__":
    asyncio.run(main_async())
