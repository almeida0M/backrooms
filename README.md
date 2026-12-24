# backrooms (`bkrm`)

> *If you're not careful and brute-force out of reality, you'll end up in the Backrooms...*

Interactive asynchronous SSH honeypot and tarpit built with `asyncio`, `asyncssh`, and `Textual`. Attackers who brute-force their way in land inside an **infinite, deterministic procedural Linux filesystem** while a live Level 0 fluorescent-yellow terminal dashboard tracks every trapped bot, maze depth, command echo, and second drained.

<p align="center">
  <img src="assets/backrooms-demo.gif" alt="backrooms Level 0 live Textual dashboard demo" width="900" />
</p>

## Features

- **Async SSH server (`asyncssh`):** Bounded concurrency (`asyncio.Semaphore`), configurable authentication acceptance after N attempts (`--auth-attempts 3`), and realistic OpenSSH banner.
- **Deterministic infinite VFS (`vfs.py`):** Uses `SHA-256(global_seed:namespace:canonical_path)` to seed an isolated `random.Random` per path. Navigating away with `cd ..` and returning always shows the exact same files and synthetic corporate/cloud bait (`backups/`, `prod_keys.env`, `dump.sql`, `k8s-secrets.yaml`).
- **Safe in-memory shell (`shell.py`):** Emulates `ls`, `cd`, `pwd`, `cat`, `whoami`, `uname`, `id`, `hostname`, `echo`, `help`, and `exit`. Never calls `subprocess`, `os.system`, `eval`, or `exec`.
- **Adaptive tarpit (`tarpit.py`):** Progressive async delays (`await asyncio.sleep`) on repeated commands and large files, with bounded LRU memory (`OrderedDict`).
- **Structured JSONL audit logs (`logger.py`):** Logs `auth_attempt`, `session_start`, `command`, and `session_end` events in JSON Lines format.
- **Live Textual dashboard (`--tui`):** Real-time KPI cards, active sessions table, and event feed.

## Architecture

```text
SSH Bot ──► BackroomsSSHServer (asyncssh, Semaphore)
                │
                ├──► ShellSession (pure in-memory parser)
                │       ├──► VirtualFS (SHA-256 deterministic seed)
                │       └──► TarpitTracker (LRU bounded async delay)
                │
                └──► AuditLogger (JSONL file + live listeners)
                        └──► BackroomsApp (Textual TUI)
```

## Quickstart

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"

# Run with the live full-screen Textual dashboard
bkrm --port 2222 --log-file logs/audit.jsonl --tui

# In another terminal, simulate 5 concurrent bots
python scripts/simulate_bots.py --port 2222 --bots 5
```

### Headless mode

```bash
bkrm --host 127.0.0.1 --port 2222 --auth-attempts 3 --seed prod-maze --log-file logs/audit.jsonl
```

### Docker (non-root)

```bash
docker build -t backrooms .
docker run --rm -p 2222:2222 --read-only --tmpfs /var/log/backrooms:rw,noexec,nosuid backrooms
```

## Tests

```bash
pytest -v
```

## Security Notice

- Intended strictly for **defensive research, education, and authorized lab environments**.
- All shell commands are emulated purely in memory; zero host OS execution is performed.
- All generated `.env`, `.sql`, `.yaml`, and `.json` files contain obviously fake synthetic data.
- Containerization as a non-root user provides defense in depth on top of application-level isolation.
