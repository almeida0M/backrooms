"""Live full-screen Textual dashboard for the backrooms SSH honeypot."""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
from typing import Any

import asyncssh
from textual.app import App, ComposeResult
from textual.containers import Horizontal, Vertical
from textual.widgets import DataTable, Footer, Header, RichLog, Static

from backrooms.config import ServerConfig
from backrooms.logger import AuditLogger
from backrooms.ssh_server import start_server


@dataclass(slots=True)
class ActiveSession:
    """Live telemetry snapshot for one connected SSH attacker."""

    session_id: str
    peer_ip: str
    username: str
    cwd: str = "/home"
    depth: int = 1
    commands: int = 0
    wasted_seconds: float = 0.0
    last_command: str = ""


@dataclass(slots=True)
class TelemetryState:
    """Bounded in-memory aggregator fed by AuditLogger events."""

    max_recent_events: int = 100
    active_sessions: dict[str, ActiveSession] = field(default_factory=dict)
    recent_events: deque[dict[str, Any]] = field(init=False)
    total_auth_attempts: int = 0
    total_accepted: int = 0
    total_commands: int = 0
    total_wasted_seconds: float = 0.0

    def __post_init__(self) -> None:
        self.recent_events = deque(maxlen=self.max_recent_events)

    def handle_event(self, event: dict[str, Any]) -> None:
        self.recent_events.append(event)
        kind = event.get("event")

        if kind == "auth_attempt":
            self.total_auth_attempts += 1
            if event.get("accepted"):
                self.total_accepted += 1
        elif kind == "session_start":
            sid = str(event.get("session_id", ""))
            if sid:
                self.active_sessions[sid] = ActiveSession(
                    session_id=sid,
                    peer_ip=str(event.get("peer_ip", "unknown")),
                    username=str(event.get("username", "user")),
                    cwd=str(event.get("cwd", "/home")),
                )
        elif kind == "command":
            self.total_commands += 1
            delay = float(event.get("delay_seconds", 0.0))
            self.total_wasted_seconds += delay
            sid = str(event.get("session_id", ""))
            session = self.active_sessions.get(sid)
            if session is not None:
                session.cwd = str(event.get("cwd", session.cwd))
                session.depth = int(event.get("depth", session.depth))
                session.commands += 1
                session.wasted_seconds = float(event.get("total_delay_seconds", session.wasted_seconds))
                session.last_command = str(event.get("command", ""))
        elif kind == "session_end":
            sid = str(event.get("session_id", ""))
            self.active_sessions.pop(sid, None)


def _format_event_line(event: dict[str, Any]) -> str:
    kind = event.get("event", "unknown")
    ip = event.get("peer_ip", "unknown")
    user = event.get("username", "?")
    if kind == "auth_attempt":
        status = "[green]ACCEPT[/]" if event.get("accepted") else "[yellow]REJECT[/]"
        return f"[bold]AUTH[/] {status} {ip} {user}:{event.get('password', '')}"
    if kind == "session_start":
        return f"[cyan]OPEN[/] {ip} ({user})"
    if kind == "command":
        return (
            f"[magenta]CMD [/] {ip} [dim]d={event.get('depth', 0)}[/] "
            f"[bold]{event.get('command', '')}[/] [dim](+{event.get('delay_seconds', 0.0):.2f}s)[/]"
        )
    if kind == "session_end":
        return f"[red]CLOS[/] {ip} ({user}) wasted={event.get('total_delay_seconds', 0.0):.2f}s"
    return f"{kind}: {event}"


class BackroomsApp(App[None]):
    """Full-screen Textual dashboard supervising the live asyncssh honeypot."""

    TITLE = "BACKROOMS — SSH Honeypot & Tarpit"
    CSS = """
    #kpi-row {
        height: 3;
        margin: 1 1 0 1;
    }
    .kpi {
        width: 1fr;
        height: 3;
        content-align: center middle;
        border: solid $accent;
        margin: 0 1;
    }
    #main-panels {
        height: 1fr;
        margin: 1;
    }
    #sessions-panel {
        width: 1fr;
        border: solid $primary;
        margin-right: 1;
    }
    #events-panel {
        width: 1fr;
        border: solid $secondary;
    }
    .panel-title {
        padding: 0 1;
        text-style: bold;
        color: $text;
        background: $boost;
    }
    """

    BINDINGS = [
        ("q", "quit", "Quit"),
        ("c", "clear_log", "Clear Feed"),
    ]

    def __init__(self, config: ServerConfig) -> None:
        super().__init__()
        self._config = config
        self._telemetry = TelemetryState()
        self._audit_logger = AuditLogger(path=config.audit_log_path)
        self._audit_logger.add_listener(self._on_audit_event)
        self._server: asyncssh.SSHAcceptor | None = None
        self._pending_lines: deque[str] = deque(maxlen=200)

    def _on_audit_event(self, event: dict[str, Any]) -> None:
        self._telemetry.handle_event(event)
        self._pending_lines.append(_format_event_line(event))

    def compose(self) -> ComposeResult:
        yield Header(show_clock=True)
        with Horizontal(id="kpi-row"):
            yield Static("Active Bots: 0", id="kpi-bots", classes="kpi")
            yield Static("Auth Attempts: 0", id="kpi-auth", classes="kpi")
            yield Static("Commands: 0", id="kpi-cmds", classes="kpi")
            yield Static("Time Wasted: 0.0s", id="kpi-wasted", classes="kpi")
        with Horizontal(id="main-panels"):
            with Vertical(id="sessions-panel"):
                yield Static(
                    f"Active Sessions ({self._config.host}:{self._config.port})",
                    classes="panel-title",
                )
                yield DataTable(id="sessions-table")
            with Vertical(id="events-panel"):
                yield Static("Live Event Feed", classes="panel-title")
                yield RichLog(id="events-log", markup=True, wrap=True)
        yield Footer()

    async def on_mount(self) -> None:
        table = self.query_one("#sessions-table", DataTable)
        table.add_columns("IP", "User", "Depth", "Cmds", "Wasted (s)", "Last Command")
        self._server = await start_server(self._config, audit_logger=self._audit_logger)
        self.set_interval(0.5, self._refresh_ui)

    async def on_unmount(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()

    def action_clear_log(self) -> None:
        self.query_one("#events-log", RichLog).clear()

    def _refresh_ui(self) -> None:
        t = self._telemetry
        self.query_one("#kpi-bots", Static).update(f"Active Bots: {len(t.active_sessions)}")
        self.query_one("#kpi-auth", Static).update(
            f"Auth: {t.total_auth_attempts} ({t.total_accepted} in)"
        )
        self.query_one("#kpi-cmds", Static).update(f"Commands: {t.total_commands}")
        self.query_one("#kpi-wasted", Static).update(
            f"Time Wasted: {t.total_wasted_seconds:.1f}s"
        )

        table = self.query_one("#sessions-table", DataTable)
        table.clear()
        for s in t.active_sessions.values():
            table.add_row(
                s.peer_ip,
                s.username,
                str(s.depth),
                str(s.commands),
                f"{s.wasted_seconds:.1f}",
                s.last_command[:32],
            )

        log = self.query_one("#events-log", RichLog)
        while self._pending_lines:
            log.write(self._pending_lines.popleft())
