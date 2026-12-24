"""Live full-screen Textual dashboard styled after The Backrooms (Level 0)."""

from __future__ import annotations

from collections import Counter, deque
from dataclasses import dataclass, field
from typing import Any

import asyncssh
from textual.app import App, ComposeResult
from textual.containers import Horizontal, Vertical
from textual.widgets import DataTable, Footer, Header, RichLog, Static

from backrooms.config import ServerConfig
from backrooms.logger import AuditLogger
from backrooms.ssh_server import start_server


BACKROOMS_BANNER = (
    "██████╗  █████╗  ██████╗██╗  ██╗██████╗  ██████╗  ██████╗ ███╗   ███╗███████╗\n"
    "██╔══██╗██╔══██╗██╔════╝██║ ██╔╝██╔══██╗██╔═══██╗██╔═══██╗████╗ ████║██╔════╝\n"
    "██████╔╝███████║██║     █████╔╝ ██████╔╝██║   ██║██║   ██║██╔████╔██║███████╗\n"
    "██╔══██╗██╔══██║██║     ██╔═██╗ ██╔══██╗██║   ██║██║   ██║██║╚██╔╝██║╚════██║\n"
    "██████╔╝██║  ██║╚██████╗██║  ██╗██║  ██║╚██████╔╝╚██████╔╝██║ ╚═╝ ██║███████║\n"
    "╚═════╝ ╚═╝  ╚═╝ ╚═════╝╚═╝  ╚═╝╚═╝  ╚═╝ ╚═════╝  ╚═════╝ ╚═╝     ╚═╝╚══════╝"
)

_HUM_FRAMES: tuple[str, ...] = (
    "[bold #e5d57a]●[/] FLUORESCENT HUM: 60Hz  //  LEVEL 0: THE LOBBY  //  EXIT: NONE",
    "[#8c7f3b]◌[/] FLUORESCENT HUM: 60Hz  //  LEVEL 0: THE LOBBY  //  EXIT: NONE",
    "[bold #e5d57a]●[/] FLUORESCENT HUM: 59Hz  //  LEVEL 0: THE LOBBY  //  EXIT: NONE",
    "[bold #f0e394]◈[/] FLUORESCENT HUM: 60Hz  //  LEVEL 0: THE LOBBY  //  EXIT: NONE",
)


@dataclass(slots=True)
class ActiveSession:
    """Live telemetry snapshot for one connected SSH attacker."""

    session_id: str
    peer_ip: str
    username: str
    country_code: str = "??"
    cwd: str = "/home"
    depth: int = 1
    commands: int = 0
    wasted_seconds: float = 0.0
    last_command: str = ""


@dataclass(slots=True)
class TelemetryState:
    """Bounded in-memory aggregator fed by AuditLogger events."""

    max_recent_events: int = 100
    max_intel_keys: int = 512
    active_sessions: dict[str, ActiveSession] = field(default_factory=dict)
    ip_countries: dict[str, str] = field(default_factory=dict)
    country_counts: Counter[str] = field(default_factory=Counter)
    username_counts: Counter[str] = field(default_factory=Counter)
    password_counts: Counter[str] = field(default_factory=Counter)
    recent_events: deque[dict[str, Any]] = field(init=False)
    total_auth_attempts: int = 0
    total_accepted: int = 0
    total_commands: int = 0
    total_wasted_seconds: float = 0.0
    max_depth: int = 0

    def __post_init__(self) -> None:
        self.recent_events = deque(maxlen=self.max_recent_events)

    def _bump(self, counter: Counter[str], key: str) -> None:
        if not key:
            return
        if key not in counter and len(counter) >= self.max_intel_keys:
            least_common_key, _ = counter.most_common()[-1]
            del counter[least_common_key]
        counter[key] += 1

    def handle_event(self, event: dict[str, Any]) -> None:
        self.recent_events.append(event)
        kind = event.get("event")

        if kind == "geo_resolved":
            ip = str(event.get("peer_ip", ""))
            cc = str(event.get("country_code", "??"))
            if ip:
                if len(self.ip_countries) >= self.max_intel_keys and ip not in self.ip_countries:
                    self.ip_countries.pop(next(iter(self.ip_countries)))
                prev = self.ip_countries.get(ip)
                self.ip_countries[ip] = cc
                if prev != cc:
                    self._bump(self.country_counts, cc)
                for session in self.active_sessions.values():
                    if session.peer_ip == ip:
                        session.country_code = cc
        elif kind == "auth_attempt":
            self.total_auth_attempts += 1
            ip = str(event.get("peer_ip", "unknown"))
            user = str(event.get("username", ""))
            pwd = str(event.get("password", ""))
            cc = str(event.get("country_code") or self.ip_countries.get(ip, "??"))
            self._bump(self.username_counts, user)
            self._bump(self.password_counts, pwd)
            if cc and cc != "??" and ip not in self.ip_countries:
                self.ip_countries[ip] = cc
                self._bump(self.country_counts, cc)
            if event.get("accepted"):
                self.total_accepted += 1
        elif kind == "session_start":
            sid = str(event.get("session_id", ""))
            ip = str(event.get("peer_ip", "unknown"))
            if sid:
                self.active_sessions[sid] = ActiveSession(
                    session_id=sid,
                    peer_ip=ip,
                    username=str(event.get("username", "user")),
                    country_code=self.ip_countries.get(ip, "??"),
                    cwd=str(event.get("cwd", "/home")),
                )
        elif kind == "command":
            self.total_commands += 1
            delay = float(event.get("delay_seconds", 0.0))
            depth = int(event.get("depth", 0))
            self.total_wasted_seconds += delay
            if depth > self.max_depth:
                self.max_depth = depth
            sid = str(event.get("session_id", ""))
            session = self.active_sessions.get(sid)
            if session is not None:
                session.cwd = str(event.get("cwd", session.cwd))
                session.depth = depth
                session.commands += 1
                session.wasted_seconds = float(
                    event.get("total_delay_seconds", session.wasted_seconds)
                )
                session.last_command = str(event.get("command", ""))
        elif kind == "session_end":
            sid = str(event.get("session_id", ""))
            self.active_sessions.pop(sid, None)


def _format_top(counter: Counter[str], limit: int = 4) -> str:
    items = counter.most_common(limit)
    if not items:
        return "—"
    return "  |  ".join(f"{k}: {v}" for k, v in items)


def _format_event_line(event: dict[str, Any]) -> str:
    kind = event.get("event", "unknown")
    ip = event.get("peer_ip", "unknown")
    user = event.get("username", "?")
    if kind == "geo_resolved":
        cc = event.get("country_code", "??")
        country = event.get("country", "Unknown")
        return f"[#7d733d]GEO [/] [#b5a34e]{ip}[/] → [bold #e5d57a]{cc}[/] ({country})"
    if kind == "auth_attempt":
        if event.get("accepted"):
            status = "[bold #e5d57a]NOCLIPPED IN[/]"
        else:
            status = "[#b38b47]BOUNCED[/]"
        return f"[#7d733d]AUTH[/] {status} [#c9bc73]{ip}[/] {user}:{event.get('password', '')}"
    if kind == "session_start":
        return f"[bold #d4c46a]DROP[/] {ip} ({user}) fell into [italic]/home[/]"
    if kind == "command":
        depth = event.get("depth", 0)
        return (
            f"[#a89948]ECHO[/] {ip} [#7d733d]lvl={depth}[/] "
            f"[bold #f0e394]{event.get('command', '')}[/] "
            f"[#b38b47](+{event.get('delay_seconds', 0.0):.2f}s)[/]"
        )
    if kind == "session_end":
        return (
            f"[#9e6b43]GONE[/] {ip} ({user}) drained "
            f"[bold #d98a55]{event.get('total_delay_seconds', 0.0):.2f}s[/]"
        )
    return f"{kind}: {event}"


class BackroomsApp(App[None]):
    """Full-screen Textual dashboard supervising the live asyncssh honeypot."""

    TITLE = "BACKROOMS // LEVEL 0 — SSH HONEYPOT"
    SUB_TITLE = "If you're not careful and noclip out of reality..."

    CSS = """
    Screen {
        background: #12110b;
        color: #dfd38a;
    }

    Header {
        background: #221f12;
        color: #e5d57a;
    }

    Footer {
        background: #1b190f;
        color: #a89b52;
    }

    #banner-box {
        height: auto;
        margin: 1 2 0 2;
        padding: 0 2;
        border: heavy #7a6d2e;
        background: #19170f;
        content-align: center middle;
    }

    #banner-art {
        color: #d9c86c;
        text-align: center;
        width: 1fr;
    }

    #hum-line {
        color: #a89948;
        text-align: center;
        width: 1fr;
        margin-top: 0;
    }

    #kpi-row {
        height: 4;
        margin: 1 2 0 2;
    }

    .kpi {
        width: 1fr;
        height: 4;
        content-align: center middle;
        border: round #8c7d36;
        background: #1b180f;
        color: #ede09a;
        margin: 0 1;
        text-style: bold;
    }

    #main-panels {
        height: 1fr;
        margin: 1 2;
    }

    #sessions-panel {
        width: 1fr;
        border: heavy #7a6d2e;
        background: #15140d;
        margin-right: 1;
    }

    #events-panel {
        width: 1fr;
        border: heavy #635828;
        background: #15140d;
    }

    .panel-title {
        padding: 0 1;
        text-style: bold;
        color: #12110b;
        background: #c7b65c;
    }

    DataTable {
        background: #15140d;
        color: #ded28c;
    }

    DataTable > .datatable--header {
        background: #2b2716;
        color: #f0e394;
        text-style: bold;
    }

    DataTable > .datatable--cursor {
        background: #3d371d;
        color: #fff2a8;
    }

    #intel-bar {
        height: 4;
        margin: 0 2 1 2;
        border: round #635828;
        background: #17150e;
        padding: 0 2;
        color: #dfd38a;
    }

    RichLog {
        background: #12110b;
        color: #d6c87a;
        padding: 0 1;
    }
    """

    BINDINGS = [
        ("q", "quit", "Exit Level 0"),
        ("c", "clear_log", "Clear Echoes"),
    ]

    def __init__(self, config: ServerConfig) -> None:
        super().__init__()
        self._config = config
        self._telemetry = TelemetryState()
        self._audit_logger = AuditLogger(path=config.audit_log_path)
        self._audit_logger.add_listener(self._on_audit_event)
        self._server: asyncssh.SSHAcceptor | None = None
        self._pending_lines: deque[str] = deque(maxlen=200)
        self._tick = 0

    def _on_audit_event(self, event: dict[str, Any]) -> None:
        self._telemetry.handle_event(event)
        self._pending_lines.append(_format_event_line(event))

    def compose(self) -> ComposeResult:
        yield Header(show_clock=True)
        with Vertical(id="banner-box"):
            yield Static(BACKROOMS_BANNER, id="banner-art")
            yield Static(_HUM_FRAMES[0], id="hum-line")
        with Horizontal(id="kpi-row"):
            yield Static("TRAPPED BOTS\n0", id="kpi-bots", classes="kpi")
            yield Static("AUTH ATTEMPTS\n0 (0 in)", id="kpi-auth", classes="kpi")
            yield Static("COMMANDS LOST\n0", id="kpi-cmds", classes="kpi")
            yield Static("MAX DEPTH\n0", id="kpi-depth", classes="kpi")
            yield Static("TIME DRAINED\n0.0s", id="kpi-wasted", classes="kpi")
        with Horizontal(id="main-panels"):
            with Vertical(id="sessions-panel"):
                yield Static(
                    f"CORRIDOR MONITOR // {self._config.host}:{self._config.port} // seed={self._config.global_seed}",
                    classes="panel-title",
                )
                yield DataTable(id="sessions-table")
            with Vertical(id="events-panel"):
                yield Static("FLUORESCENT ECHO FEED", classes="panel-title")
                yield RichLog(id="events-log", markup=True, wrap=True)
        yield Static(
            "COUNTRIES: —\nUSERS: —  //  PASSWORDS: —",
            id="intel-bar",
        )
        yield Footer()

    async def on_mount(self) -> None:
        table = self.query_one("#sessions-table", DataTable)
        table.add_columns("IP", "CC", "User", "Lvl", "Cmds", "Drained", "Last Echo")
        self._server = await start_server(self._config, audit_logger=self._audit_logger)
        self.set_interval(0.5, self._refresh_ui)

    async def on_unmount(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()

    def action_clear_log(self) -> None:
        self.query_one("#events-log", RichLog).clear()

    def _refresh_ui(self) -> None:
        self._tick += 1
        hum = _HUM_FRAMES[self._tick % len(_HUM_FRAMES)]
        self.query_one("#hum-line", Static).update(hum)

        t = self._telemetry
        self.query_one("#kpi-bots", Static).update(f"TRAPPED BOTS\n{len(t.active_sessions)}")
        self.query_one("#kpi-auth", Static).update(
            f"AUTH ATTEMPTS\n{t.total_auth_attempts} ({t.total_accepted} in)"
        )
        self.query_one("#kpi-cmds", Static).update(f"COMMANDS LOST\n{t.total_commands}")
        self.query_one("#kpi-depth", Static).update(f"MAX DEPTH\n{t.max_depth}")
        self.query_one("#kpi-wasted", Static).update(
            f"TIME DRAINED\n{t.total_wasted_seconds:.1f}s"
        )

        table = self.query_one("#sessions-table", DataTable)
        table.clear()
        for s in t.active_sessions.values():
            table.add_row(
                s.peer_ip,
                s.country_code,
                s.username,
                str(s.depth),
                str(s.commands),
                f"{s.wasted_seconds:.1f}s",
                s.last_command[:24],
            )

        self.query_one("#intel-bar", Static).update(
            f"TOP COUNTRIES: {_format_top(t.country_counts)}\n"
            f"TOP USERS: {_format_top(t.username_counts)}   //   "
            f"TOP PASSWORDS: {_format_top(t.password_counts)}"
        )

        log = self.query_one("#events-log", RichLog)
        while self._pending_lines:
            log.write(self._pending_lines.popleft())
