"""Pure in-memory emulated Linux shell backed by VirtualFS.

Never invokes ``subprocess``, ``os.system``, ``eval``, ``exec``, or any host binary.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timezone
import shlex

from backrooms.tarpit import TarpitTracker
from backrooms.vfs import VFSNode, VirtualFS, normalize_path, path_depth


DEFAULT_HOSTNAME = "prod-node-01"
UNAME_RELEASE = "6.8.0-45-generic"
UNAME_VERSION = "#45-Ubuntu SMP PREEMPT_DYNAMIC Fri Aug 30 12:02:04 UTC 2024"


@dataclass(frozen=True, slots=True)
class CommandResult:
    """Output produced by executing one emulated shell command."""

    output: str
    delay: float
    should_exit: bool = False
    cwd: str = "/"
    depth: int = 0


def _format_long_entry(node: VFSNode) -> str:
    dt = datetime.fromtimestamp(node.mtime, tz=timezone.utc)
    stamp = dt.strftime("%b %d %H:%M")
    return (
        f"{node.permissions} 1 {node.owner:<8} {node.group:<8} "
        f"{node.size:>10} {stamp} {node.name}"
    )


@dataclass(slots=True)
class ShellSession:
    """Isolated per-connection shell state over a deterministic VirtualFS."""

    username: str
    vfs: VirtualFS
    tarpit: TarpitTracker = field(default_factory=TarpitTracker)
    hostname: str = DEFAULT_HOSTNAME
    cwd: str = "/home"

    def __post_init__(self) -> None:
        self.cwd = normalize_path("/", self.cwd)

    @property
    def prompt(self) -> str:
        display = self.cwd
        return f"{self.username}@{self.hostname}:{display}$ "

    def execute(self, raw_line: str) -> CommandResult:
        """Parse and execute a single command line purely in memory."""
        stripped = raw_line.strip()
        if not stripped:
            return CommandResult(
                output="",
                delay=0.0,
                cwd=self.cwd,
                depth=path_depth(self.cwd),
            )

        try:
            tokens = shlex.split(stripped)
        except ValueError:
            tokens = stripped.split()

        cmd = tokens[0]
        args = tokens[1:]

        handlers: dict[str, Callable[[list[str]], tuple[str, int, bool]]] = {
            "ls": self._cmd_ls,
            "cd": self._cmd_cd,
            "pwd": self._cmd_pwd,
            "cat": self._cmd_cat,
            "whoami": self._cmd_whoami,
            "uname": self._cmd_uname,
            "id": self._cmd_id,
            "hostname": self._cmd_hostname,
            "echo": self._cmd_echo,
            "help": self._cmd_help,
            "exit": self._cmd_exit,
            "quit": self._cmd_exit,
            "logout": self._cmd_exit,
        }

        handler = handlers.get(cmd)
        if handler is None:
            output = f"bash: {cmd}: command not found\n"
            target_size = 0
            should_exit = False
        else:
            output, target_size, should_exit = handler(args)

        delay = self.tarpit.next_delay(stripped, target_size=target_size)
        return CommandResult(
            output=output,
            delay=delay,
            should_exit=should_exit,
            cwd=self.cwd,
            depth=path_depth(self.cwd),
        )

    def _cmd_ls(self, args: list[str]) -> tuple[str, int, bool]:
        long_format = False
        show_all = False
        targets: list[str] = []

        for arg in args:
            if arg.startswith("-") and len(arg) > 1:
                if "l" in arg:
                    long_format = True
                if "a" in arg:
                    show_all = True
            else:
                targets.append(arg)

        target = targets[0] if targets else self.cwd
        resolved = normalize_path(self.cwd, target)
        node = self.vfs.get_node(resolved)
        if node is None:
            return f"ls: cannot access '{target}': No such file or directory\n", 0, False

        if not node.is_dir:
            line = _format_long_entry(node) if long_format else node.name
            return f"{line}\n", node.size, False

        entries = list(self.vfs.list_dir(resolved))
        if long_format:
            lines = [f"total {len(entries) * 4}"]
            if show_all:
                lines.append(f"drwxr-xr-x 1 root     root           4096 Jan 01 00:00 .")
                lines.append(f"drwxr-xr-x 1 root     root           4096 Jan 01 00:00 ..")
            lines.extend(_format_long_entry(e) for e in entries)
            return "\n".join(lines) + "\n", 0, False

        names = ([".", ".."] if show_all else []) + [e.name for e in entries]
        return "  ".join(names) + "\n", 0, False

    def _cmd_cd(self, args: list[str]) -> tuple[str, int, bool]:
        if not args or args[0] == "~":
            self.cwd = "/home"
            return "", 0, False
        target = args[0]
        resolved = normalize_path(self.cwd, target)
        node = self.vfs.get_node(resolved)
        if node is None:
            return f"bash: cd: {target}: No such file or directory\n", 0, False
        if not node.is_dir:
            return f"bash: cd: {target}: Not a directory\n", 0, False
        self.cwd = resolved
        return "", 0, False

    def _cmd_pwd(self, _args: list[str]) -> tuple[str, int, bool]:
        return f"{self.cwd}\n", 0, False

    def _cmd_cat(self, args: list[str]) -> tuple[str, int, bool]:
        if not args:
            return "cat: missing file operand\n", 0, False
        outputs: list[str] = []
        total_size = 0
        for target in args:
            resolved = normalize_path(self.cwd, target)
            node = self.vfs.get_node(resolved)
            if node is None:
                outputs.append(f"cat: {target}: No such file or directory\n")
                continue
            if node.is_dir:
                outputs.append(f"cat: {target}: Is a directory\n")
                continue
            content = self.vfs.read_file(resolved)
            if content is None:
                outputs.append(f"cat: {target}: Permission denied\n")
                continue
            total_size = max(total_size, node.size)
            outputs.append(content)
        return "".join(outputs), total_size, False

    def _cmd_whoami(self, _args: list[str]) -> tuple[str, int, bool]:
        return f"{self.username}\n", 0, False

    def _cmd_uname(self, args: list[str]) -> tuple[str, int, bool]:
        if "-a" in args:
            return (
                f"Linux {self.hostname} {UNAME_RELEASE} {UNAME_VERSION} x86_64 GNU/Linux\n",
                0,
                False,
            )
        if "-r" in args:
            return f"{UNAME_RELEASE}\n", 0, False
        return "Linux\n", 0, False

    def _cmd_id(self, _args: list[str]) -> tuple[str, int, bool]:
        uid = 0 if self.username == "root" else 1000
        return (
            f"uid={uid}({self.username}) gid={uid}({self.username}) groups={uid}({self.username})\n",
            0,
            False,
        )

    def _cmd_hostname(self, _args: list[str]) -> tuple[str, int, bool]:
        return f"{self.hostname}\n", 0, False

    def _cmd_echo(self, args: list[str]) -> tuple[str, int, bool]:
        return " ".join(args) + "\n", 0, False

    def _cmd_help(self, _args: list[str]) -> tuple[str, int, bool]:
        return (
            "GNU bash, version 5.2.21(1)-release (x86_64-pc-linux-gnu)\n"
            "Available commands: ls, cd, pwd, cat, whoami, uname, id, hostname, echo, exit\n",
            0,
            False,
        )

    def _cmd_exit(self, _args: list[str]) -> tuple[str, int, bool]:
        return "logout\n", 0, True
