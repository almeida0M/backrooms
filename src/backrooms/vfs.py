"""Deterministic infinite procedural virtual filesystem (VFS).

Pure in-memory generator: never touches the host filesystem.
Every path maps deterministically via SHA-256(global_seed:namespace:path)
to a local ``random.Random`` instance so revisiting any directory yields
the exact same entries and file contents.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import posixpath
import random

ROOT_DIRS: tuple[str, ...] = (
    "backups",
    "etc",
    "home",
    "opt",
    "srv",
    "var",
)

DIR_PREFIXES: tuple[str, ...] = (
    "backups",
    "billing",
    "ci-cd",
    "cloud",
    "configs",
    "db",
    "deploy",
    "finance",
    "infra",
    "internal",
    "k8s",
    "keys",
    "legacy",
    "logs",
    "migrations",
    "prod",
    "secrets",
    "snapshots",
    "staging",
    "terraform",
)

DIR_SUFFIXES: tuple[str, ...] = (
    "2024",
    "2025",
    "2026",
    "archive",
    "cluster",
    "core",
    "eu",
    "private",
    "sync",
    "us-east",
    "v2",
)

FILE_TEMPLATES: tuple[tuple[str, str], ...] = (
    ("prod_keys", ".env"),
    ("database_url", ".env"),
    ("aws_credentials", ".env"),
    ("dump", ".sql"),
    ("users_export", ".sql"),
    ("billing_backup", ".sql"),
    ("k8s-secrets", ".yaml"),
    ("docker-compose.prod", ".yaml"),
    ("pipeline-config", ".yml"),
    ("service_account", ".json"),
    ("oauth_clients", ".json"),
    ("audit_trail", ".log"),
    ("auth_failures", ".log"),
    ("deploy", ".sh"),
    ("rotate_tokens", ".sh"),
    ("RUNBOOK", ".txt"),
    ("README_MIGRATION", ".txt"),
)

OWNERS: tuple[str, ...] = ("root", "deploy", "postgres", "www-data", "ubuntu")

_EPOCH_BASE = int(datetime(2025, 1, 1, tzinfo=timezone.utc).timestamp())
_EPOCH_SPAN = 60 * 60 * 24 * 600  # ~20 months


def normalize_path(cwd: str, target: str = ".") -> str:
    """Resolve ``target`` relative to ``cwd`` into a canonical POSIX path."""
    base = cwd if cwd.startswith("/") else f"/{cwd}"
    combined = target if target.startswith("/") else posixpath.join(base, target)
    normalized = posixpath.normpath(combined)
    # posixpath.normpath can collapse '//' to '//' in some edge cases; clamp to single '/'.
    while normalized.startswith("//"):
        normalized = normalized[1:]
    if not normalized.startswith("/"):
        normalized = f"/{normalized}"
    return normalized


def path_depth(path: str) -> int:
    """Return directory depth relative to ``/`` (root has depth 0)."""
    canonical = normalize_path("/", path)
    if canonical == "/":
        return 0
    return canonical.count("/")


@dataclass(frozen=True, slots=True)
class VFSNode:
    """Metadata for a virtual directory or file."""

    name: str
    path: str
    is_dir: bool
    size: int
    mtime: int
    permissions: str
    owner: str
    group: str


class VirtualFS:
    """Stateless, deterministic infinite filesystem backed by SHA-256 seeding."""

    def __init__(
        self,
        global_seed: str = "backrooms-default-seed",
        *,
        min_dirs: int = 3,
        max_dirs: int = 6,
        min_files: int = 3,
        max_files: int = 7,
    ) -> None:
        if min_dirs < 1 or max_dirs < min_dirs:
            raise ValueError("Invalid directory count bounds")
        if min_files < 0 or max_files < min_files:
            raise ValueError("Invalid file count bounds")
        self.global_seed = global_seed
        self._min_dirs = min_dirs
        self._max_dirs = max_dirs
        self._min_files = min_files
        self._max_files = max_files

    def _rng_for(self, path: str, namespace: str) -> random.Random:
        canonical = normalize_path("/", path)
        material = f"{self.global_seed}:{namespace}:{canonical}".encode("utf-8")
        digest = hashlib.sha256(material).digest()
        seed_int = int.from_bytes(digest, byteorder="big")
        return random.Random(seed_int)

    def _make_node(
        self,
        parent: str,
        name: str,
        *,
        is_dir: bool,
        rng: random.Random,
    ) -> VFSNode:
        full_path = normalize_path(parent, name)
        owner = rng.choice(OWNERS)
        group = owner
        mtime = _EPOCH_BASE + rng.randint(0, _EPOCH_SPAN)
        if is_dir:
            permissions = "drwxr-xr-x"
            size = 4096
        else:
            # Mix realistic config sizes with tempting "large dump" sizes for tarpit hooks.
            if name.endswith(".sql") or name.endswith(".log"):
                size = rng.randint(120_000, 48_000_000)
            else:
                size = rng.randint(420, 18_500)
            permissions = "-rw-------" if name.endswith((".env", ".yaml", ".json")) else "-rw-r--r--"
        return VFSNode(
            name=name,
            path=full_path,
            is_dir=is_dir,
            size=size,
            mtime=mtime,
            permissions=permissions,
            owner=owner,
            group=group,
        )

    def list_dir(self, path: str) -> tuple[VFSNode, ...]:
        """Deterministically generate sorted child directories and files for ``path``."""
        canonical = normalize_path("/", path)
        rng = self._rng_for(canonical, "dir")
        nodes: list[VFSNode] = []
        used_names: set[str] = set()

        if canonical == "/":
            for dir_name in ROOT_DIRS:
                nodes.append(self._make_node(canonical, dir_name, is_dir=True, rng=rng))
                used_names.add(dir_name)
        else:
            num_dirs = rng.randint(self._min_dirs, self._max_dirs)
            for _ in range(num_dirs):
                for _attempt in range(10):
                    candidate = f"{rng.choice(DIR_PREFIXES)}_{rng.choice(DIR_SUFFIXES)}"
                    if candidate not in used_names:
                        used_names.add(candidate)
                        nodes.append(self._make_node(canonical, candidate, is_dir=True, rng=rng))
                        break

        num_files = rng.randint(self._min_files, self._max_files)
        for _ in range(num_files):
            stem, ext = rng.choice(FILE_TEMPLATES)
            tag = rng.randint(1, 99)
            candidate = f"{stem}_{tag:02d}{ext}" if tag > 35 else f"{stem}{ext}"
            if candidate not in used_names:
                used_names.add(candidate)
                nodes.append(self._make_node(canonical, candidate, is_dir=False, rng=rng))

        nodes.sort(key=lambda n: (not n.is_dir, n.name))
        return tuple(nodes)

    def get_node(self, path: str) -> VFSNode | None:
        """Look up a node by canonical path."""
        canonical = normalize_path("/", path)
        if canonical == "/":
            return VFSNode(
                name="/",
                path="/",
                is_dir=True,
                size=4096,
                mtime=_EPOCH_BASE,
                permissions="drwxr-xr-x",
                owner="root",
                group="root",
            )
        parent = posixpath.dirname(canonical)
        target_name = posixpath.basename(canonical)
        for entry in self.list_dir(parent):
            if entry.name == target_name:
                return entry
        return None

    def read_file(self, path: str, *, max_bytes: int = 4096) -> str | None:
        """Generate deterministic synthetic bait content for a virtual file."""
        node = self.get_node(path)
        if node is None or node.is_dir:
            return None

        rng = self._rng_for(node.path, "content")
        hex_token = lambda n: "".join(rng.choices("0123456789abcdef", k=n))  # noqa: E731
        name = node.name

        if name.endswith(".env"):
            content = (
                f"# Environment snapshot ({node.path})\n"
                f"APP_ENV=production\n"
                f"DB_HOST=db-internal-{rng.randint(1, 9)}.cluster.local\n"
                f"DB_USER=svc_app_{rng.randint(10, 99)}\n"
                f"DB_PASS=not_a_real_password_{hex_token(12)}\n"
                f"AWS_ACCESS_KEY_ID=AKIAFAKE{hex_token(12).upper()}\n"
                f"AWS_SECRET_ACCESS_KEY=fake_secret_{hex_token(24)}\n"
            )
        elif name.endswith(".sql"):
            rows = [
                f"-- PostgreSQL dump generated from {node.path}",
                "BEGIN;",
                "CREATE TABLE IF NOT EXISTS api_tokens (id INT, owner TEXT, hash TEXT);",
            ]
            for row_id in range(1, rng.randint(12, 24)):
                rows.append(
                    f"INSERT INTO api_tokens VALUES ({row_id}, 'svc_{row_id}', 'sha256:{hex_token(32)}');"
                )
            rows.append("COMMIT;")
            content = "\n".join(rows) + "\n"
        elif name.endswith((".yaml", ".yml")):
            content = (
                "apiVersion: v1\n"
                "kind: Secret\n"
                "metadata:\n"
                f"  name: {name.rsplit('.', 1)[0]}\n"
                "  namespace: production\n"
                "type: Opaque\n"
                "data:\n"
                f"  token: {hex_token(24)}\n"
                f"  signing_key: {hex_token(32)}\n"
            )
        elif name.endswith(".json"):
            content = (
                "{\n"
                f'  "source": "{node.path}",\n'
                f'  "client_id": "client-{hex_token(8)}",\n'
                f'  "client_secret": "fake_{hex_token(24)}",\n'
                f'  "rotated_at": "2026-{rng.randint(1, 12):02d}-{rng.randint(1, 28):02d}T00:00:00Z"\n'
                "}\n"
            )
        elif name.endswith(".log"):
            lines = [
                f"2026-0{rng.randint(1, 9)}-{rng.randint(10, 28)}T0{rng.randint(0, 9)}:{rng.randint(10, 59)}:00Z "
                f"INFO auth-service: token rotation job={hex_token(6)} status=ok"
                for _ in range(rng.randint(8, 16))
            ]
            content = "\n".join(lines) + "\n"
        else:
            content = (
                f"# Internal note for {node.path}\n"
                f"Owner: {node.owner}\n"
                f"Migration archive moved to ../backups_2026/ (ref: {hex_token(10)}).\n"
                "See nested snapshots for older exports.\n"
            )

        return content[:max_bytes]
