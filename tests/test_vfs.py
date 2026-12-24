"""Tests for Phase 2: deterministic infinite procedural VFS."""

from __future__ import annotations

import pytest

from backrooms.vfs import VirtualFS, normalize_path, path_depth


def test_normalize_path_handles_dot_segments_and_root_clamp() -> None:
    assert normalize_path("/", ".") == "/"
    assert normalize_path("/", "..") == "/"
    assert normalize_path("/a/b", "../../../../x") == "/x"
    assert normalize_path("/var/backups", "../backups/./") == "/var/backups"
    assert normalize_path("/opt//logs///", "2026/") == "/opt/logs/2026"


def test_path_depth() -> None:
    assert path_depth("/") == 0
    assert path_depth("/backups") == 1
    assert path_depth("/backups/prod_2026/keys_archive") == 3


def test_revisiting_directory_is_deterministic() -> None:
    vfs = VirtualFS(global_seed="seed-alpha")
    first = vfs.list_dir("/backups/prod_2026")
    # Walk elsewhere and revisit via unnormalized path.
    _ = vfs.list_dir("/var/logs/deep/nested/folder")
    second = vfs.list_dir("/backups/prod_2026/../prod_2026/.")

    assert first == second
    assert any(n.is_dir for n in first)
    assert any(not n.is_dir for n in first)


def test_different_global_seeds_produce_different_layouts() -> None:
    vfs_a = VirtualFS(global_seed="seed-a")
    vfs_b = VirtualFS(global_seed="seed-b")

    assert vfs_a.list_dir("/backups") != vfs_b.list_dir("/backups")


def test_can_descend_deep_infinitely_with_consistent_nodes() -> None:
    vfs = VirtualFS(global_seed="deep-dive")
    current = "/"
    for _ in range(50):
        entries = vfs.list_dir(current)
        dirs = [e for e in entries if e.is_dir]
        assert dirs, f"Expected subdirectories at {current}"
        current = dirs[0].path

    assert path_depth(current) == 50
    node = vfs.get_node(current)
    assert node is not None
    assert node.is_dir is True
    assert node.path == current


def test_read_file_is_deterministic_and_returns_none_for_dirs() -> None:
    vfs = VirtualFS(global_seed="content-seed")
    assert vfs.read_file("/backups") is None

    entries = vfs.list_dir("/backups")
    files = [e for e in entries if not e.is_dir]
    assert files, "Expected at least one file in /backups"

    target = files[0].path
    first = vfs.read_file(target)
    second = vfs.read_file(target)

    assert first is not None
    assert first == second
    assert len(first) > 0


def test_invalid_bounds_raise() -> None:
    with pytest.raises(ValueError, match="directory"):
        VirtualFS(min_dirs=0)
    with pytest.raises(ValueError, match="file"):
        VirtualFS(min_files=5, max_files=2)
