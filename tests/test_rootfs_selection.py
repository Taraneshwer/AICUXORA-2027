"""Rootfs selection must not pick the hollow parent left behind by a flattening unpacker."""

from pathlib import Path

from engine.extractor import find_rootfs


def _rootfs(base: Path) -> Path:
    for rel in ("etc/shadow", "bin/busybox", "usr/bin/tool", "sbin/init", "lib/libc.so"):
        path = base / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("x")
    return base


def test_populated_rootfs_beats_hollow_parent_with_higher_score(tmp_path: Path) -> None:
    parent = tmp_path / "image.extracted"
    for name in ("etc", "bin", "usr", "sbin", "lib", "var", "www", "dev", "proc"):
        (parent / name).mkdir(parents=True)
    (parent / "busybox").write_text("x")
    real = _rootfs(parent / "squashfs-root")

    assert find_rootfs(tmp_path) == real
    assert find_rootfs(parent) == real


def test_hollow_layout_is_still_used_when_nothing_else_exists(tmp_path: Path) -> None:
    (tmp_path / "root" / "etc").mkdir(parents=True)
    (tmp_path / "root" / "bin").mkdir()

    assert find_rootfs(tmp_path) == tmp_path / "root"
