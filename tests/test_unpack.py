import io
import tarfile
import zipfile
import zlib
from pathlib import Path

import pytest
from images import ROOT, cpio, raw

from probe import unpack
from probe.model import Entry
from probe.squashfs import read_squashfs
from probe.unpack import Budget, TooBig, Tree

DATA = Path(__file__).parent / "data"


@pytest.mark.parametrize("name,path,why", [
    ("a/b.txt", "a/b.txt", ""), ("./a//b", "a/b", ""), ("../../etc/x", "etc/x", "parent"), ("a/../../x", "x", "parent"), ("/etc/x", "etc/x", "absolute"),
    ("C:\\Windows\\x", "Windows/x", "absolute"), ("a\\..\\..\\x", "x", "parent"), ("a/../b", "b", ""), ("..", "", "parent"),
])
def test_names_stay_inside(name: str, path: str, why: str) -> None:
    assert unpack.clean(name) == (path, why)


@pytest.mark.parametrize("path,target,out", [("bin/sh", "busybox", False), ("a/b", "../c", False), ("a", "../c", True), ("a/b", "/etc/passwd", True), ("a", "C:\\x", True)])
def test_links(path: str, target: str, out: bool) -> None:
    assert unpack.link_escapes(path, target) is out


def test_nothing_is_written(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w:gz") as tar:
        for name in ("../escaped.txt", "/abs.txt", "ok.txt"):
            info = tarfile.TarInfo(name)
            info.size = 2
            tar.addfile(info, io.BytesIO(b"hi"))
    tree = unpack.open_archive(out.getvalue(), Budget())
    assert tree and set(tree.files) == {"escaped.txt", "abs.txt", "ok.txt"} and len(tree.escapes) == 2
    assert not list(tmp_path.iterdir()) and not (tmp_path.parent / "escaped.txt").exists()


def test_bombs_stop_early() -> None:
    small = Budget(total=5 * unpack.MB)
    with pytest.raises(TooBig):
        unpack.inflate(zlib.compress(bytes(50 * unpack.MB)), small)
    assert small.used <= 7 * unpack.MB
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("big", bytes(20 * unpack.MB))
        z.writestr("fine", b"ok")
    tree = unpack.read_zip(out.getvalue(), Budget(file=unpack.MB))
    assert tree.files["big"].data == b"" and tree.files["fine"].data == b"ok" and tree.gaps[0].reason == "too-big"


def test_too_many_files_and_layers() -> None:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as z:
        for i in range(30):
            z.writestr(str(i), b"")
    with pytest.raises(TooBig):
        unpack.read_zip(out.getvalue(), Budget(entries=10))
    inner = b"end" * 20
    for _ in range(9):
        out = io.BytesIO()
        with zipfile.ZipFile(out, "w") as z:
            z.writestr("in.zip", inner)
        inner = out.getvalue()
    top = unpack.open_archive(inner, Budget())
    assert top is not None
    layers = list(unpack.nested(top, Budget()))
    assert len(layers) == 5 and layers[-1][1].gaps[0].reason == "too-deep"


def test_two_files_with_one_name_are_both_kept() -> None:
    tree = Tree()
    tree.put("a", Entry(b"1"))
    tree.put("./a", Entry(b"2"))
    assert {e.data for e in tree.files.values()} == {b"1", b"2"}


@pytest.mark.parametrize("comp", ["gzip", "xz", "lzma"])
def test_squashfs_from_the_real_tool(comp: str) -> None:
    tree = read_squashfs((DATA / f"router-{comp}.sqsh").read_bytes(), Budget())
    assert {p: e.data for p, e in tree.files.items() if not e.link} == {p: raw(b) for p, b in ROOT.items()}
    assert tree.files["bin/sh"].link == "busybox" and not tree.gaps


def test_damaged_input_never_crashes() -> None:
    """Flip and cut bytes in every format. The answer may be poor, but there must be one."""
    from samples import PLANTED, wheel

    from probe.scan import scan_bytes
    seeds = [(DATA / "router-gzip.sqsh").read_bytes(), cpio(ROOT), PLANTED["npm-env"][0], wheel({"a.py": "x = 1"})]
    for seed in seeds:
        for i in range(0, 60):
            at = (i * 7919) % len(seed)
            broken = bytearray(seed)
            broken[at] ^= 0xFF
            scan_bytes("x", bytes(broken))
            scan_bytes("x", seed[:at])
