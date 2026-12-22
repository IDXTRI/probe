"""Rebuild tests/data/router-*.sqsh with the real mksquashfs, through WSL on Windows. Only needed when tests/images.py changes."""
import io
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

ROOT = Path(__file__).parents[1]
sys.path.insert(0, str(ROOT / "tests"))
from images import ROOT as FILES  # noqa: E402
from images import raw  # noqa: E402


def linux(p: Path) -> str:
    p = p.resolve()
    return f"/mnt/{p.drive[0].lower()}{p.as_posix()[2:]}" if p.drive else str(p)


out = ROOT / "tests" / "data"
out.mkdir(exist_ok=True)
with tempfile.TemporaryDirectory() as tmp:
    path = Path(tmp, "root.tar")
    with tarfile.open(path, "w") as tar:
        for name, body in FILES.items():
            info = tarfile.TarInfo(name)
            info.size, info.mode = len(raw(body)), 0o644
            tar.addfile(info, io.BytesIO(raw(body)))
        link = tarfile.TarInfo("bin/sh")
        link.type, link.linkname = tarfile.SYMTYPE, "busybox"
        tar.addfile(link)
    prefix = ["wsl", "--"] if sys.platform == "win32" else []
    subprocess.run([*prefix, "sh", linux(ROOT / "scripts" / "make_squashfs.sh"), linux(path), linux(out)], check=True)
print(*sorted(p.name for p in out.iterdir()))
