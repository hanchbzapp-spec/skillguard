# -*- coding: utf-8 -*-
"""Build the release zip so that the same inputs always give the same bytes.

Why: a security tool nobody can verify is just another binary to trust.
If two people build from the same source and runtime, they must get the
same SHA-256. Then nobody has to take the maintainer's word for it.

What makes a zip non-reproducible, and what this does about it:
  file order      -> walked sorted, always
  timestamps      -> every entry fixed to 1980-01-01, the zip epoch
  permissions     -> fixed; the real mode does not travel to Windows anyway
  compression     -> deflate at a fixed level
  stray files     -> __pycache__ and .pyc never enter the archive

Usage:
    python tools/build.py --runtime <path to the python folder> [--out <zip>]

The runtime is not in this repository (47 MB of binaries). BUILD.md says
what it is and how to check the copy you have.
"""
import argparse
import hashlib
import zipfile
from pathlib import Path

EPOCH = (1980, 1, 1, 0, 0, 0)       # the earliest a zip can express
SKIP_DIRS = {"__pycache__", ".git"}
SKIP_SUFFIX = {".pyc", ".pyo"}
SKIP_NAMES = {"desktop.ini", ".DS_Store"}

# 0o644 / 0o755 shifted into the high half, where zip keeps unix modes
FILE_ATTR = (0o644 << 16)
EXEC_ATTR = (0o755 << 16)
EXEC_SUFFIX = {".exe", ".cmd", ".bat", ".dll", ".pyd"}


def collect(root: Path):
    """Every file under root, as (archive name, path), sorted and filtered."""
    out = []
    for p in root.rglob("*"):
        if not p.is_file():
            continue
        if any(part in SKIP_DIRS for part in p.parts):
            continue
        if p.suffix.lower() in SKIP_SUFFIX or p.name in SKIP_NAMES:
            continue
        out.append(p)
    # Sort on the archive name, not the filesystem order, which varies by OS.
    return sorted(out, key=lambda q: str(q.relative_to(root.parent)).replace("\\", "/"))


def build(src: Path, runtime: Path, extra, out: Path) -> str:
    """Assemble SkillGuard/ inside the archive: source, runtime, loose files."""
    staged = []
    for p in collect(src):
        rel = str(p.relative_to(src)).replace("\\", "/")
        staged.append(("SkillGuard/skillguard/" + rel, p))
    for p in collect(runtime):
        rel = str(p.relative_to(runtime)).replace("\\", "/")
        staged.append(("SkillGuard/python/" + rel, p))
    for f in extra:
        f = Path(f)
        if f.is_file():
            staged.append(("SkillGuard/" + f.name, f))
    staged.sort(key=lambda t: t[0])

    seen = set()
    for name, _ in staged:
        if name in seen:
            raise SystemExit(f"같은 이름이 두 번 들어간다: {name}")
        seen.add(name)

    out.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED, compresslevel=6) as z:
        for name, path in staged:
            info = zipfile.ZipInfo(name, date_time=EPOCH)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.create_system = 0          # say DOS, not whatever built it
            info.external_attr = (
                EXEC_ATTR if path.suffix.lower() in EXEC_SUFFIX else FILE_ATTR)
            z.writestr(info, path.read_bytes())

    return hashlib.sha256(out.read_bytes()).hexdigest()


def tree_hash(root: Path) -> str:
    """One hash over a folder: names and contents, order-independent.

    Lets the runtime be pinned without committing 47 MB to git.
    """
    h = hashlib.sha256()
    for p in collect(root):
        rel = str(p.relative_to(root)).replace("\\", "/")
        h.update(rel.encode("utf-8"))
        h.update(b"\0")
        h.update(hashlib.sha256(p.read_bytes()).digest())
    return h.hexdigest()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--runtime", required=True, type=Path,
                    help="the python folder that ships inside the zip")
    ap.add_argument("--src", default=Path("skillguard"), type=Path)
    ap.add_argument("--extra", nargs="*", default=["README.md", "SkillGuard.cmd"],
                    help="files placed next to the skillguard folder")
    ap.add_argument("--out", default=Path("dist/SkillGuard-Portable.zip"), type=Path)
    a = ap.parse_args()

    print("runtime sha256  ", tree_hash(a.runtime))
    digest = build(a.src, a.runtime, a.extra, a.out)
    print("package sha256  ", digest)
    print("wrote           ", a.out, f"({a.out.stat().st_size:,} bytes)")


if __name__ == "__main__":
    main()
