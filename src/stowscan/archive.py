"""Scan a package file before installing it: npm .tgz, sdist, wheel, or crate.

The archive is untrusted. It is unpacked into a temporary folder by this module,
not by `extractall`: only regular files are written, only below the target, and
size and count are capped so a decompression bomb ends in an error. The files are
then arranged the way a package manager would leave them, so a scan applies the
same rules as it would after an install.
"""

from __future__ import annotations

import json
import lzma
import shutil
import tarfile
import tempfile
import time
import zipfile
import zlib
from collections.abc import Callable, Iterator
from functools import partial
from pathlib import Path, PurePosixPath
from typing import Any

from stowscan.core.corpus import Corpus
from stowscan.core.engine import scan
from stowscan.core.models import Report

SUFFIXES = (".tgz", ".tar.gz", ".tar.bz2", ".tar.xz", ".tar", ".whl", ".zip", ".crate")
_MAX_FILES = 50_000
_MAX_FILE = 50 * 1024 * 1024
_MAX_TOTAL = 500 * 1024 * 1024
_MAX_PART = 200  # longest file name most systems accept

Member = tuple[str, int, Callable[[], bytes]]


class ArchiveError(ValueError):
    """The file is not a package archive, or not one that is safe to open."""


def is_archive(path: Path) -> bool:
    return path.name.lower().endswith(SUFFIXES) and path.is_file()


def _write(members: Iterator[Member], target: Path) -> list[str]:
    """Returns the names it could not write."""
    total, skipped = 0, []
    for count, (name, size, read) in enumerate(members, start=1):
        total += size
        if count > _MAX_FILES or total > _MAX_TOTAL:
            raise ArchiveError("the archive unpacks to more than any real package does")
        parts = [p for p in PurePosixPath(name.replace("\\", "/")).parts if p not in ("/", "..", ".")]
        # A colon is a drive or an alternate stream on Windows.
        if not parts or size > _MAX_FILE or any(":" in p or len(p.encode()) > _MAX_PART for p in parts):
            skipped.append(name)
            continue
        path = target.joinpath(*parts)
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(read())
        except OSError:  # a name this system cannot store
            skipped.append(name)
    return skipped


def _zip_member(archive: zipfile.ZipFile, info: zipfile.ZipInfo, password: bytes | None) -> bytes:
    with archive.open(info, pwd=password) as stream:
        return stream.read(_MAX_FILE)  # the declared size may be a lie


def unpack(path: Path, target: Path, password: bytes | None = None) -> list[str]:
    """Write the regular files of `path` below `target`. Returns the names left out."""
    try:
        if zipfile.is_zipfile(path):
            with zipfile.ZipFile(path) as z:
                files = (i for i in z.infolist() if not i.is_dir())
                return _write(((i.filename, i.file_size, partial(_zip_member, z, i, password)) for i in files), target)
        with tarfile.open(path) as t:

            def read(member: tarfile.TarInfo) -> bytes:
                stream = t.extractfile(member)
                return stream.read(_MAX_FILE) if stream else b""

            def regular() -> Iterator[Member]:
                for member in t:
                    if member.size > _MAX_TOTAL:
                        raise ArchiveError("the archive unpacks to more than any real package does")
                    if member.isreg():
                        yield member.name, member.size, partial(read, member)

            return _write(regular(), target)
    except (tarfile.TarError, zipfile.BadZipFile, zlib.error, lzma.LZMAError, EOFError, RuntimeError) as exc:
        raise ArchiveError(f"cannot read the archive: {exc}") from exc


def _shallowest(folder: Path, name: str) -> Path | None:
    found = sorted((p for p in folder.rglob(name) if p.is_file()), key=lambda p: (len(p.parts), str(p)))
    return found[0].parent if found else None


def _identity(folder: Path) -> tuple[str, str]:
    """Name and version from a wheel's or sdist's own metadata."""
    candidates = [*folder.glob("*.dist-info/METADATA"), folder / "PKG-INFO"]
    for path in candidates:
        if path.is_file():
            head = path.read_text(encoding="utf-8", errors="replace")[:20_000].splitlines()
            fields = dict(line.split(": ", 1) for line in reversed(head) if ": " in line)
            if fields.get("Name"):
                return fields["Name"].strip(), fields.get("Version", "").strip()
    return "", ""


def _move(source: Path, target: Path) -> None:
    """Rename a folder. On Windows an antivirus may hold new files for a moment."""
    for wait in (0.05, 0.2, 0.5):
        try:
            source.rename(target)
            return
        except PermissionError:
            time.sleep(wait)
    shutil.copytree(source, target, symlinks=True)


def arrange(raw: Path, root: Path, npm: bool = False) -> None:
    """Lay an unpacked package out under `root` as if it had been installed.

    `npm` says the file came as an npm package. Otherwise the outermost metadata
    decides what it is. On a tie the Python source layout
    wins, because there the hooks of a package.json are analyzed as well: adding a
    decoy file must not be a way to skip rules.
    """
    root.mkdir()
    far = 10**6

    def depth(folder: Path | None) -> int:
        return len(folder.parts) if folder else far

    info = min(
        (p for p in raw.rglob("*.dist-info") if (p / "METADATA").is_file()),
        key=lambda p: (len(p.parts), str(p)),
        default=None,
    )
    wheel = info.parent if info else None
    node = _shallowest(raw, "package.json")
    source = min((_shallowest(raw, n) for n in ("setup.py", "PKG-INFO")), key=depth)
    if npm and node is not None:
        _arrange_npm(node, root)
        return
    if source is not None and depth(source) <= min(depth(node), depth(wheel)):
        name, version = _identity(source)
        _move(source, root / "package")
    elif wheel is not None and depth(wheel) < depth(node):
        name, version = _identity(wheel)
        site = root / ".venv" / "lib" / "python3" / "site-packages"
        site.parent.mkdir(parents=True)
        _move(wheel, site)
    elif node is not None:
        _arrange_npm(node, root)
        return
    else:
        _move(raw, root / "package")
        return
    if name:
        requirement = f"{name}=={version}\n" if version else f"{name}\n"
        (root / "requirements.txt").write_text(requirement, encoding="utf-8")


def _arrange_npm(package: Path, root: Path) -> None:
    try:
        manifest = json.loads((package / "package.json").read_text(encoding="utf-8-sig", errors="replace"))
    except (ValueError, RecursionError):
        manifest = {}
    name = manifest.get("name") if isinstance(manifest, dict) else None
    version = manifest.get("version") if isinstance(manifest, dict) else None
    parts = str(name or "package").split("/")
    if len(parts) > 2 or any(p in ("", ".", "..") or ":" in p or "\\" in p or len(p) > _MAX_PART for p in parts):
        parts = ["package"]
    target = root.joinpath("node_modules", *parts)
    target.parent.mkdir(parents=True, exist_ok=True)
    _move(package, target)
    if name:
        app = {"dependencies": {str(name): str(version or "*")}}
        (root / "package.json").write_text(json.dumps(app), encoding="utf-8")


def scan_archive(
    path: Path,
    corpus: Corpus,
    ecosystems: list[str] | None = None,
    inspect: Callable[[Report, Path], None] | None = None,
    **options: Any,
) -> Report:
    """`engine.scan` for a package file. The report names the archive. `inspect` gets the
    report and the unpacked folder before that folder is deleted."""
    with tempfile.TemporaryDirectory(prefix="stowscan-", ignore_cleanup_errors=True) as work:
        root, skipped = lay_out(path, Path(work))
        report = scan(root, corpus, ecosystems, **options)
        if inspect:
            inspect(report, root)
    report.target = str(path)
    note_skipped(report, skipped)
    return report


def lay_out(path: Path, work: Path) -> tuple[Path, list[str]]:
    """Unpack a package file, or copy an unpacked package, into `work` and arrange it.
    Returns the folder to scan and the names that could not be written."""
    raw, root = work / "raw", work / "scan"
    if path.is_dir():
        ignored = shutil.ignore_patterns(".git", "node_modules")
        shutil.copytree(path, raw, symlinks=True, ignore=ignored)
        skipped: list[str] = []
    else:
        raw.mkdir()
        skipped = unpack(path, raw)
    arrange(raw, root, npm=path.name.lower().endswith(".tgz"))
    return root, skipped


def note_skipped(report: Report, skipped: list[str]) -> None:
    if skipped:
        shown = ", ".join(ascii(name[:80]) for name in skipped[:3])
        more = f" and {len(skipped) - 3} more" if len(skipped) > 3 else ""
        report.gaps.append(f"files in the archive that could not be unpacked: {shown}{more}")
