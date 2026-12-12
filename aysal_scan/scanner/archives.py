"""Scan inside archives (zip/jar/whl/tar...) and Docker/OCI image tarballs, without extracting anything.

Members are read in memory, one at a time. Hard limits protect against decompression bombs and
hostile archives: a cap on members, on bytes read in total, on a single member, and on nesting.
Encrypted members, links and special files are never read.
"""
from __future__ import annotations

import io
import json
import lzma
import sys
import tarfile
import zipfile
import zlib
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Iterator, Optional

ARCHIVE_SUFFIXES = (
    ".zip", ".whl", ".jar", ".war", ".ear", ".nupkg", ".egg",
    ".tar", ".tgz", ".tar.gz", ".tar.bz2", ".tbz2", ".tar.xz", ".txz",
)


def is_archive_name(name: str) -> bool:
    return name.lower().endswith(ARCHIVE_SUFFIXES)


@dataclass
class ArchiveLimits:
    max_members: int = 20_000
    max_total_bytes: int = 256 * 1024 * 1024       # everything read from one top-level archive
    max_member_bytes: int = 5 * 1024 * 1024
    max_depth: int = 2                              # an archive inside an archive inside a file


IMAGE_LIMITS = ArchiveLimits(max_members=500_000, max_total_bytes=4 * 1024 ** 3,
                             max_member_bytes=5 * 1024 * 1024, max_depth=3)


@dataclass
class ArchiveState:
    limits: ArchiveLimits
    members: int = 0
    total_bytes: int = 0
    skipped_large: int = 0
    skipped_encrypted: int = 0
    unreadable: int = 0
    reasons: list[str] = field(default_factory=list)
    permission_denied: bool = False
    stopped: Optional[str] = None
    notes: list[str] = field(default_factory=list)

    def room(self) -> bool:
        if self.stopped:
            return False
        if self.members >= self.limits.max_members:
            self.stopped = f"more than {self.limits.max_members} members"
        elif self.total_bytes >= self.limits.max_total_bytes:
            self.stopped = f"more than {self.limits.max_total_bytes // (1024 * 1024)} MB read"
        return not self.stopped


def _note_unreadable(state: ArchiveState, exc: Optional[BaseException] = None) -> None:
    """Count something that could not be read AND remember why (the exception being handled)."""
    state.unreadable += 1
    if exc is None:
        exc = sys.exc_info()[1]
    if isinstance(exc, PermissionError):
        state.permission_denied = True
    reason = (getattr(exc, "strerror", None) or type(exc).__name__) if exc is not None else "unknown error"
    if reason not in state.reasons:
        state.reasons.append(reason)


def _read_capped(fh, limit: int) -> Optional[bytes]:
    """Read at most ``limit`` bytes; None if the stream is longer (never trusts a declared size)."""
    data = fh.read(limit + 1)
    return None if len(data) > limit else data


def _iter_zip(fileobj, display: str, state: ArchiveState, depth: int) -> Iterator[tuple[str, bytes]]:
    try:
        zf = zipfile.ZipFile(fileobj)
    except (zipfile.BadZipFile, OSError, NotImplementedError, EOFError, zlib.error, lzma.LZMAError, ValueError):
        _note_unreadable(state)
        return
    with zf:
        for info in zf.infolist():
            if not state.room():
                return
            if info.is_dir():
                continue
            if info.flag_bits & 0x1:
                state.skipped_encrypted += 1
                continue
            if info.file_size > state.limits.max_member_bytes and not is_archive_name(info.filename):
                state.skipped_large += 1
                continue
            state.members += 1
            try:
                with zf.open(info) as fh:
                    data = _read_capped(fh, state.limits.max_member_bytes
                                        if not is_archive_name(info.filename)
                                        else state.limits.max_total_bytes // 4)
            except (RuntimeError, zipfile.BadZipFile, OSError, NotImplementedError, EOFError,
                    zlib.error, lzma.LZMAError, ValueError):
                _note_unreadable(state)
                continue
            if data is None:
                state.skipped_large += 1
                continue
            state.total_bytes += len(data)
            yield from _member(f"{display}!/{info.filename}", info.filename, data, state, depth)


def _iter_tar(fileobj, display: str, state: ArchiveState, depth: int) -> Iterator[tuple[str, bytes]]:
    try:
        tf = tarfile.open(fileobj=fileobj, mode="r:*")
    except (tarfile.TarError, OSError, EOFError, zlib.error, lzma.LZMAError, ValueError):
        _note_unreadable(state)
        return
    with tf:
        try:
            for member in tf:
                if not state.room():
                    return
                if not member.isfile() or PurePosixPath(member.name).name.startswith(".wh."):
                    continue
                nested = is_archive_name(member.name)
                if member.size > state.limits.max_member_bytes and not nested:
                    state.skipped_large += 1
                    continue
                state.members += 1
                fh = tf.extractfile(member)
                if fh is None:
                    continue
                try:
                    data = _read_capped(fh, state.limits.max_member_bytes if not nested
                                        else state.limits.max_total_bytes // 4)
                except (OSError, EOFError, tarfile.TarError, zlib.error, lzma.LZMAError, ValueError):
                    _note_unreadable(state)
                    continue
                if data is None:
                    state.skipped_large += 1
                    continue
                state.total_bytes += len(data)
                yield from _member(f"{display}!/{member.name}", member.name, data, state, depth)
        except (tarfile.TarError, OSError, EOFError, zlib.error, lzma.LZMAError, ValueError):
            _note_unreadable(state)


def _member(display: str, name: str, data: bytes, state: ArchiveState, depth: int):
    """Yield a member, or descend into it when it is itself an archive (bounded depth)."""
    if is_archive_name(name):
        if depth + 1 < state.limits.max_depth:
            yield from _iter_any(io.BytesIO(data), name, display, state, depth + 1)
        else:
            state.notes.append(f"{display}: nested archive not opened (depth limit)")
        return
    yield display, data


def _iter_any(fileobj, name: str, display: str, state: ArchiveState, depth: int):
    if name.lower().endswith((".zip", ".whl", ".jar", ".war", ".ear", ".nupkg", ".egg")):
        yield from _iter_zip(fileobj, display, state, depth)
    else:
        yield from _iter_tar(fileobj, display, state, depth)


def iter_archive(path: Path, limits: Optional[ArchiveLimits] = None):
    """Yield ``(display_path, bytes)`` for every readable member. Returns the state via ``.state``."""
    state = ArchiveState(limits or ArchiveLimits())
    gen = _iter_archive(Path(path), state)
    return state, gen


def _iter_archive(path: Path, state: ArchiveState):
    try:
        with open(path, "rb") as fh:
            yield from _iter_any(fh, path.name, str(path), state, 0)
    except OSError:
        _note_unreadable(state)


# --------------------------------------------------------------------------------------
# Docker / OCI image tarballs (`docker save image -o image.tar`)
# --------------------------------------------------------------------------------------

def _tar_json(tf: tarfile.TarFile, name: str):
    try:
        fh = tf.extractfile(name)
        return json.loads(fh.read(8 * 1024 * 1024)) if fh else None
    except (KeyError, ValueError, OSError, tarfile.TarError):
        return None


def is_image_tar(path: Path) -> bool:
    """True for a tarball in Docker (``manifest.json``) or OCI (``index.json``) image layout."""
    if not str(path).lower().endswith((".tar", ".tar.gz", ".tgz")):
        return False
    try:
        with tarfile.open(path, mode="r:*") as tf:
            names = set()
            for i, member in enumerate(tf):
                names.add(member.name.lstrip("./"))
                if i > 5000 or {"manifest.json", "index.json"} & names:
                    break
            return bool({"manifest.json", "index.json"} & names)
    except (tarfile.TarError, OSError, EOFError, zlib.error, lzma.LZMAError, ValueError):
        return False


def _blob(digest: str) -> str:
    algo, _, hexd = digest.partition(":")
    return f"blobs/{algo}/{hexd}"


def _image_layout(tf: tarfile.TarFile) -> list[tuple[str, list[str]]]:
    """Return [(config_member, [layer_members...]), ...] for Docker or OCI layouts."""
    docker = _tar_json(tf, "manifest.json")
    if isinstance(docker, list):
        return [(e.get("Config", ""), list(e.get("Layers", []))) for e in docker if isinstance(e, dict)]
    index = _tar_json(tf, "index.json")
    out = []
    pending = [m.get("digest", "") for m in (index or {}).get("manifests", []) if isinstance(m, dict)]
    seen: set[str] = set()
    while pending and len(seen) < 64:
        digest = pending.pop(0)
        if not digest or digest in seen:
            continue
        seen.add(digest)
        doc = _tar_json(tf, _blob(digest))
        if not isinstance(doc, dict):
            continue
        if "manifests" in doc:                                      # multi-platform index
            pending += [m.get("digest", "") for m in doc["manifests"] if isinstance(m, dict)]
        elif "layers" in doc:
            out.append((_blob(doc.get("config", {}).get("digest", "")) if doc.get("config") else "",
                        [_blob(layer.get("digest", "")) for layer in doc["layers"] if isinstance(layer, dict)]))
    return out


def iter_image(path: Path, limits: Optional[ArchiveLimits] = None):
    """Yield ``(display_path, bytes)`` for an image's config (ENV, build commands) and every file of every layer."""
    state = ArchiveState(limits or IMAGE_LIMITS)
    return state, _iter_image(Path(path), state)


def _iter_image(path: Path, state: ArchiveState):
    try:
        outer = tarfile.open(path, mode="r:*")
    except (tarfile.TarError, OSError, EOFError, zlib.error, lzma.LZMAError, ValueError):
        _note_unreadable(state)
        return
    with outer:
        for config, layers in _image_layout(outer):
            if config:
                try:
                    fh = outer.extractfile(config)
                    data = fh.read(state.limits.max_member_bytes) if fh else b""
                except (KeyError, OSError, tarfile.TarError):
                    data = b""
                if data:
                    yield f"{path}!config", data
            for number, layer in enumerate(layers, 1):
                if not state.room():
                    return
                try:
                    fh = outer.extractfile(layer)
                except (KeyError, tarfile.TarError):
                    _note_unreadable(state)
                    continue
                if fh is None:
                    continue
                label = f"{path}!layer{number}"
                yield from _iter_tar(fh, label, state, 1)
