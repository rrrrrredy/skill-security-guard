"""Publish complete, portable skill directories from one immutable GitHub snapshot."""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
import errno
import hashlib
import os
from pathlib import Path, PurePosixPath, PureWindowsPath
import re
import stat
import tarfile
import unicodedata

from github_source import repository_name
from corpus_layout import tree_path

MAX_SKILL_BYTES = 10 * 1024 * 1024
# The v5.3.0 canonical tree excludes these directories.
EXCLUDED = {".git", ".mypy_cache", ".pytest_cache", "__pycache__", "node_modules", "venv", ".venv"}
LINK = re.compile(r"\]\(\s*<?https://github\.com/([A-Za-z0-9-]+/[A-Za-z0-9._-]+)"
                  r"(?=(?:/(?:tree|blob)/|/?[#)> \t]))", re.I)


class InvalidPackage(ValueError):
    """An unsafe, oversized or nonportable archive member."""


@dataclass(frozen=True)
class GitBlob:
    oid: str
    size: int
    mode: str


class BulkMirror(Exception):
    def __init__(self, skill_count):
        super().__init__(f"{skill_count} skill roots in wild repository")
        self.skill_count = skill_count


def entries(archive):
    if isinstance(archive, tarfile.TarFile):
        try:
            headers = archive.getmembers()
        except (ValueError, OverflowError) as exc:
            raise InvalidPackage("invalid tar member header") from exc
        for info in headers:
            yield info.name, info.isdir(), info
    else:
        for info in archive.infolist():
            yield info.orig_filename, info.is_dir(), info


def wild_skill_count(archive):
    return len({name for name, directory, _ in entries(archive) if not directory and
                name.endswith("/SKILL.md") and not EXCLUDED.intersection(name.split("/")[1:-1])})


def safe_parts(name):
    try:
        name.encode("utf-8")
    except UnicodeError as exc:
        raise InvalidPackage("non-UTF-8 member name") from exc
    parts = name.split("/")
    if ("\\" in name or "\0" in name or PureWindowsPath(name).drive or
            any(part in {"", ".", ".."} for part in parts)):
        raise InvalidPackage("unsafe repository archive path")
    return parts


def members(archive):
    result = {}
    wrapper = None
    for name, directory, info in entries(archive):
        parts = safe_parts(name.removesuffix("/"))
        if wrapper is None:
            wrapper = parts[0]
        if parts[0] != wrapper or (len(parts) == 1 and not directory):
            raise InvalidPackage("expected one GitHub archive wrapper")
        if directory:
            continue
        if EXCLUDED.intersection(parts[1:]):
            continue
        path = PurePosixPath(*parts[1:])
        if path in result:
            raise InvalidPackage("duplicate repository archive member")
        result[path] = info
    return result


def regular(info):
    if isinstance(info, GitBlob):
        return info.mode in {"100644", "100755"}
    if isinstance(info, tarfile.TarInfo):
        return info.isreg()
    return not (info.flag_bits & 1) and stat.S_IFMT(info.external_attr >> 16) in (0, stat.S_IFREG)


def member_size(info):
    return info.size if isinstance(info, (tarfile.TarInfo, GitBlob)) else info.file_size


def read_member(archive, info, limit):
    try:
        stream = archive.extractfile(info) if isinstance(info, tarfile.TarInfo) else archive.open(info)
        with stream:
            return stream.read(limit + 1)
    except (NotImplementedError, ValueError, OverflowError) as exc:
        raise InvalidPackage("invalid member header or unsupported compression") from exc
    except OSError as exc:
        if exc.errno is None and str(exc) == "Invalid data stream":  # bz2 ZIP member
            raise InvalidPackage("invalid compressed member data") from exc
        raise


def tree_digest(records):
    tree = hashlib.sha256()
    for name, size, digest in sorted(records):
        encoded = name.encode("utf-8")
        tree.update(len(encoded).to_bytes(8, "big") + encoded + size.to_bytes(8, "big") + bytes.fromhex(digest))
    return "sha256:" + tree.hexdigest()


def inventory(read, files):
    if sum(member_size(info) for _, info in files) > MAX_SKILL_BYTES:
        raise InvalidPackage("skill exceeds 10 MiB")
    seen = {}
    records = []
    payloads = []
    total = 0
    for rel, info in sorted(files, key=lambda pair: pair[0].as_posix()):
        if not regular(info):
            raise InvalidPackage("skill contains a link, encrypted entry or special file")
        parents = []
        for part in rel.parts:
            if (PureWindowsPath(part).is_reserved() or part.endswith((" ", ".")) or
                    any(ord(c) < 32 or c in '<>:"|?*' for c in part)):
                raise InvalidPackage("nonportable member name")
            parents.append(part)
            spelling = "/".join(parents)
            identity = unicodedata.normalize("NFC", spelling).casefold()
            kind = "file" if len(parents) == len(rel.parts) else "directory"
            if seen.setdefault(identity, (spelling, kind)) != (spelling, kind):
                raise InvalidPackage("case, Unicode or file/directory path collision")
        data = read(info, MAX_SKILL_BYTES - total)
        size = len(data)
        total += size
        if total > MAX_SKILL_BYTES:
            raise InvalidPackage("skill exceeds 10 MiB")
        if size != member_size(info):
            raise InvalidPackage("member length mismatch")
        records.append([rel.as_posix(), size, hashlib.sha256(data).hexdigest()])
        payloads.append((rel, data))
    return records, tree_digest(records), payloads


def matches_tree(root, digest):
    """Recompute the scanner's digest from regular files; propagate disk I/O errors."""
    records = []
    total = 0
    try:
        if not stat.S_ISDIR(root.lstat().st_mode) or not stat.S_ISREG((root / "SKILL.md").lstat().st_mode):
            return False
        pending = [root]
        while pending:
            with os.scandir(pending.pop()) as children:
                for entry in children:
                    path = Path(entry.path)
                    if entry.is_dir(follow_symlinks=False):
                        pending.append(path)
                        continue
                    info = entry.stat(follow_symlinks=False)
                    total += info.st_size
                    if not stat.S_ISREG(info.st_mode) or total > MAX_SKILL_BYTES:
                        return False
                    with path.open("rb") as stream:
                        data = stream.read(info.st_size + 1)
                    if len(data) != info.st_size:
                        return False
                    records.append((path.relative_to(root).as_posix(), len(data), hashlib.sha256(data).hexdigest()))
    except FileNotFoundError:
        return False
    return tree_digest(records) == digest


def publish(output, digest, staged, *, repair):
    dest = output / "packages" / tree_path(digest)
    bucket = dest.parent
    bucket.mkdir(exist_ok=True)
    if bucket.is_symlink():
        raise OSError(f"symlink at corpus bucket {bucket}")
    if os.path.lexists(dest):
        if matches_tree(dest, digest):
            return
        if not repair:
            raise OSError(f"existing corpus tree differs from its digest: {digest}; use --reconcile-disk")
        damaged = staged.with_suffix(".incomplete")
        dest.rename(damaged)
        try:
            staged.rename(dest)
        except OSError:
            damaged.rename(dest)
            raise
        return
    try:
        staged.rename(dest)
    except OSError as exc:
        if exc.errno not in (errno.EEXIST, errno.ENOTEMPTY) or not matches_tree(dest, digest):
            raise


def capture(archive, repo, sha, registry, stage, wild_limit=None):
    if wild_limit is not None:
        count = wild_skill_count(archive)
        if count > wild_limit:
            raise BulkMirror(count)
    return capture_members(members(archive), lambda info, limit: read_member(archive, info, limit),
                           repo, sha, registry, stage)


def capture_members(by_path, read, repo, sha, registry, stage, wild_limit=None):
    roots = {path.parent for path in by_path if path.name == "SKILL.md"}
    if wild_limit is not None and len(roots) > wild_limit:
        raise BulkMirror(len(roots))
    grouped = defaultdict(list)
    linked = set()
    indexes = set(registry.get("indexes", []))
    directories = {PurePosixPath(d) for d in registry.get("directories", [])}
    for path, info in by_path.items():
        root = next((p for p in path.parents if p in roots), None)
        if root is not None:
            grouped[root].append((path.relative_to(root), info))
        if path.as_posix() in indexes or (path.parent in directories and path.suffix.lower() == ".md"
                                          and path.name != "SKILL.md"):
            if not regular(info) or member_size(info) > MAX_SKILL_BYTES:
                raise InvalidPackage("invalid registry index")
            for match in LINK.finditer(read(info, MAX_SKILL_BYTES).decode("utf-8", "replace")):
                try:
                    linked.add(repository_name(match[1].removesuffix(".git")))
                except ValueError as exc:
                    raise InvalidPackage("invalid repository link in registry index") from exc
    packages = []
    rejected = []
    published = set()
    for root in sorted(roots):
        skill_path = root.as_posix()
        key = hashlib.sha256(f"{repo.casefold()}\0{sha}\0{skill_path}".encode()).hexdigest()
        try:
            files, digest, payloads = inventory(read, grouped[root])
        except InvalidPackage as exc:
            rejected.append((skill_path, str(exc)))
            continue
        if digest not in published:
            directory = stage / tree_path(digest).name
            directory.mkdir()
            for rel, data in payloads:
                target = directory.joinpath(*rel.parts)
                try:
                    target.parent.mkdir(parents=True, exist_ok=True)
                except RecursionError as exc:
                    raise InvalidPackage("archive member directory nesting exceeds the platform limit") from exc
                target.write_bytes(data)
            published.add(digest)
        packages.append((key, skill_path, files, digest))
    return packages, rejected, linked
