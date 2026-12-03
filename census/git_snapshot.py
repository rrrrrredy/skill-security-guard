"""Collect skill members from immutable Git objects when a full archive is impractical."""
from __future__ import annotations

import hashlib
from pathlib import PurePosixPath
from urllib.error import HTTPError

from github_source import ArchiveLimit, TransferInterrupted, valid_commit
from package_store import EXCLUDED, MAX_SKILL_BYTES, GitBlob, InvalidPackage, capture_members, safe_parts

MAX_GIT_REQUESTS = 256
MAX_TREE_ENTRIES = 250_000
MAX_GIT_SECONDS = 300


class GitSnapshotError(Exception):
    """A repository-specific failure to obtain a complete, verified snapshot."""


class GitSnapshot:
    def __init__(self, github, name):
        self.github = github
        self.name = name
        self.requests = 0
        self.deadline = github.active_time() + MAX_GIT_SECONDS
        self.cache = {}
        self.cached_bytes = 0

    def check_connection(self):
        # A separate, small authenticated API read distinguishes an unreachable service
        # from a particular Git object that repeatedly stalls. Global errors propagate.
        try:
            health = self.github.json("/repos/" + self.name)
        except (ValueError, RecursionError) as exc:
            raise OSError("GitHub connectivity check returned invalid JSON") from exc
        if not isinstance(health, dict) or not isinstance(health.get("full_name"), str):
            raise OSError("GitHub connectivity check returned invalid repository metadata")

    def fetch(self, label, operation, *args):
        for attempt in range(2):
            if self.github.active_time() >= self.deadline:
                self.check_connection()
                raise GitSnapshotError(f"{label}: exceeded {MAX_GIT_SECONDS}s of active Git recovery")
            if self.requests >= MAX_GIT_REQUESTS:
                if attempt:
                    self.check_connection()
                raise GitSnapshotError(f"{label}: exceeded {MAX_GIT_REQUESTS} Git object requests")
            self.requests += 1
            try:
                return operation(*args)
            except ArchiveLimit as exc:
                raise GitSnapshotError(f"{label}: {exc}") from exc
            except (TransferInterrupted, HTTPError) as exc:
                if isinstance(exc, HTTPError) and exc.code not in (408, 504):
                    raise
                if attempt == 0:
                    self.github.sleep(1)
                    continue
                self.check_connection()
                raise GitSnapshotError(f"{label}: interrupted twice ({exc}); repository metadata reachable") from exc

    def members(self, pin):
        files = {}
        pending = [(PurePosixPath("."), pin, True)]
        entries_seen = 0
        while pending:
            prefix, oid, recursive = pending.pop()
            try:
                tree = self.fetch(f"tree {oid}", self.github.tree, self.name, oid, recursive)
            except (ValueError, RecursionError) as exc:
                raise GitSnapshotError(f"tree {oid}: invalid JSON") from exc
            if not isinstance(tree, dict) or type(tree.get("truncated")) is not bool or not isinstance(tree.get("tree"), list):
                raise GitSnapshotError(f"tree {oid}: missing entries or truncation flag")
            if tree["truncated"]:
                if not recursive:
                    raise GitSnapshotError(f"non-recursive tree {oid} is truncated; cannot establish complete inventory")
                pending.append((prefix, oid, False))
                continue
            entries_seen += len(tree["tree"])
            if entries_seen > MAX_TREE_ENTRIES:
                raise GitSnapshotError(f"tree inventory exceeds {MAX_TREE_ENTRIES} entries")
            for entry in tree["tree"]:
                if not isinstance(entry, dict) or not isinstance(entry.get("path"), str):
                    raise GitSnapshotError("invalid Git tree entry")
                parts = safe_parts(entry["path"])
                if not recursive and len(parts) != 1:
                    raise GitSnapshotError("unexpected nested path in non-recursive Git tree")
                if EXCLUDED.intersection(parts):
                    continue
                full = prefix.joinpath(*parts)
                kind, mode, object_id = entry.get("type"), entry.get("mode"), entry.get("sha")
                if not valid_commit(object_id):
                    raise GitSnapshotError(f"invalid Git object ID in tree {oid}")
                object_id = object_id.lower()
                if kind == "tree" and mode == "040000":
                    if not recursive:
                        pending.append((full, object_id, True))
                elif kind == "commit" and mode == "160000":
                    continue  # A submodule has no tracked files in the parent archive.
                elif kind == "blob" and mode in ("100644", "100755", "120000"):
                    size = entry.get("size")
                    if type(size) is not int or size < 0 or full in files:
                        raise GitSnapshotError(f"invalid size or duplicate path in tree {oid}")
                    files[full] = GitBlob(object_id, size, mode)
                else:
                    raise GitSnapshotError(f"unsupported entry type or mode in tree {oid}")
        return files

    def read(self, blob, limit):
        if blob.size > limit:
            raise InvalidPackage("skill exceeds 10 MiB")
        key = (blob.oid, blob.size)
        if key in self.cache:
            return self.cache[key]
        data = self.fetch(f"blob {blob.oid}", self.github.blob, self.name, blob.oid, blob.size)
        digest = hashlib.new("sha1" if len(blob.oid) == 40 else "sha256")
        digest.update(f"blob {len(data)}\0".encode("ascii"))
        digest.update(data)
        if len(data) != blob.size or digest.hexdigest() != blob.oid:
            raise GitSnapshotError(f"blob {blob.oid}: length or Git object hash mismatch")
        if self.cached_bytes + len(data) <= MAX_SKILL_BYTES:
            self.cache[key] = data
            self.cached_bytes += len(data)
        return data


def capture_git(github, repo, pin, registry, stage, wild_limit):
    snapshot = GitSnapshot(github, repo)
    return capture_members(snapshot.members(pin), snapshot.read, repo, pin, registry, stage, wild_limit)
