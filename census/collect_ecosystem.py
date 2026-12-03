#!/usr/bin/env python3
"""Discover, pin and collect public skill packages into a resumable census corpus."""
from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
import http.client
import errno
import gzip
import json
import lzma
import math
import os
from pathlib import Path, PurePosixPath
from queue import SimpleQueue
import re
import shutil
import sqlite3
import sys
import tarfile
import tempfile
import zlib
from time import monotonic
from urllib.error import HTTPError
from urllib.parse import quote
from zipfile import BadZipFile

from collection_activity import CollectionActivity
from collection_state import (TIERS, Checkpoints, add_repo, add_shard, canonicalize, initialize,
                              progress, record_repo_failure, save_snapshot, without_fork_qualifier)
from corpus_layout import buckets, tree_path
from github_source import MAX_ARCHIVE_BYTES, ArchiveLimit, GitHub, GitHubHTTPError, TransferInterrupted, repository_name, valid_commit
from git_snapshot import GitSnapshotError, capture_git
from package_store import BulkMirror, InvalidPackage, capture, publish

DEFAULT_MANIFEST = Path(__file__).with_name("sources_manifest.json")
EXIT_TIME_LIMIT_REACHED = 3


class RepositoryDataError(ValueError):
    """An upstream response or checkpoint field attributable to this single repository."""


def repo_object(github, path, stage):
    try:
        obj = github.json(path)
    except (ValueError, RecursionError) as exc:
        raise RepositoryDataError(f"{stage}: invalid JSON or character encoding") from exc
    if not isinstance(obj, dict):
        raise RepositoryDataError(f"{stage}: expected a JSON object")
    return obj


def read_manifest(path):
    data = json.loads(path.read_bytes())
    for name in data[TIERS[0]]:
        repository_name(name)
    for entry in data[TIERS[1]]:
        repository_name(entry["repo"])
        for path in [*entry["indexes"], *entry["directories"]]:
            if PurePosixPath(path).is_absolute() or ".." in PurePosixPath(path).parts or "\\" in path:
                raise ValueError("registry selectors must be repository-relative POSIX paths")
    wild = data[TIERS[2]]
    wild["queries"] = [without_fork_qualifier(q) for q in wild["queries"]]
    if not 0 <= wild["min_bytes"] <= wild["max_bytes"]:
        raise ValueError("invalid search byte range")
    for query in wild["queries"]:
        if "filename:skill.md" not in query.lower().split() or re.search(r"\b(?:path|size):", query, re.I):
            raise ValueError("queries must use filename:SKILL.md; size and path are supplied by the collector")
    if any(not re.fullmatch(r"[\w./-]+", prefix) or not prefix.strip("/") for prefix in wild["path_prefixes"]):
        raise ValueError("invalid search path prefix")
    return data


def collect_page(db, github, shard, prefixes):
    lo, hi, page = shard["lo"], shard["hi"], shard["page"]
    sizes = str(lo) if lo == hi else f"{lo}..{hi}"
    query = f"{shard['query']} size:{sizes}"
    if shard["prefix"]:
        query += " path:" + shard["prefix"]
    result = github.json("/search/code", {"q": query, "page": page, "per_page": 100})
    if not isinstance(result, dict):
        raise ValueError("invalid code search response")
    total, items = result.get("total_count"), result.get("items")
    if type(total) is not int or total < 0 or not isinstance(items, list) or len(items) > 100 or not isinstance(result.get("incomplete_results"), bool):
        raise ValueError("invalid code search response")
    incomplete = bool(shard["incomplete"] or result["incomplete_results"])
    total = max(total, shard["total"])
    with db:
        for index, item in enumerate(items):
            repo = item.get("repository") if isinstance(item, dict) else None
            if isinstance(repo, dict) and repo.get("private") is True:
                continue
            try:
                if not isinstance(repo, dict) or repo.get("private") is not False or not isinstance(item.get("path"), str):
                    raise ValueError("invalid repository or path")
                name = repository_name(repo.get("full_name"))
            except ValueError:
                db.execute("INSERT OR REPLACE INTO rejections VALUES('',?,?)",
                           (f"search/{shard['id']}/{page}/{index}", "invalid_search_item: malformed repository or path"))
                continue
            if PurePosixPath(item["path"]).name == "SKILL.md":
                add_repo(db, name, TIERS[2])
        received = shard["received"] + len(items)
        crowded = total > 900 or incomplete
        reason = None
        if crowded and lo < hi:
            middle = (lo + hi) // 2
            for left, right in ((lo, middle), (middle + 1, hi)):
                add_shard(db, shard["query"], left, right, shard["prefix"])
            status = "split"
        else:
            if crowded and not shard["prefix"]:
                for prefix in prefixes:
                    add_shard(db, shard["query"], lo, hi, prefix.rstrip("/"))
            if page < 10 and len(items) == 100 and received < min(total, 1000):
                status = "pending"
            elif incomplete or received < total:
                status = "partial"
                reason = "1000-result cap" if total > 1000 else ("incomplete_results" if incomplete else "short page")
            else:
                status = "done"
        db.execute("""UPDATE shards SET status=?,page=?,received=?,total=?,incomplete=?,reason=? WHERE id=?""",
                   (status, page + 1, received, total, incomplete, reason, shard["id"]))
        progress(db)


def mark(db, name, status, reason):
    with db:
        db.execute("UPDATE repos SET status=?,reason=? WHERE name=?", (status, reason, name))
        progress(db)


def is_trusted(db, name):
    return db.execute("SELECT 1 FROM repo_tiers WHERE repo=? AND tier IN (?,?) LIMIT 1",
                      (name, *TIERS[:2])).fetchone() is not None


def prepare_repo(db, github, row, wild_limit):
    """Pin the commit durably before handing its archive to a worker."""
    name = row["name"]
    sha = row["commit_sha"]
    try:
        repository_name(name)
    except ValueError as exc:
        raise RepositoryDataError("invalid_metadata: checkpoint repository name is invalid") from exc
    if sha is not None and not valid_commit(sha):
        raise RepositoryDataError("invalid_pinned_commit: checkpoint contains no valid Git object ID")
    if sha is None and db.execute("SELECT 1 FROM packages WHERE repo=? LIMIT 1", (name,)).fetchone():
        raise RepositoryDataError("invalid_pinned_commit: checkpoint has occurrences without their original pin")
    if sha is not None and sha != sha.lower():
        sha = sha.lower()
        with db:
            db.execute("UPDATE repos SET commit_sha=? WHERE name=?", (sha, name))
    trusted = is_trusted(db, name)
    fork = row["is_fork"]
    large_wild_repo = False
    if sha is None or fork not in (0, 1):
        meta = repo_object(github, "/repos/" + name, "invalid_metadata")
        size_kib = meta.get("size")
        large_wild_repo = not trusted and type(size_kib) is int and size_kib >= MAX_ARCHIVE_BYTES // 1024
        if type(meta.get("private")) is not bool:
            raise RepositoryDataError("invalid_metadata: missing boolean private flag")
        if meta.get("private") is not False or meta.get("visibility", "public") != "public":
            mark(db, name, "excluded", "repository is not public")
            return
        try:
            canonical = repository_name(meta.get("full_name"))
        except ValueError as exc:
            raise RepositoryDataError("invalid_metadata: invalid canonical repository name") from exc
        if canonical.casefold() != name.casefold():
            with db:
                canonicalize(db, name, canonical)
            return
        fork = meta.get("fork")
        if not isinstance(fork, bool):
            raise RepositoryDataError("invalid_metadata: missing boolean fork flag")
        with db:
            db.execute("UPDATE repos SET name=?,is_fork=? WHERE name=?", (canonical, fork, name))
        name = canonical
    if not trusted and fork:
        mark(db, name, "excluded_fork", "Tier 3 repository is a fork")
        return
    if sha is None:
        branch = meta.get("default_branch")
        stars, license_info = meta.get("stargazers_count"), meta.get("license")
        if not isinstance(branch, str) or not branch or type(stars) is not int or not 0 <= stars < 2**63:
            raise RepositoryDataError("invalid_metadata: invalid default branch or stargazer count")
        if license_info is not None and not isinstance(license_info, dict):
            raise RepositoryDataError("invalid_metadata: invalid license object")
        license_id = (license_info or {}).get("spdx_id")
        if license_id is not None and not isinstance(license_id, str):
            raise RepositoryDataError("invalid_metadata: invalid SPDX identifier")
        try:
            branch = quote(branch, safe="")
            if license_id:
                license_id.encode("utf-8")
        except UnicodeError as exc:
            raise RepositoryDataError("invalid_metadata: non-UTF-8 branch or SPDX identifier") from exc
        sha = repo_object(github, f"/repos/{name}/commits/{branch}", "invalid_pinned_commit").get("sha")
        if not valid_commit(sha):
            observed = f"string of length {len(sha)}" if isinstance(sha, str) else type(sha).__name__
            raise RepositoryDataError(f"invalid_pinned_commit: expected a non-null 40/64-hex Git object ID, API returned {observed}")
        sha = sha.lower()
        with db:
            db.execute("UPDATE repos SET commit_sha=?,stars=?,spdx_license=? WHERE name=?",
                       (sha, stars, license_id, name))
    if row["skill_count"] is not None and (type(row["skill_count"]) is not int or row["skill_count"] < 0):
        raise RepositoryDataError("invalid_metadata: invalid checkpoint skill count")
    if not trusted and row["skill_count"] is not None and row["skill_count"] > wild_limit:
        raise BulkMirror(row["skill_count"])
    return name, sha, None if trusted else wild_limit, large_wild_repo


def repo_failure(db, name, exc):
    if isinstance(exc, HTTPError):
        access_denied = isinstance(exc, GitHubHTTPError) and exc.code == 403 and not exc.rate_limited
        if exc.code == 422:
            status, reason = "rejected", f"invalid_git_object: {exc}"
        elif exc.code in (404, 409, 410, 451) or access_denied:
            status, reason = "unavailable", str(exc)
        else:
            raise exc
        with db:
            record_repo_failure(db, name, status, reason)
    elif isinstance(exc, BulkMirror):
        # A registry may have promoted this repo while its wild snapshot was being staged.
        if not is_trusted(db, name):
            with db:
                db.execute("""INSERT OR REPLACE INTO bulk_mirrors(repo_full_name,commit_sha,stars,skill_count)
                              SELECT name,commit_sha,stars,? FROM repos WHERE name=?""", (exc.skill_count, name))
                db.execute("UPDATE repos SET status='bulk_mirror',skill_count=?,reason=? WHERE name=?",
                           (exc.skill_count, str(exc), name))
                progress(db)
    else:
        reason = "invalid_archive: " + str(exc) if isinstance(exc, InvalidPackage) else str(exc)
        with db:
            record_repo_failure(db, name, "rejected", reason)


def fetch_and_stage(github, pin, registry, stage, tarball):
    name, sha, limit, large_wild_repo = pin
    try:
        if large_wild_repo:
            trigger = "repository size at or above archive limit"
        else:
            try:
                with github.archive(name, sha, stage, tarball=tarball) as archive:
                    return capture(archive, name, sha, registry, stage, limit)
            except (TransferInterrupted, ArchiveLimit) as exc:
                trigger = str(exc)
            except HTTPError as exc:
                if exc.code not in (408, 504):
                    raise
                trigger = str(exc)
        try:
            return capture_git(github, name, sha, registry, stage, limit)
        except GitSnapshotError as exc:
            raise RepositoryDataError(f"archive_recovery_failed: pin={sha}; archive={trigger}; {exc}") from exc
    except (tarfile.TarError, BadZipFile, gzip.BadGzipFile, zlib.error, lzma.LZMAError, EOFError, UnicodeError) as exc:
        raise InvalidPackage(f"unreadable repository archive ({type(exc).__name__})") from exc
    except OSError as exc:
        if exc.errno == errno.ENAMETOOLONG or getattr(exc, "winerror", None) == 206:
            raise InvalidPackage("archive member path exceeds the filesystem limit") from exc
        raise


def commit_staged(db, name, future, stage, output, repair):
    try:
        packages, rejected, linked = future.result()
    except (HTTPError, BulkMirror, InvalidPackage, RepositoryDataError) as exc:
        repo_failure(db, name, exc)
        return
    for digest in dict.fromkeys(p[3] for p in packages):
        publish(output, digest, stage / tree_path(digest).name, repair=repair)
    save_snapshot(db, name, packages, rejected, linked)


def registry_for(db, name, registries):
    if name.casefold() in registries:
        return registries[name.casefold()]
    for alias, in db.execute("SELECT alias FROM aliases WHERE name=?", (name,)):
        if alias.casefold() in registries:
            return registries[alias.casefold()]
    return {}


def collect_work(db, github, manifest, output, snapshots, args, deadline, activity):
    registries = {entry["repo"].casefold(): entry for entry in manifest[TIERS[1]]}
    window = 1 if args.workers == 1 else 2 * args.workers
    completed = SimpleQueue()
    in_flight = {}
    active_names = set()

    def expired():
        return deadline is not None and monotonic() >= deadline

    with tempfile.TemporaryDirectory(prefix=".census-", dir=output) as scratch, \
            ThreadPoolExecutor(max_workers=args.workers) as pool:
        while True:
            activity.phase = "select_work"
            rows = ()
            if not expired() and len(in_flight) < window:
                rows = db.execute("SELECT * FROM repos WHERE status='pending' ORDER BY name LIMIT ?", (window,)).fetchall()
                for row in rows:
                    if expired() or len(in_flight) == window:
                        break
                    name = row["name"]
                    if name.casefold() in active_names:
                        continue
                    activity.phase = "pin_repository"
                    try:
                        pin = prepare_repo(db, github, row, args.max_skills_per_wild_repo)
                    except (HTTPError, BulkMirror, RepositoryDataError) as exc:
                        repo_failure(db, name, exc)
                        pin = None
                    if pin is None:
                        if db.execute("SELECT 1 FROM repos WHERE name=? AND status!='pending'", (name,)).fetchone():
                            activity.run_repos += 1
                        snapshots.save(db)
                        continue
                    if expired():
                        break
                    stage = Path(tempfile.mkdtemp(dir=scratch))
                    future = pool.submit(fetch_and_stage, github, pin, registry_for(db, pin[0], registries),
                                         stage, args.workers > 1)
                    in_flight[future] = (pin[0], stage)
                    activity.in_flight = len(in_flight)
                    active_names.add(pin[0].casefold())
                    future.add_done_callback(completed.put)
            if in_flight:
                activity.phase = "wait_archive"
                future = completed.get()
                name, stage = in_flight.pop(future)
                activity.in_flight = len(in_flight)
                activity.phase = "publish_repository"
                active_names.remove(name.casefold())
                commit_staged(db, name, future, stage, output, args.reconcile_disk)
                if db.execute("SELECT 1 FROM repos WHERE name=? AND status!='pending'", (name,)).fetchone():
                    activity.run_repos += 1
                shutil.rmtree(stage)
                snapshots.save(db)
                continue
            if expired():
                return True
            if rows:
                continue
            shard = db.execute("SELECT * FROM shards WHERE status='pending' ORDER BY id LIMIT 1").fetchone()
            if shard is None:
                return False
            activity.phase = "search_shard"
            collect_page(db, github, shard, manifest[TIERS[2]]["path_prefixes"])
            snapshots.save(db)


def args_for(argv):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST, help="Three-tier JSON source manifest.")
    parser.add_argument("--output-dir", type=Path, required=True, help="Corpus root. Skills go under packages/.")
    parser.add_argument("--state-db", type=Path, help="Live SQLite state (default: OUTPUT_DIR/state.sqlite3).")
    parser.add_argument("--checkpoint-dir", type=Path, help="Publish an atomic latest.sqlite3 backup here.")
    parser.add_argument("--checkpoint-every", type=int, default=500,
                        help="Backup interval in committed search pages and package outcomes (default: 500).")
    parser.add_argument("--max-skills-per-wild-repo", type=int, default=500, metavar="N",
                        help="Quarantine a Tier 3-only repository above N skill roots (default: 500).")
    parser.add_argument("--reconcile-disk", action="store_true", help="Verify stored trees and requeue missing owners.")
    parser.add_argument("--workers", type=int, default=1, help="Concurrent archive downloads (default: 1).")
    parser.add_argument("--max-minutes", type=float, default=0,
                        help="Stop scheduling after this many minutes, drain and return 3 (default: 0, unlimited).")
    parser.add_argument("--heartbeat-seconds", type=float, default=0,
                        help="Emit phase, known totals and quota diagnostics on stderr (default: 0, disabled).")
    args = parser.parse_args(argv)
    if args.checkpoint_every < 1:
        parser.error("--checkpoint-every must be positive")
    if args.max_skills_per_wild_repo < 0:
        parser.error("--max-skills-per-wild-repo must be nonnegative")
    if args.workers < 1:
        parser.error("--workers must be positive")
    if not math.isfinite(args.max_minutes) or args.max_minutes < 0:
        parser.error("--max-minutes must be finite and nonnegative")
    if not math.isfinite(args.heartbeat_seconds) or args.heartbeat_seconds < 0:
        parser.error("--heartbeat-seconds must be finite and nonnegative")
    return args


def main(argv=None, *, github=None):
    args = args_for(argv)
    deadline = monotonic() + args.max_minutes * 60 if args.max_minutes else None
    try:
        manifest = read_manifest(args.manifest)
        output = args.output_dir.resolve()
        packages = output / "packages"
        state = args.state_db or (output / "state.sqlite3")
        if packages.is_symlink() or state.resolve().is_relative_to(packages) or (
                args.checkpoint_dir and args.checkpoint_dir.resolve().is_relative_to(packages)):
            raise ValueError("keep packages/, the state database and checkpoint storage separate")
        packages.mkdir(parents=True, exist_ok=True)
        buckets(packages)
        state.parent.mkdir(parents=True, exist_ok=True)
        activity = CollectionActivity()
        snapshots = Checkpoints(args.checkpoint_dir, args.checkpoint_every, state, activity)
        github = github or GitHub(token=os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN"))
        with closing(sqlite3.connect(state)) as db:
            initialized = False
            try:
                with activity.reporting(args.heartbeat_seconds, state, github):
                    counts = initialize(db, manifest, packages, args.max_skills_per_wild_repo,
                                        reconcile_disk=args.reconcile_disk, activity=activity)
                    initialized = True
                    try:
                        timed_out = collect_work(db, github, manifest, output, snapshots, args, deadline, activity)
                    finally:
                        snapshots.save(db, final=True)
                        activity.phase = "stopped"
            finally:
                # The heartbeat's read transaction must be closed before truncating the WAL.
                if initialized and db.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()[0]:
                    raise sqlite3.OperationalError("WAL checkpoint is busy")
            summary = {"disk_trees": counts[0], "missing_repos": counts[1]} if counts is not None else {}
            if timed_out:
                print(json.dumps({**summary, "time_limit_reached": True}))
                return EXIT_TIME_LIMIT_REACHED
            partial = db.execute("SELECT count(*) FROM shards WHERE status='partial'").fetchone()[0]
            print(json.dumps({**summary, "repos": dict(db.execute("SELECT status,count(*) FROM repos GROUP BY status")),
                              "packages": db.execute("""SELECT count(*) FROM packages p JOIN repos r
                                                       ON r.name=p.repo WHERE r.status='done'""").fetchone()[0],
                              "rejected_packages": db.execute("SELECT count(*) FROM rejections WHERE repo!='' AND skill_path!=''").fetchone()[0],
                              "rejected_repos": db.execute("SELECT count(*) FROM rejections WHERE skill_path=''").fetchone()[0],
                              "partial_shards": partial}))
            return 2 if partial else 0
    except (OSError, http.client.HTTPException, tarfile.TarError, EOFError, BadZipFile, ValueError, sqlite3.Error) as exc:
        print(f"collection stopped: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
