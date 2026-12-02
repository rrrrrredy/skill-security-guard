"""Durable discovery, pinned repository and provenance records for one manifest."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3

from corpus_layout import buckets, tree_path
from github_source import valid_commit
from package_store import matches_tree

TIERS = ("tier1_official", "tier2_registry", "tier3_wild_github")
SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS repos (
    name TEXT COLLATE NOCASE PRIMARY KEY, commit_sha TEXT, stars INTEGER, spdx_license TEXT,
    status TEXT NOT NULL DEFAULT 'pending', reason TEXT, is_fork INTEGER, skill_count INTEGER
);
CREATE INDEX IF NOT EXISTS repos_by_status ON repos(status, name);
CREATE TABLE IF NOT EXISTS aliases (alias TEXT COLLATE NOCASE PRIMARY KEY, name TEXT COLLATE NOCASE NOT NULL);
CREATE TABLE IF NOT EXISTS repo_tiers (
    repo TEXT COLLATE NOCASE NOT NULL, tier TEXT NOT NULL, PRIMARY KEY(repo,tier)
);
CREATE TABLE IF NOT EXISTS packages (
    source TEXT PRIMARY KEY, repo TEXT COLLATE NOCASE NOT NULL, skill_path TEXT NOT NULL,
    files TEXT NOT NULL, canonical_tree_sha256 TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS packages_by_repo ON packages(repo);
CREATE INDEX IF NOT EXISTS packages_by_tree ON packages(canonical_tree_sha256,source);
CREATE TABLE IF NOT EXISTS bulk_mirrors (
    repo_full_name TEXT COLLATE NOCASE NOT NULL, commit_sha TEXT NOT NULL, stars INTEGER NOT NULL,
    skill_count INTEGER NOT NULL, PRIMARY KEY(repo_full_name,commit_sha)
);
CREATE TABLE IF NOT EXISTS rejections (
    repo TEXT COLLATE NOCASE NOT NULL, skill_path TEXT NOT NULL, reason TEXT NOT NULL,
    PRIMARY KEY(repo,skill_path)
);
CREATE TABLE IF NOT EXISTS shards (
    id INTEGER PRIMARY KEY, query TEXT NOT NULL, lo INTEGER NOT NULL, hi INTEGER NOT NULL,
    prefix TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'pending', page INTEGER NOT NULL DEFAULT 1,
    received INTEGER NOT NULL DEFAULT 0, total INTEGER NOT NULL DEFAULT 0,
    incomplete INTEGER NOT NULL DEFAULT 0, reason TEXT, UNIQUE(query,lo,hi,prefix)
);
CREATE INDEX IF NOT EXISTS shards_by_status ON shards(status,id);
"""


def add_repo(db, name, tier):
    alias = db.execute("SELECT name FROM aliases WHERE alias=?", (name,)).fetchone()
    name = alias[0] if alias else name
    db.execute("INSERT OR IGNORE INTO repos(name) VALUES(?)", (name,))
    db.execute("INSERT OR IGNORE INTO repo_tiers VALUES(?,?)", (name, tier))
    if tier in TIERS[:2]:
        db.execute("""UPDATE repos SET status='pending',reason=NULL WHERE name=?
                      AND status IN ('excluded_fork','bulk_mirror')""", (name,))


def canonicalize(db, old, new):
    if old.casefold() == new.casefold():
        return
    db.execute("DELETE FROM aliases WHERE alias=?", (new,))
    db.execute("UPDATE aliases SET name=? WHERE name=?", (new, old))
    for row in db.execute("SELECT tier FROM repo_tiers WHERE repo=?", (old,)).fetchall():
        add_repo(db, new, row[0])
    db.execute("INSERT OR REPLACE INTO aliases VALUES(?,?)", (old, new))
    db.execute("DELETE FROM repo_tiers WHERE repo=?", (old,))
    db.execute("DELETE FROM repos WHERE name=?", (old,))


def add_shard(db, query, lo, hi, prefix=""):
    db.execute("INSERT OR IGNORE INTO shards(query,lo,hi,prefix) VALUES(?,?,?,?)", (query, lo, hi, prefix))


def fingerprint(manifest):
    return hashlib.sha256(json.dumps(manifest, sort_keys=True).encode()).hexdigest()


def without_fork_qualifier(query, *, flat_checkpoint=False):
    values = "true|false" if flat_checkpoint else "false"
    cleaned, removed = re.subn(rf"(?<!\S)fork:(?:{values})(?:\s+|$)", "", query, flags=re.I)
    return cleaned.rstrip() if removed else query


def reconcile_db_against_packages_dir(db, packages, activity=None):
    disk_trees = set()
    ordered = buckets(packages)
    if activity:
        activity.phase = "reconcile_disk"
        activity.buckets_total = len(ordered)
    for bucket in ordered:
        with os.scandir(bucket) as entries:
            for entry in entries:
                key = entry.name
                if not key.startswith(bucket.name) or not re.fullmatch("[0-9a-f]{64}", key):
                    continue
                digest = "sha256:" + key
                if entry.is_dir(follow_symlinks=False) and matches_tree(Path(entry.path), digest):
                    disk_trees.add(digest)
                if activity:
                    activity.trees_checked += 1
        if activity:
            activity.buckets_checked += 1
    if activity:
        activity.phase = "reconcile_owners"
    rows = db.execute("SELECT repo,canonical_tree_sha256 FROM packages")
    missing = {repo for repo, digest in rows if digest not in disk_trees}
    with db:
        db.executemany("DELETE FROM packages WHERE repo=?", ((name,) for name in missing))
        db.executemany("""UPDATE repos SET status='pending',reason=NULL
                          WHERE name=? AND status IN ('done','pending')""", ((name,) for name in missing))
    return len(disk_trees), len(missing)


def record_repo_failure(db, name, status, reason):
    """One ledger entry per whole repository. A root skill uses '.', never the empty path."""
    db.execute("UPDATE repos SET status=?,reason=? WHERE name=?", (status, reason, name))
    db.execute("INSERT OR REPLACE INTO rejections VALUES(?,'',?)", (name, reason))
    progress(db)


def repair_repo_rows(db, activity):
    missing = db.execute("""SELECT t.repo,t.tier FROM repo_tiers t LEFT JOIN repos r ON r.name=t.repo
                            WHERE r.name IS NULL""").fetchall()
    for name, tier in missing:
        add_repo(db, name, tier)
        alias = db.execute("SELECT name FROM aliases WHERE alias=?", (name,)).fetchone()
        if alias and alias[0].casefold() != name.casefold():
            db.execute("DELETE FROM repo_tiers WHERE repo=? AND tier=?", (name, tier))
        elif db.execute("SELECT 1 FROM packages WHERE repo=? LIMIT 1", (name,)).fetchone():
            if db.execute("SELECT status FROM repos WHERE name=?", (name,)).fetchone()[0] == "pending":
                record_repo_failure(db, name, "rejected", "invalid_pinned_commit: checkpoint lost the owner of recorded occurrences")
                if activity:
                    activity.run_repos += 1
    db.create_function("valid_git_oid", 1, valid_commit)
    invalid = db.execute("SELECT name FROM repos WHERE status='done' AND NOT valid_git_oid(commit_sha)").fetchall()
    for name, in invalid:
        record_repo_failure(db, name, "rejected", "invalid_pinned_commit: checkpoint contains no valid Git object ID")
        if activity:
            activity.run_repos += 1


def initialize(db, manifest, packages, wild_limit, *, reconcile_disk=False, activity=None):
    db.row_factory = sqlite3.Row
    db.executescript(SCHEMA)
    with db:
        settings = dict(db.execute("SELECT key,value FROM meta"))
        legacy = "manifest_sha256" in settings and "package_layout" not in settings
        current = fingerprint(manifest)
        wild = manifest[TIERS[2]]
        if settings.get("manifest_sha256", current) != current:
            # Root shards retain the original manifest's query order, even after splitting.
            old_queries = [r[0] for r in db.execute("""SELECT query FROM shards WHERE lo=? AND hi=?
                AND prefix='' AND status!='superseded' ORDER BY id""", (wild["min_bytes"], wild["max_bytes"]))]
            old_manifest = {**manifest, TIERS[2]: {**wild, "queries": old_queries}}
            queries = [q if q in wild["queries"] else without_fork_qualifier(q, flat_checkpoint=legacy)
                       for q in old_queries]
            if queries != wild["queries"] or fingerprint(old_manifest) != settings["manifest_sha256"]:
                raise ValueError("state database belongs to a different manifest")
            for obsolete in set(old_queries) - set(wild["queries"]):
                db.execute("UPDATE shards SET status='superseded' WHERE query=?", (obsolete,))
        if settings.get("max_skills_per_wild_repo", str(wild_limit)) != str(wild_limit):
            raise ValueError("resume with the recorded --max-skills-per-wild-repo, or use a fresh corpus and state")
        if legacy:
            columns = {row["name"] for row in db.execute("PRAGMA table_info(repos)")}
            for column in ("is_fork", "skill_count"):
                if column not in columns:
                    db.execute(f"ALTER TABLE repos ADD COLUMN {column} INTEGER")
            # Old completed snapshots recorded one package or rejection for every discovered root.
            db.execute("""UPDATE repos SET skill_count=(SELECT count(*) FROM packages WHERE repo=repos.name)
                        + (SELECT count(*) FROM rejections WHERE repo=repos.name),status='pending' WHERE status='done'""")
        db.executemany("INSERT OR REPLACE INTO meta VALUES(?,?)", [
            ("manifest_sha256", current), ("package_layout", "sha256-256"),
            ("max_skills_per_wild_repo", str(wild_limit))])
        db.execute("INSERT OR IGNORE INTO meta VALUES('progress', '0')")
        repair_repo_rows(db, activity)
        for name in manifest[TIERS[0]]:
            add_repo(db, name, TIERS[0])
        for entry in manifest[TIERS[1]]:
            add_repo(db, entry["repo"], TIERS[1])
        for query in wild["queries"]:
            add_shard(db, query, wild["min_bytes"], wild["max_bytes"])
        db.execute("""UPDATE shards SET status='pending',page=1,received=0,total=0,incomplete=0,reason=NULL
                      WHERE status='partial' AND reason IN ('incomplete_results','short page')""")
        # A restored SQLite backup may outlive Colab's package directory.
        if not reconcile_disk:
            if activity:
                activity.phase = "verify_presence"
            for row in db.execute("""SELECT canonical_tree_sha256,min(p.repo) AS repo FROM packages p
                      JOIN repos r ON r.name=p.repo WHERE r.status='done' GROUP BY canonical_tree_sha256"""):
                try:
                    path = tree_path(row["canonical_tree_sha256"])
                except ValueError:
                    db.execute("""UPDATE repos SET status='pending' WHERE status='done' AND name IN
                                  (SELECT repo FROM packages WHERE canonical_tree_sha256=?)""", (row["canonical_tree_sha256"],))
                    continue
                if not (packages / path / "SKILL.md").is_file():
                    db.execute("UPDATE repos SET status='pending' WHERE name=?", (row["repo"],))
                if activity:
                    activity.trees_checked += 1
    if reconcile_disk:
        return reconcile_db_against_packages_dir(db, packages, activity)


def progress(db, amount=1):
    db.execute("UPDATE meta SET value=CAST(value AS INTEGER)+? WHERE key='progress'", (amount,))


class Checkpoints:
    def __init__(self, directory, interval, live, activity=None):
        self.activity = activity
        self.latest = directory / "latest.sqlite3" if directory else None
        self.interval = interval
        self.last = None
        self.saved_changes = None
        if self.latest:
            self.staging = self.latest.with_name(".latest.sqlite3.tmp")
            if live.resolve() in (self.latest.resolve(), self.staging.resolve()):
                raise ValueError("restore latest.sqlite3 to a separate live --state-db")
            directory.mkdir(parents=True, exist_ok=True)

    def save(self, db, final=False):
        if self.latest is None:
            return
        if final and self.saved_changes == db.total_changes and self.latest.is_file():
            return
        value = int(db.execute("SELECT value FROM meta WHERE key='progress'").fetchone()[0])
        if self.last is None:
            self.last = 0
        if not final and value - self.last < self.interval:
            return
        if self.activity:
            self.activity.phase = "checkpoint"
        # Reuse the same staging name after a hard disconnect. Keep the previous backup until replacement.
        self.staging.unlink(missing_ok=True)
        try:
            dest = sqlite3.connect(self.staging)
            try:
                db.backup(dest)
            finally:
                dest.close()
            os.replace(self.staging, self.latest)
            self.last = value
            self.saved_changes = db.total_changes
        finally:
            self.staging.unlink(missing_ok=True)


def save_snapshot(db, repo, packages, rejected, linked):
    with db:
        for name in sorted(linked):
            add_repo(db, name, TIERS[1])
        db.execute("DELETE FROM packages WHERE repo=?", (repo,))
        db.execute("DELETE FROM rejections WHERE repo=?", (repo,))
        for key, path, files, digest in packages:
            db.execute("INSERT OR REPLACE INTO packages VALUES(?,?,?,?,?)",
                       (key, repo, path, json.dumps(files, ensure_ascii=False), digest))
        for path, reason in rejected:
            db.execute("INSERT OR REPLACE INTO rejections VALUES(?,?,?)", (repo, path, reason))
        db.execute("UPDATE repos SET status='done',skill_count=?,reason=NULL WHERE name=?",
                   (len(packages) + len(rejected), repo))
        db.execute("DELETE FROM bulk_mirrors WHERE repo_full_name=?", (repo,))
        progress(db, max(1, len(packages) + len(rejected)))
