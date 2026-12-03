"""Resume a pinned repository through interrupted codeload streams and real loopback Git API calls."""
from contextlib import closing, redirect_stderr
import hashlib
import http.client
import io
import sqlite3
from unittest.mock import patch

from test_census_pipeline import CensusFixture, GitHub, collector, results, skill


def git_oid(data):
    return hashlib.sha1(b"blob " + str(len(data)).encode() + b"\0" + data).hexdigest()


def interrupt_reads(client, fault):
    """Fail only HTTP body reads, after the request received its headers."""
    open_request = client.opener.open
    def open_response(request, **kwargs):
        response = open_request(request, **kwargs)
        error = fault(request.selector)
        if error is not None:
            def fail(*args, **kwargs):
                raise error
            response.read = response.read1 = fail
        return response
    return patch.object(client.opener, "open", open_response)


class ArchiveRecovery(CensusFixture):
    def pin_pending(self, name, sha):
        with closing(sqlite3.connect(self.db)) as db, db:
            collector.add_repo(db, name, collector.TIERS[2])
            db.execute("UPDATE repos SET commit_sha=?,is_fork=0 WHERE name=?", (sha, name))

    def test_last_pending_timeout_is_quarantined_then_search_and_next_repo_finish(self):
        self.config(query=True)
        self.assertEqual(self.collect(), 0)
        name = "wild/stalled"
        data = skill("stalled")
        pin = self.hub.repo(name, {"s/SKILL.md": data})
        self.pin_pending(name, pin)
        with closing(sqlite3.connect(self.db)) as db, db:
            db.executemany("INSERT INTO repos(name,status,commit_sha,is_fork) VALUES(?,'done',?,0)",
                           ((f"old/r{i}", pin) for i in range(47648)))
            db.execute("UPDATE shards SET page=1,status='pending'")
            db.execute("UPDATE meta SET value='2566117' WHERE key='progress'")
            self.assertEqual(db.execute("SELECT sum(status!='pending'),count(*) FROM repos").fetchone(), (47648,47649))
        self.hub.repo("wild/next", {"SKILL.md": skill("next")})
        self.hub.search = lambda q, page: results(1, page, "wild/next")
        respond = self.hub.respond
        blob = git_oid(data)
        base = f"/repos/{name}"
        def serve(path, params):
            if path == f"{base}/git/trees/{pin}":
                return 200, {}, {"truncated": False, "tree": [
                    {"type":"blob","mode":"100644","path":"s/SKILL.md","size":len(data),"sha":blob}]}
            if path == f"{base}/git/blobs/{blob}":
                return 200, {}, data
            return respond(path, params)
        self.hub.respond = serve
        client = GitHub(self.hub.url, sleep=lambda _: None)
        def fault(path):
            if path in (f"{base}/tarball/{pin}", f"{base}/git/blobs/{blob}"):
                return TimeoutError("The read operation timed out")
        with interrupt_reads(client, fault):
            self.assertEqual(self.collect("--reconcile-disk", "--workers", "4", github=client), 0)
        with closing(sqlite3.connect(self.ckpt/"latest.sqlite3")) as db:
            status, reason = db.execute("SELECT status,reason FROM repos WHERE name=?", (name,)).fetchone()
            self.assertEqual(status, "rejected")
            self.assertIn("timed out", reason)
            self.assertIn("blob", reason)
            self.assertEqual(db.execute("SELECT skill_path,reason FROM rejections WHERE repo=?", (name,)).fetchall(),
                             [("", reason)])
            self.assertEqual(db.execute("SELECT repo FROM packages").fetchall(), [("wild/next",)])
            self.assertEqual(db.execute("SELECT sum(status!='pending'),count(*) FROM repos").fetchone(), (47650,47650))
            self.assertEqual(db.execute("SELECT value FROM meta WHERE key='progress'").fetchone(), ("2566120",))
            self.assertEqual(db.execute("SELECT status FROM shards").fetchone(), ("done",))
        self.assertEqual(self.hub.calls[f"{base}/tarball/{pin}"], 1)
        self.assertEqual(self.hub.calls[f"{base}/git/blobs/{blob}"], 2)
        before = self.hub.calls.copy()
        self.assertEqual(self.collect("--workers", "4"), 0)
        self.assertEqual(self.hub.calls, before)

    def test_size_and_broken_stream_recover_identical_nested_trees_from_required_blobs(self):
        self.config(query=True)
        files = {"release.bin": b"unrelated", "skills/outer/SKILL.md": skill("outer"),
                 "skills/outer/app.py": b"\x00\xff", "skills/outer/inner/SKILL.md": skill("inner"),
                 "skills/outer/node_modules/ignore": b"excluded"}
        names = ("wild/archive", "wild/broken", "wild/large", "wild/oversize")
        pins = {n:self.hub.repo(n, files) for n in names}
        hits = [results(1, 1, n)["items"][0] for n in names]
        self.hub.search = lambda q, page: {"total_count":len(hits), "incomplete_results":False, "items":hits}
        entries = [{"path":path,"type":"blob","mode":"100644","size":len(data),"sha":git_oid(data)}
                   for path, data in files.items()]
        blobs = {git_oid(data):data for data in files.values()}
        tree_oid = git_oid(b"subtree")
        respond = self.hub.respond
        def serve(path, params):
            parts = path.split("/")
            name = "/".join(parts[2:4])
            if path == "/repos/wild/large":
                code, headers, meta = respond(path, params)
                return code, headers, {**meta, "size": 4 * 1024 * 1024}
            if path.startswith("/repos/wild/oversize/tarball/"):
                return 200, {"Content-Length":str(4 * 1024**3)}, b""
            if parts[4:6] == ["git", "trees"]:
                if name == "wild/large" and parts[-1] == pins[name]:
                    if "recursive" in params:
                        return 200, {}, {"tree":entries[:1], "truncated":True}
                    return 200, {}, {"tree":[entries[0], {"path":"skills", "type":"tree", "mode":"040000",
                                                           "sha":tree_oid}], "truncated":False}
                selected = entries if parts[-1] == pins[name] else [
                    {**e, "path":e["path"].removeprefix("skills/")} for e in entries if e["path"].startswith("skills/")]
                return 200, {}, {"tree":selected, "truncated":False}
            if parts[4:6] == ["git", "blobs"]:
                return 200, {}, blobs[parts[-1]]
            return respond(path, params)
        self.hub.respond = serve
        client = GitHub(self.hub.url, sleep=lambda _: None)
        with interrupt_reads(client, lambda path: http.client.IncompleteRead(b"partial")
                             if path.startswith("/repos/wild/broken/tarball/") else None):
            self.assertEqual(self.collect("--workers", "4", github=client), 0)
        with closing(sqlite3.connect(self.db)) as db:
            for name in names[1:]:
                self.assertEqual(db.execute("SELECT skill_path,files,canonical_tree_sha256 FROM packages WHERE repo=? ORDER BY skill_path",
                                            (name,)).fetchall(),
                                 db.execute("SELECT skill_path,files,canonical_tree_sha256 FROM packages WHERE repo=? ORDER BY skill_path",
                                            (names[0],)).fetchall())
            self.assertEqual(db.execute("SELECT count(*) FROM packages").fetchone(), (8,))
        self.assertEqual(len(list((self.out/"packages").glob("*/*/SKILL.md"))), 2)
        for name in names[1:]:
            for path, data in files.items():
                wanted = path.startswith("skills/") and "node_modules" not in path
                self.assertEqual(self.hub.calls[f"/repos/{name}/git/blobs/{git_oid(data)}"], int(wanted))
        self.assertEqual(self.hub.calls[f"/repos/wild/large/tarball/{pins['wild/large']}"], 0)
        self.assertEqual(self.hub.calls[f"/repos/wild/archive/git/trees/{pins['wild/archive']}"], 0)

    def test_fallback_global_outage_and_rate_limit_leave_checkpoint_pending(self):
        self.config()
        self.assertEqual(self.collect(), 0)
        name = "wild/resumable"
        pin = self.hub.repo(name, {"SKILL.md": skill("resumed")})
        self.pin_pending(name, pin)
        now = [1000.]
        def sleep(seconds):
            now[0] += seconds
        client = GitHub(self.hub.url, sleep=sleep, now=lambda:now[0])
        respond = self.hub.respond
        def serve(path, params):
            if "/git/trees/" in path:
                if offline:
                    return 200, {}, {"tree":[], "truncated":False}
                return 429, {"Retry-After":"1"}, {"message":"rate limit"}
            return respond(path, params)
        self.hub.respond = serve
        for offline in (True, False):
            with interrupt_reads(client, lambda path: TimeoutError("The read operation timed out")
                                 if offline or "/tarball/" in path else None), redirect_stderr(io.StringIO()) as errors:
                self.assertEqual(self.collect("--workers", "4", github=client), 1)
            self.assertIn("timed out" if offline else "rate_limited", errors.getvalue())
            with closing(sqlite3.connect(self.ckpt/"latest.sqlite3")) as db:
                self.assertEqual(db.execute("SELECT commit_sha,status FROM repos").fetchall(), [(pin, "pending")])
                self.assertEqual(db.execute("SELECT count(*) FROM rejections").fetchone(), (0,))
        self.hub.respond = respond
        self.assertEqual(self.collect("--workers", "4", github=client), 0)

    def test_unrecoverable_size_limit_and_wrong_blob_never_publish_partial_trees(self):
        self.config(query=True)
        names = ("wild/truncated", "wild/bad-blob")
        for name in names:
            self.hub.repo(name, {"SKILL.md": skill("expected")})
        hits = [results(1, 1, n)["items"][0] for n in names]
        self.hub.search = lambda q, page: {"total_count":2, "incomplete_results":False, "items":hits}
        payload = skill("expected")
        blob = git_oid(payload)
        entry = {"path":"s/SKILL.md", "type":"blob", "mode":"100644", "size":len(payload), "sha":blob}
        respond = self.hub.respond
        def serve(path, params):
            if "/tarball/" in path:
                return 200, {"Content-Length":str(4 * 1024**3)}, b""
            if "/git/trees/" in path:
                return 200, {}, {"tree":[entry], "truncated":path.startswith("/repos/wild/truncated/")}
            if "/git/blobs/" in path:
                return 200, {}, b"x" * len(payload)
            return respond(path, params)
        self.hub.respond = serve
        self.assertEqual(self.collect("--workers", "4"), 0)
        with closing(sqlite3.connect(self.ckpt/"latest.sqlite3")) as db:
            self.assertEqual(db.execute("SELECT count(*) FROM repos WHERE status='rejected'").fetchone(), (2,))
            reasons = dict(db.execute("SELECT repo,reason FROM rejections WHERE skill_path=''"))
            self.assertIn("truncated", reasons[names[0]])
            self.assertIn("blob", reasons[names[1]])
            self.assertEqual(db.execute("SELECT count(*) FROM packages").fetchone(), (0,))
        self.assertFalse(list((self.out/"packages").glob("*/*")))
        self.assertEqual(self.hub.calls[f"/repos/wild/truncated/git/blobs/{blob}"], 0)
