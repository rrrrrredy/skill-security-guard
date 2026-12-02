"""Opt-in collector heartbeat. The reporting thread only reads committed SQLite state."""
from contextlib import closing, contextmanager
import json
from pathlib import Path
import sqlite3
import sys
from threading import Event, Thread


class CollectionActivity:
    def __init__(self):
        # Only the collection thread mutates these fields.
        self.phase = "initialize"
        self.in_flight = 0
        self.run_repos = 0
        self.buckets_checked = 0
        self.buckets_total = 0
        self.trees_checked = 0

    def emit(self, database, github):
        fields = {**vars(self), **github.quota_status()}
        try:
            with closing(sqlite3.connect(Path(database).resolve().as_uri() + "?mode=ro", uri=True, timeout=0)) as db:
                db.execute("BEGIN")
                repos = dict(db.execute("SELECT status,count(*) FROM repos GROUP BY status"))
                shards = dict(db.execute("SELECT status,count(*) FROM shards WHERE status!='superseded' GROUP BY status"))
                value = db.execute("SELECT value FROM meta WHERE key='progress'").fetchone()
                fields.update(progress=int(value[0]) if value else None,
                              repos_finished=sum(repos.values()) - repos.get("pending", 0), repos_known=sum(repos.values()),
                              shards_processed=sum(shards.values()) - shards.get("pending", 0), shards_known=sum(shards.values()))
        except sqlite3.OperationalError as exc:
            # During schema initialization or an exclusive lock, phase and quota are still observable.
            fields["counts_unavailable"] = str(exc)
        print("census-heartbeat " + json.dumps(fields, separators=(",", ":")), file=sys.stderr, flush=True)

    @contextmanager
    def reporting(self, interval, database, github):
        if not interval:
            yield
            return
        stop = Event()
        def report():
            while not stop.wait(interval):
                self.emit(database, github)
        thread = Thread(target=report, name="census-heartbeat", daemon=True)
        thread.start()
        try:
            yield
        finally:
            stop.set()
            thread.join()
            self.emit(database, github)
