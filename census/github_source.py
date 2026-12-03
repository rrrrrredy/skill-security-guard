"""Read-only GitHub REST client for public code search and pinned repository archives."""
from __future__ import annotations

from contextlib import contextmanager, ExitStack
from email.utils import parsedate_to_datetime
import gzip
import http.client
import json
import math
from pathlib import Path
import re
import ssl
import tarfile
import tempfile
from threading import Lock, local
import time
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode, urlsplit
from urllib.request import BaseHandler, Request, build_opener
from zipfile import BadZipFile, ZipFile

REPO = re.compile(r"[A-Za-z0-9-]+/[A-Za-z0-9._-]+\Z")
RATE_ATTEMPTS = 9
RATE_HEADERS = ("Retry-After", "X-RateLimit-Remaining", "X-RateLimit-Reset", "X-RateLimit-Resource")
MAX_ARCHIVE_BYTES = 128 * 1024 * 1024
MAX_EXPANDED_BYTES = 512 * 1024 * 1024
ARCHIVE_SECONDS = 180
CHUNK = 1024 * 1024


class TransferInterrupted(OSError):
    """An interrupted HTTP response, distinct from a local file I/O failure."""


class ArchiveLimit(ValueError):
    """The whole-repository representation exceeded its transfer or expansion budget."""


def remote_read(operation, *args, **kwargs):
    interrupted = (TimeoutError, ssl.SSLEOFError, http.client.IncompleteRead, http.client.RemoteDisconnected,
                   ConnectionResetError, ConnectionAbortedError, BrokenPipeError)
    try:
        return operation(*args, **kwargs)
    except interrupted as exc:
        raise TransferInterrupted(f"{type(exc).__name__}: {exc}") from exc
    except URLError as exc:
        if isinstance(exc.reason, interrupted):
            raise TransferInterrupted(f"{type(exc.reason).__name__}: {exc.reason}") from exc
        raise


def response_chunks(response, label, byte_limit):
    length = response.headers.get("Content-Length")
    if length is not None:
        length = length.strip()
        if not length.isascii() or not length.isdigit() or len(length) > 20:
            raise TransferInterrupted(f"invalid {label} Content-Length")
        length = int(length)
        if length > byte_limit:
            raise ArchiveLimit(f"{label} Content-Length {length} exceeds {byte_limit} bytes")
    # The headers have arrived after the quota gate. read1 yields after one network read.
    deadline = time.monotonic() + ARCHIVE_SECONDS
    copied = 0
    while chunk := remote_read(response.read1, min(CHUNK, byte_limit - copied + 1)):
        copied += len(chunk)
        if copied > byte_limit:
            raise ArchiveLimit(f"{label} exceeds {byte_limit} bytes")
        if time.monotonic() >= deadline:
            raise TransferInterrupted(f"{label} timed out after {ARCHIVE_SECONDS}s")
        yield chunk
    if length is not None and copied != length:
        raise TransferInterrupted(f"incomplete {label} download: {copied} of {length} bytes")


def valid_commit(value):
    """Full non-null Git SHA-1 or SHA-256 object name, never a ref or abbreviation."""
    return (isinstance(value, str) and re.fullmatch(r"[0-9a-fA-F]{40}(?:[0-9a-fA-F]{24})?", value) is not None
            and bool(value.strip("0")))


def repository_name(value):
    if not isinstance(value, str) or not REPO.fullmatch(value) or value.split("/")[1] in {".", ".."}:
        raise ValueError(f"invalid GitHub repository name: {value!r}")
    return value


def retry_deadline(headers, now, attempt):
    until = now
    retry = headers.get("Retry-After", "").strip()
    if retry.isdigit():
        until = now + int(retry)
    elif retry:
        try:
            until = parsedate_to_datetime(retry).timestamp()
        except (ValueError, TypeError, OverflowError):
            pass  # Use the quota reset or the fallback below for an invalid HTTP date.
    reset = headers.get("X-RateLimit-Reset", "").strip()
    if headers.get("X-RateLimit-Remaining") in (None, "0") and reset.isdigit():
        until = max(until, int(reset) + 1)
    return until if until > now else now + min(90 * 2**attempt, 1800)


def redacted(text, token):
    if token:
        text = text.replace(token, "[redacted]")
    text = re.sub(r'''https?://[^\s"'<>]+''', "[url]", text, flags=re.I)
    text = re.sub(r"\b(?:Bearer|Basic)\s+[\w.+/~=-]+|\b(?:github_pat_|gh[pousr]_)[\w]+",
                  "[redacted]", text, flags=re.I)
    text = re.sub(r'''(["']?(?:access_token|token|signature|password|api[_-]?key)["']?\s*[:=]\s*["']?)[^&\s"',}]+''',
                  r"\1[redacted]", text, flags=re.I)
    return "".join(ch if ch.isprintable() else " " for ch in text)


class GitHubHTTPError(HTTPError):
    def __init__(self, error, body, token, retry_at=None):
        self.rate_limited = retry_at is not None
        parts = urlsplit(error.geturl())
        target = redacted(parts.netloc.rsplit("@", 1)[-1] + parts.path, token)
        details = ["rate_limited" if self.rate_limited else "request_failed", f"target={target}"]
        if self.rate_limited:
            details.append(f"retry_at={math.ceil(retry_at)}")
        safe_headers = {key: redacted(error.headers[key], token)[:200] for key in RATE_HEADERS if key in error.headers}
        details.extend(f"{key}={value}" for key, value in safe_headers.items())
        details.append("body=" + redacted(body, token)[:200])
        super().__init__(target, error.code, " ".join(details), safe_headers, None)


class _WaitForQuota(BaseHandler):
    """urllib runs request processors on each hop, including redirected archive downloads."""
    def __init__(self, wait):
        self.wait = wait

    def http_request(self, request):
        self.wait(request.full_url)
        return request

    https_request = http_request


class GitHub:
    def __init__(self, base_url="https://api.github.com", token=None, *, sleep=time.sleep, now=time.time):
        self.base = base_url.rstrip("/")
        self.token = token
        self.sleep = sleep
        self.now = now
        self.available = {}
        self.cooldown_until = 0.
        self.waiting_requests = 0
        self.lock = Lock()
        self.thread_time = local()
        self.opener = build_opener(_WaitForQuota(self._wait))

    def _resource(self, url):
        if url.startswith(self.base + "/"):
            return "code_search" if url.partition("?")[0] == self.base + "/search/code" else "core"
        return None

    def _wait(self, url):
        bucket = self._resource(url)
        while True:
            with self.lock:
                delay = max(self.cooldown_until, self.available.get(bucket, 0)) - self.now()
                if delay <= 0:
                    return
                self.waiting_requests += 1
            started = time.monotonic()
            try:
                self.sleep(delay)
            finally:
                self.thread_time.quota = getattr(self.thread_time, "quota", 0.) + (time.monotonic() - started)
                with self.lock:
                    self.waiting_requests -= 1

    def active_time(self):
        """Per-worker elapsed time excluding time spent in the shared quota gate."""
        return time.monotonic() - getattr(self.thread_time, "quota", 0.)

    def quota_status(self):
        with self.lock:
            now = self.now()
            return {"waiting_requests": self.waiting_requests,
                    "cooldown_seconds": max(0, math.ceil(self.cooldown_until - now)),
                    "resource_cooldowns": {key or "archive": math.ceil(until - now)
                                           for key, until in self.available.items() if until > now}}

    def _open(self, path, params=None, *, accept="application/vnd.github+json"):
        url = self.base + path + ("?" + urlencode(params) if params else "")
        request = Request(url, headers={"Accept": accept,
                                        "User-Agent": "skill-security-guard-census/5.3.0",
                                        "X-GitHub-Api-Version": "2022-11-28"})
        # Only the initial API request receives credentials, including for archive redirects.
        if self.token:
            request.add_unredirected_header("Authorization", "Bearer " + self.token)
        for attempt in range(RATE_ATTEMPTS):
            try:
                response = remote_read(self.opener.open, request, timeout=90)
            except HTTPError as exc:
                with exc:
                    body = exc.read(8192).decode("utf-8", "replace")
                h = exc.headers
                limited = exc.code == 429 or (exc.code == 403 and (
                    "Retry-After" in h or h.get("X-RateLimit-Remaining") == "0"
                    or "rate limit" in body.lower() or "abuse" in body.lower()))
                if not limited:
                    raise GitHubHTTPError(exc, body, self.token) from None
                until = retry_deadline(h, self.now(), attempt)
                with self.lock:
                    self.cooldown_until = max(self.cooldown_until, until)
                    retry_at = self.cooldown_until
                if attempt + 1 == RATE_ATTEMPTS:
                    raise GitHubHTTPError(exc, body, self.token, retry_at) from None
                continue
            if response.headers.get("X-RateLimit-Remaining") == "0":
                bucket = self._resource(response.geturl())
                until = retry_deadline(response.headers, self.now(), 0)
                with self.lock:
                    self.available[bucket] = max(self.available.get(bucket, 0), until)
            return response

    def json(self, path, params=None):
        with self._open(path, params) as response:
            return json.loads(remote_read(response.read))

    def blob(self, repo, oid, size):
        with self._open(f"/repos/{repo}/git/blobs/{oid}", accept="application/vnd.github.raw+json") as response:
            data = b"".join(response_chunks(response, "Git blob", size))
        if len(data) < size:
            raise TransferInterrupted(f"incomplete blob {oid}: received {len(data)} of {size} bytes")
        return data

    def tree(self, repo, oid, recursive):
        with self._open(f"/repos/{repo}/git/trees/{oid}", {"recursive": "1"} if recursive else None) as response:
            return json.loads(b"".join(response_chunks(response, "Git tree", 32 * 1024 * 1024)))

    @contextmanager
    def archive(self, repo: str, sha: str, scratch: Path, *, tarball=False):
        kind = "tarball" if tarball else "zipball"
        with ExitStack() as stack:
            spool = stack.enter_context(tempfile.TemporaryFile(dir=scratch))
            with self._open(f"/repos/{repo}/{kind}/{sha}") as response:
                for chunk in response_chunks(response, "repository archive", MAX_ARCHIVE_BYTES):
                    spool.write(chunk)
            spool.seek(0)
            try:
                if tarball:
                    # capture seeks between members. Inflate once, including when entries are out of order.
                    plain = stack.enter_context(tempfile.TemporaryFile(dir=scratch))
                    with gzip.GzipFile(fileobj=spool) as compressed:
                        while chunk := compressed.read(CHUNK):
                            if plain.tell() + len(chunk) > MAX_EXPANDED_BYTES:
                                raise ArchiveLimit(f"expanded tar exceeds {MAX_EXPANDED_BYTES} bytes")
                            plain.write(chunk)
                    plain.seek(0)
                    archive = stack.enter_context(tarfile.open(fileobj=plain, mode="r:"))
                else:
                    archive = stack.enter_context(ZipFile(spool))
                    if sum(entry.file_size for entry in archive.infolist()) > MAX_EXPANDED_BYTES:
                        raise ArchiveLimit(f"expanded ZIP exceeds {MAX_EXPANDED_BYTES} bytes")
            except ArchiveLimit:
                raise
            except EOFError as exc:
                raise TransferInterrupted("incomplete compressed archive stream") from exc
            except (ValueError, OverflowError, NotImplementedError) as exc:
                error = tarfile.ReadError if tarball else BadZipFile
                raise error("invalid repository archive header") from exc
            yield archive
