"""Read-only GitHub REST client for public code search and pinned repository archives."""
from __future__ import annotations

from contextlib import contextmanager
from email.utils import parsedate_to_datetime
import json
import math
from pathlib import Path
import re
import tarfile
import tempfile
from threading import Lock
import time
from urllib.error import HTTPError
from urllib.parse import urlencode, urlsplit
from urllib.request import BaseHandler, Request, build_opener
from zipfile import BadZipFile, ZipFile

REPO = re.compile(r"[A-Za-z0-9-]+/[A-Za-z0-9._-]+\Z")
RATE_ATTEMPTS = 9
RATE_HEADERS = ("Retry-After", "X-RateLimit-Remaining", "X-RateLimit-Reset", "X-RateLimit-Resource")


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
            try:
                self.sleep(delay)
            finally:
                with self.lock:
                    self.waiting_requests -= 1

    def quota_status(self):
        with self.lock:
            now = self.now()
            return {"waiting_requests": self.waiting_requests,
                    "cooldown_seconds": max(0, math.ceil(self.cooldown_until - now)),
                    "resource_cooldowns": {key or "archive": math.ceil(until - now)
                                           for key, until in self.available.items() if until > now}}

    def _open(self, path, params=None):
        url = self.base + path + ("?" + urlencode(params) if params else "")
        request = Request(url, headers={"Accept": "application/vnd.github+json",
                                        "User-Agent": "skill-security-guard-census/5.3.0",
                                        "X-GitHub-Api-Version": "2022-11-28"})
        # Only the initial API request receives credentials, including for archive redirects.
        if self.token:
            request.add_unredirected_header("Authorization", "Bearer " + self.token)
        for attempt in range(RATE_ATTEMPTS):
            try:
                response = self.opener.open(request, timeout=90)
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
            return json.load(response)

    @contextmanager
    def archive(self, repo: str, sha: str, scratch: Path, *, tarball=False):
        kind = "tarball" if tarball else "zipball"
        with tempfile.TemporaryFile(dir=scratch) as spool:
            with self._open(f"/repos/{repo}/{kind}/{sha}") as response:
                copied = 0
                while chunk := response.read(1024 * 1024):
                    spool.write(chunk)
                    copied += len(chunk)
                length = response.headers.get("Content-Length")
                if length is not None and str(copied) != (length.strip().lstrip("0") or "0"):
                    raise OSError("incomplete repository archive download")
            spool.seek(0)
            try:
                archive = tarfile.open(fileobj=spool, mode="r:gz") if tarball else ZipFile(spool)
            except (ValueError, OverflowError, NotImplementedError) as exc:
                error = tarfile.ReadError if tarball else BadZipFile
                raise error("invalid repository archive header") from exc
            with archive:
                yield archive
