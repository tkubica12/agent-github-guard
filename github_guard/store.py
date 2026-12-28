"""Private atomic JSON state stores for SQLite (local/Docker) and Azure Blob Storage (MI + ETag CAS)."""

import json
import os
import random
import re
import sqlite3
import time
from contextlib import closing
from copy import deepcopy
from email.utils import formatdate
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request

from approval_kit.proof import SlowDown

from .azure import managed_identity_token, open_request

KEY_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
BLOB_CONTAINER_URL_RE = re.compile(r"^https://[a-z0-9]{3,24}\.blob\.core\.windows\.net/[a-z0-9-]{3,63}/?$")
MAX_STATE_BYTES = 1024 * 1024  # 1 MiB safety ceiling per state document


def _validate_key(key: str) -> str:
    if not isinstance(key, str) or not KEY_RE.fullmatch(key) or key in {".", ".."} or ".." in key:
        raise ValueError("Invalid store key")
    return key


def _strict_loads(raw: bytes):
    def _reject_constant(_):
        raise ValueError("Invalid JSON constant")

    return json.loads(raw.decode("utf-8"), parse_constant=_reject_constant)


class SQLiteStore:
    """Private local SQLite store with BEGIN IMMEDIATE transactional updates."""

    def __init__(self, path: str):
        if not isinstance(path, str) or not path or path == ":memory:":
            raise ValueError("Absolute SQLite database path required")
        db_path = Path(path)
        if not db_path.is_absolute() or db_path.is_symlink():
            raise ValueError("Absolute non-symlink SQLite database path required")
        self.path = str(db_path)
        with closing(sqlite3.connect(self.path, timeout=10, isolation_level=None)) as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                db.execute("CREATE TABLE IF NOT EXISTS records (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
                db.execute("COMMIT")
            except Exception:
                db.execute("ROLLBACK")
                raise

    def read(self, key: str):
        _validate_key(key)
        if not os.path.exists(self.path):
            return None
        uri = Path(self.path).as_uri() + "?mode=ro"
        with closing(sqlite3.connect(uri, uri=True, timeout=2)) as db:
            row = db.execute("SELECT value FROM records WHERE key = ?", (key,)).fetchone()
            return _strict_loads(row[0].encode("utf-8")) if row else None

    def update(self, key: str, change, initial, *, skip_unchanged: bool = False):
        _validate_key(key)
        with closing(sqlite3.connect(self.path, timeout=10, isolation_level=None)) as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                row = db.execute("SELECT value FROM records WHERE key = ?", (key,)).fetchone()
                current = _strict_loads(row[0].encode("utf-8")) if row else deepcopy(initial)
                updated = change(current)
                encoded = json.dumps(updated, allow_nan=False)
                if len(encoded.encode("utf-8")) > MAX_STATE_BYTES:
                    raise ValueError("State document exceeds maximum size")
                if not (skip_unchanged and row is not None and encoded == row[0]):
                    db.execute("INSERT OR REPLACE INTO records (key, value) VALUES (?, ?)", (key, encoded))
                db.execute("COMMIT")
                return updated
            except Exception:
                if db.in_transaction:
                    db.execute("ROLLBACK")
                raise


class BlobStore:
    """Private Azure Blob container store using Managed Identity and ETag conditional writes."""

    def __init__(self, url: str, *, token_provider=None, opener=None, max_attempts: int = 10, sleep=time.sleep):
        if not isinstance(url, str) or not BLOB_CONTAINER_URL_RE.fullmatch(url):
            raise ValueError("Private Azure Blob container URL required")
        self.url = url.rstrip("/")
        self._token_provider = token_provider or (lambda: managed_identity_token("https://storage.azure.com/"))
        self._opener = opener or open_request
        self._max_attempts = max(1, int(max_attempts))
        self._sleep = sleep

    def _request(self, key: str, headers: dict, data: bytes | None = None, *, timeout: int = 10):
        _validate_key(key)
        token = self._token_provider()
        req = Request(
            f"{self.url}/{key}.json",
            data=data,
            method="GET" if data is None else "PUT",
            headers={
                "Authorization": "Bearer " + token,
                "x-ms-version": "2023-11-03",
                "x-ms-date": formatdate(usegmt=True),
                **headers,
            },
        )
        return self._opener(req, timeout=timeout)

    def read(self, key: str):
        _validate_key(key)
        try:
            with self._request(key, {}, timeout=5) as response:
                raw = response.read(MAX_STATE_BYTES + 1)
                if len(raw) > MAX_STATE_BYTES:
                    raise RuntimeError("Blob state document too large")
                return _strict_loads(raw)
        except HTTPError as exc:
            error_code = exc.headers.get("x-ms-error-code") if exc.headers else None
            exc.close()
            if exc.code == 404 and error_code == "BlobNotFound":
                return None
            raise

    def update(self, key: str, change, initial, *, skip_unchanged: bool = False):
        _validate_key(key)
        for attempt in range(self._max_attempts):
            try:
                with self._request(key, {}, timeout=10) as response:
                    etag = response.headers.get("ETag") if response.headers else None
                    if not etag:
                        raise RuntimeError("Missing Blob ETag header")
                    previous = response.read(MAX_STATE_BYTES + 1)
                    if len(previous) > MAX_STATE_BYTES:
                        raise RuntimeError("Blob state document too large")
                    current = _strict_loads(previous)
                    condition = {"If-Match": etag}
            except HTTPError as exc:
                error_code = exc.headers.get("x-ms-error-code") if exc.headers else None
                exc.close()
                if exc.code != 404 or error_code != "BlobNotFound":
                    raise
                previous = None
                current = deepcopy(initial)
                condition = {"If-None-Match": "*"}

            updated = change(current)
            encoded = json.dumps(updated, allow_nan=False).encode("utf-8")
            if len(encoded) > MAX_STATE_BYTES:
                raise ValueError("State document exceeds maximum size")
            if skip_unchanged and previous is not None and encoded == previous:
                return updated

            put_headers = {
                "x-ms-blob-type": "BlockBlob",
                "Content-Type": "application/json",
                **condition,
            }
            try:
                with self._request(key, put_headers, encoded, timeout=10) as response:
                    if response.status != 201:
                        raise RuntimeError(f"Unexpected Blob write status: {response.status}")
                    return updated
            except HTTPError as exc:
                error_code = exc.headers.get("x-ms-error-code") if exc.headers else None
                exc.close()
                is_conflict = exc.code == 412 or (exc.code == 409 and error_code == "BlobAlreadyExists")
                if not is_conflict:
                    raise
                self._sleep(random.uniform(0, min(0.4, 0.015 * (2**attempt))))
        raise SlowDown()
