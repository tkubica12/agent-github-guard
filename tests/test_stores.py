"""Unit tests for private SQLiteStore and Azure BlobStore (ETag CAS + MI)."""

import io
import json
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from urllib.error import HTTPError

from approval_kit.proof import SlowDown
from github_guard.store import BlobStore, SQLiteStore
from tests.helpers import FakeResponse


class FakeBlobBackend:
    """In-memory Azure Blob Storage server implementing ETag If-Match and If-None-Match: *."""

    def __init__(self, *, missing_etag: bool = False):
        self.blobs: dict[str, tuple[str, bytes]] = {}
        self.version = 0
        self.requests: list[dict] = []
        self.missing_etag = missing_etag
        self.force_conflict_once = False

    def open(self, req, timeout: int = 10):
        auth = req.headers.get("Authorization", "")
        assert auth.startswith("Bearer mi-storage-token")
        key = req.full_url.rsplit("/", 1)[1]
        self.requests.append({"method": req.get_method(), "key": key, "headers": dict(req.headers)})

        if req.get_method() == "GET":
            entry = self.blobs.get(key)
            if entry is None:
                raise HTTPError(req.full_url, 404, "Not Found", {"x-ms-error-code": "BlobNotFound"}, io.BytesIO(b""))
            etag, data = entry
            headers = {} if self.missing_etag else {"ETag": etag}
            return FakeResponse(200, data, headers=headers)

        if req.get_method() == "PUT":
            if self.force_conflict_once:
                self.force_conflict_once = False
                # Simulate a concurrent writer advancing the blob before this PUT arrives.
                self.version += 1
                self.blobs[key] = (f'"v{self.version}"', json.dumps({"count": 50}).encode("utf-8"))
                raise HTTPError(
                    req.full_url,
                    412,
                    "Precondition Failed",
                    {"x-ms-error-code": "ConditionNotMet"},
                    io.BytesIO(b""),
                )

            if_none_match = req.headers.get("If-none-match") or req.headers.get("If-None-Match")
            if_match = req.headers.get("If-match") or req.headers.get("If-Match")
            existing = self.blobs.get(key)
            if if_none_match == "*":
                if existing is not None:
                    raise HTTPError(
                        req.full_url,
                        409,
                        "Conflict",
                        {"x-ms-error-code": "BlobAlreadyExists"},
                        io.BytesIO(b""),
                    )
            elif if_match is not None:
                if existing is None or existing[0] != if_match:
                    raise HTTPError(
                        req.full_url,
                        412,
                        "Precondition Failed",
                        {"x-ms-error-code": "ConditionNotMet"},
                        io.BytesIO(b""),
                    )
            self.version += 1
            etag = f'"v{self.version}"'
            self.blobs[key] = (etag, req.data)
            return FakeResponse(201, b"", headers={"ETag": etag})

        raise AssertionError("Unexpected method")


class StoreTests(unittest.TestCase):
    def test_sqlite_store_atomicity_rollback_and_concurrency(self):
        with tempfile.TemporaryDirectory() as tmp:
            db_path = str(Path(tmp, "state.db"))
            store = SQLiteStore(db_path)
            self.assertIsNone(store.read("counter"))

            # Rollback on exception leaves store untouched.
            def fail_change(cur):
                cur["count"] = 999
                raise RuntimeError("boom")

            with self.assertRaises(RuntimeError):
                store.update("counter", fail_change, {"count": 0})
            self.assertIsNone(store.read("counter"))

            def increment(_):
                return store.update("counter", lambda cur: {"count": cur["count"] + 1}, {"count": 0})

            with ThreadPoolExecutor(6) as pool:
                list(pool.map(increment, range(30)))

            self.assertEqual(store.read("counter"), {"count": 30})

    def test_sqlite_store_rejects_bad_paths_and_keys(self):
        with self.assertRaises(ValueError):
            SQLiteStore(":memory:")
        with self.assertRaises(ValueError):
            SQLiteStore("relative.db")
        with tempfile.TemporaryDirectory() as tmp:
            store = SQLiteStore(str(Path(tmp, "state.db")))
            for bad_key in ("../escape", "a/b", "..", ".", ""):
                with self.assertRaises(ValueError):
                    store.read(bad_key)

    def test_blob_store_validates_container_url(self):
        for bad_url in (
            "http://acct.blob.core.windows.net/state",
            "https://acct.blob.core.windows.net/state?sv=sas",
            "https://example.org/state",
        ):
            with self.assertRaises(ValueError):
                BlobStore(bad_url)

    def test_blob_store_etag_cas_retry_and_rollback(self):
        backend = FakeBlobBackend()
        store = BlobStore(
            "https://examplestorageacct.blob.core.windows.net/guard-state",
            token_provider=lambda: "mi-storage-token",
            opener=backend.open,
            sleep=lambda _: None,
        )
        self.assertIsNone(store.read("counter"))

        # Initial creation uses If-None-Match: *.
        created = store.update("counter", lambda cur: {"count": cur["count"] + 1}, {"count": 0})
        self.assertEqual(created, {"count": 1})
        self.assertEqual(store.read("counter"), {"count": 1})

        # Rollback on exception performs no PUT.
        put_count_before = sum(1 for r in backend.requests if r["method"] == "PUT")
        with self.assertRaises(ValueError):
            store.update("counter", lambda cur: (_ for _ in ()).throw(ValueError("abort")), {"count": 0})
        put_count_after = sum(1 for r in backend.requests if r["method"] == "PUT")
        self.assertEqual(put_count_before, put_count_after)

        # Simulated 412 ETag conflict retries against fresh value (50 -> 51).
        backend.force_conflict_once = True
        updated = store.update("counter", lambda cur: {"count": cur["count"] + 1}, {"count": 0})
        self.assertEqual(updated, {"count": 51})
        self.assertEqual(store.read("counter"), {"count": 51})

    def test_blob_store_raises_slowdown_on_persistent_conflict(self):
        def always_conflict(req, timeout=10):
            if req.get_method() == "GET":
                return FakeResponse(200, b'{"count": 1}', headers={"ETag": '"v1"'})
            raise HTTPError(req.full_url, 412, "Precondition Failed", {}, io.BytesIO(b""))

        store = BlobStore(
            "https://examplestorageacct.blob.core.windows.net/guard-state",
            token_provider=lambda: "mi-storage-token",
            opener=always_conflict,
            max_attempts=3,
            sleep=lambda _: None,
        )
        with self.assertRaises(SlowDown):
            store.update("counter", lambda cur: {"count": cur["count"] + 1}, {"count": 0})

    def test_blob_store_fails_closed_if_etag_missing(self):
        backend = FakeBlobBackend(missing_etag=True)
        backend.blobs["counter.json"] = ('"v1"', b'{"count": 1}')
        store = BlobStore(
            "https://examplestorageacct.blob.core.windows.net/guard-state",
            token_provider=lambda: "mi-storage-token",
            opener=backend.open,
            sleep=lambda _: None,
        )
        with self.assertRaises(RuntimeError):
            store.update("counter", lambda cur: cur, {"count": 0})


if __name__ == "__main__":
    unittest.main()
