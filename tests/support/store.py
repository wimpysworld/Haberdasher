"""Inert storage fixtures. The HTTP double does not qualify R2 semantics."""

from __future__ import annotations

import contextlib
import hashlib
import struct
import threading
import zlib
from collections.abc import Generator
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlsplit

from haberdasher.config import StoragePolicy
from haberdasher.core import ObjectRef


def local_policy(root: Path) -> StoragePolicy:
    return StoragePolicy(public={"apt": str(root / "public/apt"), "rpm": str(root / "public/rpm")})


def remote_policy() -> StoragePolicy:
    return StoragePolicy("r2", {"apt": "test-public", "rpm": "test-rpm"})


def object_ref(
    data: bytes = b"fixture", *, key: str = "nested/object", role: str = "apt"
) -> ObjectRef:
    return ObjectRef(
        role,
        key,
        "entry",
        len(data),
        hashlib.sha256(data).hexdigest(),
        "application/octet-stream",
        "no-cache",
    )


def synthetic_environment(endpoint: str, path: str) -> dict[str, str]:
    return {
        "PATH": path,
        "HD_CLOUDFLARE_S3_API_ENDPOINT": endpoint,
        "HD_CLOUDFLARE_ACCESS_KEY_ID": "inert-test-access",
        "HD_CLOUDFLARE_SECRET_ACCESS_KEY": "inert-test-secret",
    }


def png_bytes(
    width: int, height: int | None = None, *, bad_crc: bool = False, chunk_type: bytes = b"IHDR"
) -> bytes:
    ihdr = struct.pack(">IIBBBBB", width, width if height is None else height, 8, 6, 0, 0, 0)
    crc = zlib.crc32(chunk_type + ihdr) & 0xFFFFFFFF
    if bad_crc:
        crc ^= 0xFF
    return (
        b"\x89PNG\r\n\x1a\n"
        + struct.pack(">I", len(ihdr))
        + chunk_type
        + ihdr
        + struct.pack(">I", crc)
    )


@dataclass
class StorageHTTP:
    endpoint: str = ""
    objects: dict[str, tuple[bytes, str]] = field(default_factory=dict)
    headers: dict[str, dict[str, str]] = field(default_factory=dict)
    uploads: dict[str, dict[int, bytes]] = field(default_factory=dict)
    requests: list[tuple[str, str, str | None, str | None]] = field(default_factory=list)
    put_error: int | None = None
    accept_then_error: bool = False
    truncate_get: bool = False
    stale_delete: bool = False
    lock: threading.Lock = field(default_factory=threading.Lock)


@contextlib.contextmanager
def storage_http() -> Generator[StorageHTTP]:
    state = StorageHTTP()

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:
            pass

        def _record(self) -> str:
            key = unquote(urlsplit(self.path).path)
            state.requests.append(
                (self.command, key, self.headers.get("If-Match"), self.headers.get("If-None-Match"))
            )
            return key

        def _error(self, status: int) -> None:
            code = {
                404: "NoSuchKey",
                412: "PreconditionFailed",
                409: "ConditionalRequestConflict",
            }.get(status, "ServiceUnavailable")
            data = f"<Error><Code>{code}</Code><Message>Inert failure</Message></Error>".encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/xml")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(data)

        def _read(self) -> None:
            with state.lock:
                key = self._record()
                item = state.objects.get(key)
            if item is None:
                self._error(404)
                return
            data, etag = item
            self.send_response(200)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("ETag", etag)
            self.send_header("Last-Modified", "Wed, 01 Jan 2025 00:00:00 GMT")
            headers = {"Content-Type": "application/octet-stream", **state.headers.get(key, {})}
            for name, value in headers.items():
                self.send_header(name, value)
            self.end_headers()
            if self.command == "GET":
                self.wfile.write(data[:-1] if state.truncate_get else data)

        def do_HEAD(self) -> None:
            self._read()

        def do_GET(self) -> None:
            self._read()

        def _query(self) -> dict[str, str]:
            return {
                name: values[0]
                for name, values in parse_qs(
                    urlsplit(self.path).query, keep_blank_values=True
                ).items()
            }

        def _stored(self) -> dict[str, str]:
            return {
                name: value
                for name, value in self.headers.items()
                if name.lower() in {"content-type", "cache-control"}
                or name.lower().startswith("x-amz-meta-")
            }

        def _xml(self, body: str) -> None:
            data = body.encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/xml")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_POST(self) -> None:
            """Create and complete the multipart uploads that `rclone` sends for large files."""
            self.rfile.read(int(self.headers.get("Content-Length", 0)))
            query = self._query()
            with state.lock:
                key = self._record()
                if "uploads" in query:
                    upload = f"upload-{len(state.requests)}"
                    state.uploads[upload] = {}
                    state.headers[upload] = self._stored()
                    self._xml(
                        "<InitiateMultipartUploadResult><Bucket/><Key/>"
                        f"<UploadId>{upload}</UploadId></InitiateMultipartUploadResult>"
                    )
                    return
                parts = state.uploads.pop(query["uploadId"])
                data = b"".join(parts[number] for number in sorted(parts))
                digests = b"".join(
                    hashlib.md5(parts[number], usedforsecurity=False).digest()
                    for number in sorted(parts)
                )
                etag = f'"{hashlib.md5(digests, usedforsecurity=False).hexdigest()}-{len(parts)}"'
                state.objects[key] = data, etag
                state.headers[key] = state.headers.pop(query["uploadId"])
            self._xml(
                f"<CompleteMultipartUploadResult><ETag>{etag}</ETag></CompleteMultipartUploadResult>"
            )

        def do_PUT(self) -> None:
            data = self.rfile.read(int(self.headers["Content-Length"]))
            query = self._query()
            with state.lock:
                key = self._record()
                if "uploadId" in query:
                    state.uploads[query["uploadId"]][int(query["partNumber"])] = data
                    etag = f'"{hashlib.md5(data, usedforsecurity=False).hexdigest()}"'
                    self.send_response(200)
                    self.send_header("ETag", etag)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                current = state.objects.get(key)
                if state.put_error is not None and not state.accept_then_error:
                    self._error(state.put_error)
                    return
                if (self.headers.get("If-None-Match") == "*" and current is not None) or (
                    self.headers.get("If-Match") is not None
                    and (current is None or current[1] != self.headers["If-Match"])
                ):
                    self._error(412)
                    return
                etag = f'"{hashlib.md5(data, usedforsecurity=False).hexdigest()}"'
                state.objects[key] = data, etag
                state.headers[key] = self._stored()
                if state.put_error is not None:
                    self._error(state.put_error)
                    return
            self.send_response(200)
            self.send_header("ETag", etag)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def do_DELETE(self) -> None:
            with state.lock:
                key = self._record()
                current = state.objects.get(key)
                if current is not None and state.stale_delete:
                    current = current[0], current[1].removesuffix('"') + '-changed"'
                    state.objects[key] = current
                if current is None or self.headers.get("If-Match") != current[1]:
                    self._error(412)
                    return
                del state.objects[key]
            self.send_response(204)
            self.end_headers()

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    state.endpoint = f"http://127.0.0.1:{server.server_port}"
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01})
    thread.start()
    try:
        yield state
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)
        if thread.is_alive():
            raise RuntimeError("Storage HTTP fixture did not stop")
