"""Acceptance against pinned miniserve, without host installation or credentials."""

from __future__ import annotations

import os
import socket
from http.client import HTTPConnection
from pathlib import Path

import pytest

from tests.support import http


def _request(
    fixture: http.HttpFixture,
    path: str,
    *,
    method: str = "GET",
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, str], bytes]:
    connection = HTTPConnection("127.0.0.1", fixture.port, timeout=3)
    try:
        connection.request(method, path, headers=headers or {})
        response = connection.getresponse()
        return response.status, dict(response.getheaders()), response.read()
    finally:
        connection.close()


def test_native_conditional_acquisition_and_request_evidence(tmp_path: Path) -> None:
    source = tmp_path / "metadata"
    source.write_bytes(b"first-generation")
    with http.serve(tmp_path) as fixture:
        assert fixture.url("metadata") == f"http://127.0.0.1:{fixture.port}/metadata"
        assert http.owns_listener(fixture.pid, fixture.port)
        fixture.set_generation_mtime([source], 1)
        status, headers, body = _request(fixture, "/metadata")
        assert (status, body) == (200, b"first-generation")
        modified = headers["last-modified"]
        etag = headers["etag"]
        assert _request(fixture, "/metadata", method="HEAD")[2] == b""
        assert _request(fixture, "/metadata", headers={"If-Modified-Since": modified})[::2] == (
            304,
            b"",
        )
        assert _request(fixture, "/metadata", method="HEAD", headers={"If-None-Match": etag})[
            ::2
        ] == (304, b"")
        source.write_bytes(b"next-generation!")
        fixture.set_generation_mtime([Path("metadata")], 2)
        status, changed, body = _request(
            fixture, "/metadata", headers={"If-Modified-Since": modified}
        )
        assert (status, body) == (200, b"next-generation!")
        assert changed["last-modified"] != modified
        assert changed["etag"] != etag
        assert _request(fixture, "/absent")[0] == 404
        assert _request(fixture, "/absent", method="HEAD")[::2] == (404, b"")
        records = fixture.requests()
        assert [(row.method, row.path, row.status) for row in records] == [
            ("GET", "/metadata", 200),
            ("HEAD", "/metadata", 200),
            ("GET", "/metadata", 304),
            ("HEAD", "/metadata", 304),
            ("GET", "/metadata", 200),
            ("GET", "/absent", 404),
            ("HEAD", "/absent", 404),
        ]
        assert [row.bytes_sent for row in records[:5]] == [16, 0, 0, 0, 16]
        with pytest.raises(ValueError):
            fixture.set_generation_mtime([tmp_path.parent / "outside"], 3)
        for path in ("../outside", "/etc/passwd", "https://invalid/"):
            with pytest.raises(ValueError):
                fixture.url(path)
        pid, port = fixture.pid, fixture.port
    assert fixture.requests() == records
    assert not list(tmp_path.glob("fixture-ready-*"))
    with pytest.raises(ProcessLookupError):
        os.kill(pid, 0)
    with socket.socket() as probe:
        assert probe.connect_ex(("127.0.0.1", port)) != 0


def test_native_ranges_and_read_only_tree(tmp_path: Path) -> None:
    root = tmp_path / "public"
    root.mkdir()
    (root / "file with space").write_bytes(b"0123456789")
    outside = tmp_path / "private"
    outside.write_bytes(b"private-state")
    (root / "escape").symlink_to(outside)
    (root / "alias").symlink_to(root / "file with space")
    (root / "directory").symlink_to(tmp_path, target_is_directory=True)
    with http.serve(root) as fixture:
        assert fixture.url("file with space").endswith("file%20with%20space")
        status, headers, body = _request(
            fixture, "/file%20with%20space", headers={"Range": "bytes=2-5"}
        )
        assert (status, body) == (206, b"2345")
        assert headers["content-range"] == "bytes 2-5/10"
        assert _request(fixture, "/file%20with%20space", headers={"Range": "bytes=8-"})[::2] == (
            206,
            b"89",
        )
        assert _request(fixture, "/file%20with%20space", headers={"Range": "bytes=99-"})[0] == 416
        for path in ("/escape", "/alias", "/directory/private", "/%2e%2e/private"):
            status, _, body = _request(fixture, path)
            assert status in {400, 404}
            assert b"private-state" not in body
        for method in ("PUT", "POST", "DELETE"):
            assert _request(fixture, "/file%20with%20space", method=method)[0] in {404, 405}
        assert (root / "file with space").read_bytes() == b"0123456789"
        assert outside.read_bytes() == b"private-state"
        assert fixture.requests()[0].bytes_sent == 4
