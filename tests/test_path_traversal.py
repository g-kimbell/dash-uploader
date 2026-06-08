"""
Unit tests for the path traversal security fix in httprequesthandler.py.
These tests use Flask's test client directly - no Selenium or ChromeDriver required.
"""

import io
import pathlib
import tempfile

import flask
import pytest

from dash_uploader.httprequesthandler import BaseHttpRequestHandler


UPLOAD_API = "/API/dash-uploader"


def make_app(upload_folder, use_upload_id=True):
    server = flask.Flask(__name__)
    server.config["TESTING"] = True

    handler = BaseHttpRequestHandler(
        server, upload_folder=upload_folder, use_upload_id=use_upload_id
    )
    server.add_url_rule(UPLOAD_API, None, handler.get, methods=["GET"])
    server.add_url_rule(UPLOAD_API, None, handler.post, methods=["POST"])
    return server


def make_post_data(
    filename="test.csv",
    identifier="12345-test.csv",
    upload_id="abc123",
    chunk_number=1,
    total_chunks=1,
    file_content=b"hello",
):
    return {
        "flowChunkNumber": str(chunk_number),
        "flowTotalChunks": str(total_chunks),
        "flowFilename": filename,
        "flowIdentifier": identifier,
        "upload_id": upload_id,
        "file": (io.BytesIO(file_content), "chunk"),
    }


@pytest.fixture()
def upload_dir():
    with tempfile.TemporaryDirectory() as d:
        yield d


@pytest.fixture()
def client(upload_dir):
    app = make_app(upload_dir)
    with app.test_client() as c:
        yield c, upload_dir


# ---------------------------------------------------------------------------
# Happy-path tests
# ---------------------------------------------------------------------------


def test_normal_upload_succeeds(client):
    c, upload_dir = client
    data = make_post_data(
        filename="data.csv", identifier="111-data.csv", upload_id="session1"
    )
    resp = c.post(UPLOAD_API, data=data, content_type="multipart/form-data")
    assert resp.status_code == 200
    assert (pathlib.Path(upload_dir) / "session1" / "data.csv").exists()


def test_uuid_upload_id_succeeds(client):
    c, upload_dir = client
    uid = "550e8400-e29b-41d4-a716-446655440000"
    data = make_post_data(upload_id=uid)
    resp = c.post(UPLOAD_API, data=data, content_type="multipart/form-data")
    assert resp.status_code == 200


def test_empty_upload_id_without_use_upload_id(upload_dir):
    app = make_app(upload_dir, use_upload_id=False)
    with app.test_client() as c:
        data = make_post_data(upload_id="")
        resp = c.post(UPLOAD_API, data=data, content_type="multipart/form-data")
        assert resp.status_code == 200


# ---------------------------------------------------------------------------
# upload_id traversal — must be rejected with 400
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "bad_id",
    [
        "../../etc/cron.d",
        "../venv",
        "..",
        "..\\..\\windows",
        "foo/bar",
        "foo\\bar",
        "null\x00byte",
    ],
)
def test_upload_id_traversal_rejected(client, bad_id):
    c, _ = client
    data = make_post_data(upload_id=bad_id)
    resp = c.post(UPLOAD_API, data=data, content_type="multipart/form-data")
    assert resp.status_code == 400, (
        f"Expected 400 for upload_id={bad_id!r}, got {resp.status_code}"
    )


# ---------------------------------------------------------------------------
# filename traversal — sanitized to basename, file confined to upload folder
# ---------------------------------------------------------------------------


def test_filename_traversal_confined(client):
    c, upload_dir = client
    data = make_post_data(
        filename="../../sensitive.py",
        identifier="111-sensitive",
        upload_id="sess",
    )
    resp = c.post(UPLOAD_API, data=data, content_type="multipart/form-data")
    assert resp.status_code == 200
    # File must be written as bare basename inside the upload folder
    assert (pathlib.Path(upload_dir) / "sess" / "sensitive.py").exists()
    # Must NOT exist at the traversal target
    assert not (pathlib.Path(upload_dir).parent / "sensitive.py").exists()


def test_filename_absolute_path_confined(client):
    c, upload_dir = client
    data = make_post_data(
        filename="/etc/passwd",
        identifier="111-passwd",
        upload_id="sess2",
    )
    resp = c.post(UPLOAD_API, data=data, content_type="multipart/form-data")
    assert resp.status_code == 200
    assert (pathlib.Path(upload_dir) / "sess2" / "passwd").exists()


# ---------------------------------------------------------------------------
# identifier traversal — sanitized to basename, chunk dir confined
# ---------------------------------------------------------------------------


def test_identifier_traversal_confined(client):
    c, upload_dir = client
    data = make_post_data(
        filename="file.txt",
        identifier="../../tmp/evil",
        upload_id="sess3",
    )
    resp = c.post(UPLOAD_API, data=data, content_type="multipart/form-data")
    assert resp.status_code == 200
    # Chunk temp dir must be inside the upload folder
    sess_dir = pathlib.Path(upload_dir) / "sess3"
    subdirs = [p for p in sess_dir.iterdir() if p.is_dir()]
    for sd in subdirs:
        resolved = sd.resolve()
        assert str(resolved).startswith(str(pathlib.Path(upload_dir).resolve()))
