import socket
import threading
import time

import pytest
import uvicorn
from fastapi.testclient import TestClient

from main import app
from tests.vulnerable_app import app as vulnerable_app

client = TestClient(app, base_url="http://localhost")


@pytest.fixture(scope="module")
def target():
    """The vulnerable app on a free localhost port."""
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    server = uvicorn.Server(uvicorn.Config(vulnerable_app, log_level="error"))
    thread = threading.Thread(target=server.run, kwargs={"sockets": [sock]})
    thread.start()
    deadline = time.time() + 10
    while not server.started and time.time() < deadline:
        time.sleep(0.05)
    yield f"http://127.0.0.1:{sock.getsockname()[1]}"
    server.should_exit = True
    thread.join()


def test_scan_over_http_and_fetch_it_again(target):
    response = client.post("/api/scan", json={"target_url": target, "authorized": True})
    assert response.status_code == 200
    result = response.json()
    assert result["summary"]["critical"] == 2
    assert result["summary"]["total"] == len(result["vulnerabilities"]) == 6
    assert client.get(f"/api/scans/{result['scan_id']}").json() == result


@pytest.mark.parametrize("extra, message", [
    ({}, "authorized"),
    ({"authorized": False}, "authorized"),
    ({"authorized": True, "auth_type": "bearer"}, "needs a token"),
    ({"authorized": True, "auth_type": "basic", "auth_token": "nocolon"}, "username:password"),
])
def test_bad_requests_are_rejected(extra, message):
    response = client.post("/api/scan", json={"target_url": "http://127.0.0.1:1", **extra})
    assert response.status_code == 422
    assert message in response.json()["detail"][0]["msg"]


def test_unreachable_target_is_an_error():
    response = client.post("/api/scan", json={"target_url": "http://127.0.0.1:1", "authorized": True})
    assert response.status_code == 502
    assert "Could not reach the target" in response.json()["detail"]


def test_other_websites_cannot_use_the_scanner():
    body = '{"target_url": "http://127.0.0.1:1", "authorized": true}'
    # A cross-site page can send these without a CORS preflight.
    assert client.post("/api/scan", content=body, headers={"content-type": "text/plain"}).status_code == 422
    assert client.post("/api/scan", content=body).status_code == 422
    # DNS rebinding arrives with the attacker's host name.
    assert client.get("/api/scans", headers={"host": "evil.example"}).status_code == 400
    preflight = client.options("/api/scan", headers={
        "origin": "https://evil.example", "access-control-request-method": "POST"})
    assert "access-control-allow-origin" not in preflight.headers
