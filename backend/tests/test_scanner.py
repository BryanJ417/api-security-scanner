import asyncio
import base64
import subprocess

import httpx
import pytest
from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

from scanner import SecurityScanner
from tests import vulnerable_app
from tests.safe_app import TOKEN, create_app


def scan(app, **options):
    """Scan an app in process; nothing touches the network."""
    transport = httpx.ASGITransport(app=app, raise_app_exceptions=False)
    scanner = SecurityScanner("http://target.test", transport=transport, **options)
    asyncio.run(scanner.run())
    return scanner


def findings(scanner):
    return {(v.id, v.endpoint) for v in scanner.vulnerabilities}


# --- true positives ---

def test_vulnerable_app_is_reported():
    scanner = scan(vulnerable_app.app)
    assert findings(scanner) == {
        ("API1:2023", "/api/users/1"),
        ("API2:2023", "/api/admin"),
        ("API2:2023", "/api/profile"),
        ("API4:2023", "/api/users"),
        ("API8:2019", "/api/search?q="),
        ("API8:2023", "/api/users/not-a-number"),
    }
    assert scanner.warnings == []


def test_mass_assignment_is_found_and_reverted():
    scanner = scan(vulnerable_app.app, allow_writes=True)
    finding = next(v for v in scanner.vulnerabilities if v.id == "API3:2023")
    # The app has no isAdmin field, so the scanner adds one and has to say so.
    assert "'isAdmin'" in finding.evidence and "could NOT restore" in finding.evidence
    vulnerable_app.profiles[1].pop("isAdmin")


def test_mass_assignment_restores_an_existing_field():
    app = FastAPI()
    user = {"id": 1, "role": "user"}

    @app.get("/api/users/1")
    async def read():
        return user

    @app.patch("/api/users/1")
    async def write(changes: dict):
        user.update({k: v for k, v in changes.items() if k in user})
        return user

    scanner = scan(app, allow_writes=True)
    finding = next(v for v in scanner.vulnerabilities if v.id == "API3:2023")
    assert "original value was restored" in finding.evidence
    assert user == {"id": 1, "role": "user"}


def test_command_injection_is_found():
    app = FastAPI()

    @app.get("/api/data")
    def data(q: str = ""):
        done = subprocess.run(["sh", "-c", f"echo {q}"], capture_output=True, text=True)
        return {"output": done.stdout}

    assert ("API8:2019", "/api/data?q=") in findings(scan(app))


def test_one_identity_reading_many_objects_is_only_tentative():
    app = FastAPI()

    @app.get("/api/users/{user_id}")
    async def read(user_id: int, authorization: str = Header(None)):
        if authorization != "Bearer good":
            raise HTTPException(401)
        return {"id": user_id}

    scanner = scan(app, auth_type="bearer", auth_token="good")
    finding = next(v for v in scanner.vulnerabilities if v.id == "API1:2023")
    assert finding.confidence == "tentative"
    assert "second account" in finding.description


# --- false positives ---

@pytest.mark.parametrize("options", [{}, {"auth_type": "bearer", "auth_token": TOKEN}])
@pytest.mark.parametrize("allow_writes", [False, True])
def test_safe_app_has_no_findings(options, allow_writes):
    scanner = scan(create_app(), allow_writes=allow_writes, **options)
    assert scanner.vulnerabilities == []
    assert scanner.found


def catch_all(make_response):
    app = FastAPI()

    @app.api_route("/{path:path}", methods=["GET", "PATCH"])
    async def everything(path: str, request: Request):
        return make_response(path, request)

    return app


@pytest.mark.parametrize("make_response", [
    lambda path, request: HTMLResponse("<html><title>App</title><div id='root'></div></html>"),
    lambda path, request: {"path": path, "query": str(request.url.query), "ok": True},
    lambda path, request: JSONResponse(
        {"detail": "Not found. Check your config or reset your password. Permission denied."}, status_code=404),
    lambda path, request: JSONResponse({"detail": "Not authenticated"}, status_code=401),
], ids=["single-page app", "json echo", "wordy 404", "gateway 401"])
def test_catch_all_servers_have_no_findings(make_response):
    scanner = scan(catch_all(make_response), allow_writes=True)
    assert scanner.vulnerabilities == []
    assert scanner.found == []
    assert "does not mean the API is secure" in scanner.warnings[0]


def test_html_admin_login_page_is_not_reported():
    app = FastAPI()

    @app.get("/admin")
    async def login_page():
        return HTMLResponse("<form>Sign in: <input type=password></form>")

    assert not any(v.id == "API2:2023" for v in scan(app).vulnerabilities)


# --- safety and request handling ---

def recording_app():
    app, seen = FastAPI(), []

    @app.api_route("/{path:path}", methods=["GET", "PATCH", "POST", "PUT", "DELETE"])
    async def record(path: str, request: Request):
        seen.append(request)
        if path in ("api/users", "api/users/1"):
            return {"id": 1, "role": "user"}
        return PlainTextResponse("nope", status_code=404)

    return app, seen


def test_only_get_is_sent_unless_writes_are_allowed():
    app, seen = recording_app()
    scan(app)
    assert {r.method for r in seen} == {"GET"}

    app, seen = recording_app()
    scan(app, allow_writes=True)
    assert {r.method for r in seen} == {"GET", "PATCH"}


@pytest.mark.parametrize("auth_type, token, header, expected", [
    ("bearer", "abc", "authorization", "Bearer abc"),
    ("bearer", "Bearer abc", "authorization", "Bearer abc"),
    ("basic", "bob:pw", "authorization", "Basic " + base64.b64encode(b"bob:pw").decode()),
    ("apikey", "k1", "x-custom-key", "k1"),
])
def test_credentials_use_the_selected_scheme(auth_type, token, header, expected):
    app, seen = recording_app()
    scan(app, auth_type=auth_type, auth_token=token, api_key_header="X-Custom-Key")
    assert expected in {r.headers.get(header) for r in seen}


def test_payloads_reach_the_target_intact():
    app, seen = recording_app()
    scan(app)
    sent = {r.query_params.get("q") for r in seen}
    assert "; echo apiscan$((1234*5678))" in sent
    assert "'" in sent


def test_base_path_is_kept_and_redirects_are_not_followed():
    requested = []

    def handler(request):
        requested.append(request.url)
        return httpx.Response(302, headers={"location": "http://elsewhere.test/"})

    scanner = SecurityScanner("http://target.test/v2/", transport=httpx.MockTransport(handler))
    asyncio.run(scanner.run())
    assert {url.host for url in requested} == {"target.test"}
    assert all(url.path.startswith("/v2/") for url in requested)


def test_failed_check_is_a_warning_not_a_pass(monkeypatch):
    async def test_injection(self):
        raise RuntimeError("bug")

    monkeypatch.setattr(SecurityScanner, "test_injection", test_injection)
    assert "test_injection did not complete: RuntimeError" in scan(create_app()).warnings
