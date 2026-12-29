"""Black-box checks for a REST API, loosely grouped by OWASP API Top 10 risk.

Every check compares what it sees with a "baseline": the response to a random
path that cannot exist next to the path being tested. A server that answers 200
to everything (a single-page app, a catch-all route) looks the same on both, so
it does not produce findings.
"""
import asyncio
import base64
import difflib
import logging
import re
import uuid
from typing import Dict, List, Literal, Optional

import httpx
from pydantic import BaseModel

logger = logging.getLogger(__name__)

SCAN_TIMEOUT_SECONDS = 240
RATE_LIMIT_BURST = 50

COMMON_ENDPOINTS = [
    "/api/users", "/api/user", "/api/user/me", "/api/admin", "/api/auth",
    "/api/login", "/api/profile", "/api/protected", "/api/data", "/api/search",
    "/api/query", "/users", "/user", "/admin", "/search", "/v1/users", "/v1/user",
]

# Names that suggest the endpoint should not answer an anonymous caller.
SENSITIVE_ENDPOINTS = ["/api/admin", "/api/profile", "/api/user/me", "/admin", "/api/protected"]

# Collections that may hold objects at <path>/<numeric id>.
OBJECT_COLLECTIONS = [
    "/api/users", "/api/user", "/api/profile", "/users", "/user", "/v1/users", "/v1/user",
]

# These only break SQL syntax. Nothing here can change or delete data on its own.
SQL_PAYLOADS = ["'", '"', "')", "1'\""]

# The shell has to do the multiplication for the marker to appear, so an API
# that just echoes its input back does not match.
COMMAND_MARKER = "apiscan7006652"
COMMAND_PAYLOADS = [
    "; echo apiscan$((1234*5678))",
    "| echo apiscan$((1234*5678))",
    "$(echo apiscan$((1234*5678)))",
    "`echo apiscan$((1234*5678))`",
]

SQL_ERRORS = re.compile(
    r"you have an error in your sql syntax"
    r"|unclosed quotation mark after the character string"
    r"|quoted string not properly terminated"
    r"|unterminated quoted string"
    r"|unrecognized token: \\?\""
    r"|near \\?\"[^\"]*\\?\": syntax error"
    r"|syntax error at or near"
    r"|\bORA-\d{5}\b"
    r"|SQLSTATE\[\w+\]"
    r"|sqlite3\.OperationalError|psycopg2?\.errors\.",
    re.IGNORECASE,
)

STACK_TRACES = re.compile(
    r"Traceback \(most recent call last\)"
    r"|\bat [\w.$<>]+\([\w$]+\.java:\d+\)"
    r"|\bat .{1,200}?\.[jt]s:\d+:\d+\)?"
    r"|\bat [\w.<>`]+\(.{0,200}?\) in .{1,200}?\.cs:line \d+"
    r"|(?:Fatal error|Warning|Notice)(?:</b>)?: .{1,300}? on line (?:<b>)?\d+",
)

PRIVILEGED_FIELDS = {
    "isAdmin": True,
    "is_admin": True,
    "admin": True,
    "role": "admin",
    "privileges": "admin",
}


class Vulnerability(BaseModel):
    id: str
    title: str
    severity: Literal["critical", "high", "medium", "low", "info"]
    # firm: the response demonstrates the problem. tentative: a person must check it.
    confidence: Literal["firm", "tentative"]
    description: str
    endpoint: str
    evidence: str
    recommendation: str


def build_auth_headers(auth_type: str, token: Optional[str], api_key_header: str) -> Dict[str, str]:
    if auth_type == "none" or not token:
        return {}
    if auth_type == "basic":  # token is "username:password"
        return {"Authorization": "Basic " + base64.b64encode(token.encode()).decode()}
    if auth_type == "apikey":
        return {api_key_header: token}
    return {"Authorization": f"Bearer {token.removeprefix('Bearer ')}"}


def json_body(response: Optional[httpx.Response]):
    """The parsed JSON body, or None if the response is not JSON."""
    if response is None or "json" not in response.headers.get("content-type", ""):
        return None
    try:
        return response.json()
    except ValueError:
        return None


def returned_data(response: Optional[httpx.Response]) -> bool:
    """True for a 2xx JSON response with content that is not an error message."""
    if response is None or not response.is_success:
        return False
    body = json_body(response)
    if isinstance(body, dict):
        if body.get("error") or body.get("errors") or body.get("success") is False:
            return False
        if body.get("status") in ("error", "fail"):
            return False
    return isinstance(body, (dict, list)) and bool(body)


def looks_same(a: httpx.Response, b: httpx.Response) -> bool:
    """Whether two responses are effectively the same page."""
    if a.status_code != b.status_code:
        return False
    a_json, b_json = json_body(a), json_body(b)
    if isinstance(a_json, dict) and isinstance(b_json, dict):
        return a_json.keys() == b_json.keys()
    return difflib.SequenceMatcher(None, a.text[:2000], b.text[:2000]).ratio() > 0.9


class SecurityScanner:
    def __init__(
        self,
        target_url: str,
        auth_type: str = "none",
        auth_token: Optional[str] = None,
        api_key_header: str = "X-API-Key",
        allow_writes: bool = False,
        verify_tls: bool = True,
        transport: Optional[httpx.AsyncBaseTransport] = None,
    ):
        self.target_url = target_url.rstrip("/")
        self.auth_headers = build_auth_headers(auth_type, auth_token, api_key_header)
        self.invalid_auth_headers = build_auth_headers(
            auth_type if self.auth_headers else "bearer", "invalid:credentials", api_key_header
        )
        self.allow_writes = allow_writes
        self.vulnerabilities: List[Vulnerability] = []
        self.warnings: List[str] = []
        self.requests_sent = 0
        self.payloads_sent = 0
        # path -> response, for endpoints that differ from the baseline
        self.anonymous: Dict[str, httpx.Response] = {}
        self.authenticated: Dict[str, httpx.Response] = {}
        self._baselines: Dict[tuple, Optional[httpx.Response]] = {}
        # Redirects are not followed: they could leave the authorized host, and a
        # redirect to a login page would otherwise be read as a successful 200.
        self.client = httpx.AsyncClient(
            timeout=10.0,
            follow_redirects=False,
            verify=verify_tls,
            transport=transport,
            headers={"User-Agent": "API-Security-Scanner/1.0", "Accept": "application/json"},
        )

    # --- helpers ---

    async def request(self, method: str, path: str, headers=None, **kwargs) -> Optional[httpx.Response]:
        """Send one request. Network errors are recorded as warnings, not hidden."""
        self.requests_sent += 1
        try:
            return await self.client.request(method, self.target_url + path, headers=headers, **kwargs)
        except httpx.RequestError as exc:
            warning = f"{method} {path} failed: {type(exc).__name__} {exc}".strip()
            if warning not in self.warnings:
                self.warnings.append(warning)
            return None

    async def differs_from_baseline(self, path: str, response: Optional[httpx.Response], headers=None) -> bool:
        if response is None:
            return False
        parent = path.rsplit("/", 1)[0]
        key = (parent, bool(headers))
        if key not in self._baselines:
            self._baselines[key] = await self.request("GET", f"{parent}/{uuid.uuid4().hex}", headers)
        baseline = self._baselines[key]
        return baseline is not None and not looks_same(response, baseline)

    def add(self, **finding):
        self.vulnerabilities.append(Vulnerability(**finding))

    @property
    def found(self) -> List[str]:
        return [p for p in COMMON_ENDPOINTS if p in self.anonymous or p in self.authenticated]

    # --- checks ---

    async def discover_endpoints(self):
        """Find which common paths exist, with and without the supplied credentials."""
        for path in COMMON_ENDPOINTS:
            for headers, store in ((None, self.anonymous), (self.auth_headers, self.authenticated)):
                if headers == {}:
                    continue
                response = await self.request("GET", path, headers)
                if response is None or response.is_redirect or response.status_code in (404, 410, 502, 503, 504):
                    continue
                if await self.differs_from_baseline(path, response, headers):
                    store[path] = response
        if not self.found:
            self.warnings.append(
                "None of the common endpoint paths were found, so most checks had nothing to test. "
                "No findings does not mean the API is secure."
            )

    async def test_object_access(self):
        """API1: can objects be read by guessing numeric IDs?"""
        for collection in OBJECT_COLLECTIONS:
            path = f"{collection}/1"
            response = await self.request("GET", path)
            if returned_data(response) and await self.differs_from_baseline(path, response):
                self.add(
                    id="API1:2023",
                    title="Object readable by ID without authentication",
                    severity="medium",
                    confidence="tentative",
                    description="An object can be fetched by numeric ID with no credentials. "
                                "This is only a vulnerability if the data is not meant to be public.",
                    endpoint=path,
                    evidence=f"HTTP {response.status_code} without credentials, "
                             f"{len(response.content)} bytes of JSON; a random ID gives a different response",
                    recommendation="Require authentication and check that the caller may access the requested object",
                )
                continue

            if not self.auth_headers:
                continue
            readable = {}
            for object_id in range(1, 11):
                path = f"{collection}/{object_id}"
                response = await self.request("GET", path, self.auth_headers)
                if returned_data(response) and await self.differs_from_baseline(path, response, self.auth_headers):
                    readable[object_id] = response.text
            if len(set(readable.values())) > 1:
                self.add(
                    id="API1:2023",
                    title="Possible Broken Object Level Authorization",
                    severity="medium",
                    confidence="tentative",
                    description="One set of credentials can read several objects by changing the ID. The scanner has "
                                "a single identity and cannot tell who owns them; confirm with a second account.",
                    endpoint=f"{collection}/{{id}}",
                    evidence=f"The supplied credentials returned different objects for IDs {sorted(readable)}",
                    recommendation="Check on every request that the caller may access the requested object",
                )

    async def test_authentication(self):
        """API2: are invalid credentials accepted, or sensitive paths left open?"""
        for path in self.found:
            anonymous = self.anonymous.get(path)
            if anonymous is None:
                continue
            if path in SENSITIVE_ENDPOINTS and returned_data(anonymous):
                self.add(
                    id="API2:2023",
                    title="Sensitive-looking endpoint open without authentication",
                    severity="high",
                    confidence="tentative",
                    description="The path name suggests restricted data, but it answers without credentials. "
                                "Check whether the content is meant to be public.",
                    endpoint=path,
                    evidence=f"HTTP {anonymous.status_code} with JSON data and no credentials",
                    recommendation="Require valid credentials on every non-public endpoint",
                )
            elif anonymous.status_code in (401, 403):
                response = await self.request("GET", path, self.invalid_auth_headers)
                if returned_data(response):
                    self.add(
                        id="API2:2023",
                        title="Invalid credentials accepted",
                        severity="critical",
                        confidence="firm",
                        description="The endpoint rejects requests with no credentials but accepts made-up ones, "
                                    "so credentials are not being validated.",
                        endpoint=path,
                        evidence=f"HTTP {anonymous.status_code} without credentials, "
                                 f"HTTP {response.status_code} with JSON data for invalid credentials",
                        recommendation="Validate the signature, expiry and issuer of tokens, or look the key up, "
                                       "before trusting it",
                    )

    async def test_injection(self):
        """SQL and command injection through the q parameter.

        Injection was API8 in the 2019 list and has no category of its own in 2023,
        so findings carry the 2019 ID.
        """
        for path in self.found:
            headers = self.auth_headers or None
            current = self.authenticated.get(path) or self.anonymous.get(path)
            if current is None or current.status_code in (401, 403, 405):
                continue
            harmless = await self.request("GET", path, headers, params={"q": "apiscan"})
            if harmless is None:
                continue

            if not SQL_ERRORS.search(harmless.text):
                for payload in SQL_PAYLOADS:
                    self.payloads_sent += 1
                    response = await self.request("GET", path, headers, params={"q": payload})
                    match = SQL_ERRORS.search(response.text) if response is not None else None
                    if match:
                        self.add(
                            id="API8:2019",
                            title="SQL injection (error-based)",
                            severity="critical",
                            confidence="firm",
                            description="A quote character in the q parameter causes a database syntax error, so input "
                                        "is being built into the SQL statement (CWE-89).",
                            endpoint=f"{path}?q=",
                            evidence=f"Payload {payload} returned the database error '{match.group(0)[:80]}'; "
                                     "a harmless value did not",
                            recommendation="Use parameterized queries and do not return database errors to clients",
                        )
                        break

            if COMMAND_MARKER not in harmless.text:
                for payload in COMMAND_PAYLOADS:
                    self.payloads_sent += 1
                    response = await self.request("GET", path, headers, params={"q": payload})
                    if response is not None and COMMAND_MARKER in response.text:
                        self.add(
                            id="API8:2019",
                            title="Command injection",
                            severity="critical",
                            confidence="firm",
                            description="A shell on the server evaluated the q parameter (CWE-78).",
                            endpoint=f"{path}?q=",
                            evidence=f"Payload {payload} returned {COMMAND_MARKER}, the computed result",
                            recommendation="Do not pass user input to a shell; call programs with an argument list",
                        )
                        break

    async def test_mass_assignment(self):
        """API3: will the API store a privileged field sent by the client? Writes to the target."""
        if not self.allow_writes:
            return
        headers = self.auth_headers or None
        for path in ("/api/users/1", "/api/user/1", "/api/profile"):
            before = json_body(await self.request("GET", path, headers))
            if not isinstance(before, dict):
                continue
            for field, value in PRIVILEGED_FIELDS.items():
                if before.get(field) == value:
                    continue
                patched = await self.request("PATCH", path, headers, json={field: value})
                if patched is None or not patched.is_success:
                    continue
                # Read the object again: an echo in the PATCH response proves nothing.
                after = json_body(await self.request("GET", path, headers))
                if not isinstance(after, dict) or after.get(field) != value:
                    continue
                restored = False
                if field in before:
                    await self.request("PATCH", path, headers, json={field: before[field]})
                    final = json_body(await self.request("GET", path, headers))
                    restored = isinstance(final, dict) and final.get(field) == before[field]
                self.add(
                    id="API3:2023",
                    title="Mass assignment of a privileged field",
                    severity="high",
                    confidence="firm",
                    description="The API stored a privileged field supplied by the client.",
                    endpoint=path,
                    evidence=f"PATCH set '{field}' to {value!r} and a second GET confirmed it. "
                             + ("The original value was restored." if restored
                                else "The scanner could NOT restore the original state; clean this up by hand."),
                    recommendation="Accept only an explicit list of client-editable fields",
                )
                break

    async def test_verbose_errors(self):
        """API8: do error responses contain stack traces?"""
        paths = ["/api/nonexistent", "/api/error", "/api/users/99999"]
        paths += [f"{path}/not-a-number" for path in self.found if path in OBJECT_COLLECTIONS]
        for path in paths:
            response = await self.request("GET", path, self.auth_headers or None)
            if response is None or response.status_code < 400:
                continue
            match = STACK_TRACES.search(response.text)
            if match:
                self.add(
                    id="API8:2023",
                    title="Stack trace in error response",
                    severity="medium",
                    confidence="firm",
                    description="Error responses expose internal details such as file paths and code structure.",
                    endpoint=path,
                    evidence=f"HTTP {response.status_code} containing '{match.group(0)[:80]}'",
                    recommendation="Return generic error messages and turn off debug mode",
                )
                return

    async def test_rate_limiting(self):
        """API4: does a short burst get throttled?"""
        headers = self.auth_headers or None
        responses = self.authenticated if headers else self.anonymous
        path = next((p for p in self.found if p in responses and responses[p].is_success), None)
        if path is None:
            return
        burst = await asyncio.gather(*(self.request("GET", path, headers) for _ in range(RATE_LIMIT_BURST)))
        succeeded = sum(1 for r in burst if r is not None and r.is_success)
        if succeeded == RATE_LIMIT_BURST:
            self.add(
                id="API4:2023",
                title="No rate limiting seen",
                severity="low",
                confidence="tentative",
                description="A short burst was not throttled. A higher limit may still exist.",
                endpoint=path,
                evidence=f"{succeeded}/{RATE_LIMIT_BURST} concurrent requests succeeded",
                recommendation="Limit requests per client and cap the cost of each request",
            )

    async def _run_checks(self):
        await self.discover_endpoints()
        # One at a time, with the burst last, so throttling does not hide other results.
        for check in (
            self.test_object_access,
            self.test_authentication,
            self.test_injection,
            self.test_verbose_errors,
            self.test_mass_assignment,
            self.test_rate_limiting,
        ):
            try:
                await check()
            except Exception as exc:
                logger.exception("%s failed", check.__name__)
                self.warnings.append(f"{check.__name__} did not complete: {type(exc).__name__}")

    async def run(self) -> List[Vulnerability]:
        """Run every check. Raises ConnectionError if the target cannot be reached."""
        async with self.client:
            if await self.request("GET", "/") is None:
                raise ConnectionError(self.warnings[0])
            try:
                await asyncio.wait_for(self._run_checks(), SCAN_TIMEOUT_SECONDS)
            except asyncio.TimeoutError:
                self.warnings.append(f"Stopped after {SCAN_TIMEOUT_SECONDS} seconds; results are incomplete")
        return self.vulnerabilities
