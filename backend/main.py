import re
import uuid
from datetime import datetime, timezone
from enum import Enum
from typing import Dict, List, Optional

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, HttpUrl, model_validator
from starlette.middleware.trustedhost import TrustedHostMiddleware

from scanner import SecurityScanner, Vulnerability

app = FastAPI(title="API Security Scanner", version="1.0.0")

# This service sends requests to any URL it is given, so only the local machine
# should be able to use it. No CORS headers are sent, which stops other websites
# from calling it through the browser, and the Host check stops DNS rebinding.
app.add_middleware(TrustedHostMiddleware, allowed_hosts=["localhost", "127.0.0.1"])


class AuthType(str, Enum):
    none = "none"
    bearer = "bearer"
    basic = "basic"
    apikey = "apikey"


class ScanRequest(BaseModel):
    target_url: HttpUrl
    auth_type: AuthType = AuthType.none
    auth_token: Optional[str] = None
    api_key_header: str = "X-API-Key"
    authorized: bool = False
    allow_writes: bool = False
    verify_tls: bool = True

    @model_validator(mode="after")
    def check_request(self):
        if not self.authorized:
            raise ValueError("Confirm that you are authorized to test this target (authorized: true)")
        if self.target_url.query or self.target_url.fragment:
            raise ValueError("Target must be a base URL without a query string or fragment")
        if self.target_url.username or self.target_url.password:
            raise ValueError("Put credentials in the authentication fields, not in the URL")
        if self.auth_type != AuthType.none:
            if not self.auth_token or not re.fullmatch(r"[\x20-\x7e]+", self.auth_token):
                raise ValueError("This authentication type needs a token of printable ASCII characters")
            if self.auth_type == AuthType.basic and ":" not in self.auth_token:
                raise ValueError("Basic authentication needs username:password")
        if not re.fullmatch(r"[A-Za-z0-9-]+", self.api_key_header):
            raise ValueError("API key header name may only contain letters, digits and hyphens")
        return self


class ScanResult(BaseModel):
    scan_id: str
    timestamp: str
    target: str
    duration: str
    summary: Dict[str, int]
    vulnerabilities: List[Vulnerability]
    warnings: List[str]
    endpoints_found: int
    requests_sent: int
    payloads_sent: int


# Kept in memory only: results are lost when the service restarts.
scans_db: Dict[str, ScanResult] = {}


@app.post("/api/scan", response_model=ScanResult)
async def create_scan(scan_request: ScanRequest):
    """Run a scan and return the result when it finishes"""
    start_time = datetime.now(timezone.utc)
    scanner = SecurityScanner(
        str(scan_request.target_url),
        auth_type=scan_request.auth_type.value,
        auth_token=scan_request.auth_token,
        api_key_header=scan_request.api_key_header,
        allow_writes=scan_request.allow_writes,
        verify_tls=scan_request.verify_tls,
    )
    try:
        vulnerabilities = await scanner.run()
    except ConnectionError as exc:
        raise HTTPException(status_code=502, detail=f"Could not reach the target. {exc}")

    summary = {"total": len(vulnerabilities)}
    for severity in ("critical", "high", "medium", "low", "info"):
        summary[severity] = sum(1 for v in vulnerabilities if v.severity == severity)

    end_time = datetime.now(timezone.utc)
    result = ScanResult(
        scan_id=str(uuid.uuid4()),
        timestamp=end_time.isoformat(),
        target=str(scan_request.target_url),
        duration=f"{(end_time - start_time).total_seconds():.1f}s",
        summary=summary,
        vulnerabilities=vulnerabilities,
        warnings=scanner.warnings,
        endpoints_found=len(scanner.found),
        requests_sent=scanner.requests_sent,
        payloads_sent=scanner.payloads_sent,
    )
    scans_db[result.scan_id] = result
    return result


@app.get("/api/scans", response_model=List[ScanResult])
async def get_scans():
    """Retrieve all scan results"""
    return list(scans_db.values())


@app.get("/api/scans/{scan_id}", response_model=ScanResult)
async def get_scan(scan_id: str):
    """Retrieve a specific scan result"""
    if scan_id not in scans_db:
        raise HTTPException(status_code=404, detail="Scan not found")
    return scans_db[scan_id]


@app.get("/health")
async def health_check():
    """Health check endpoint"""
    return {"status": "healthy", "timestamp": datetime.now(timezone.utc).isoformat()}


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="127.0.0.1", port=8000)
