# API Security Scanner

A small black-box scanner that runs a fixed set of checks against a REST API and reports findings by OWASP API Security Top 10 risk. FastAPI backend, React frontend, Docker Compose to run both.

It is a learning project, not a replacement for a full scanner or a manual test. **Only scan systems you own or have written permission to test.** The API and the UI both refuse to start a scan until you confirm this.

## What it checks

| Risk | Coverage | What the scanner does |
| --- | --- | --- |
| API1:2023 Broken Object Level Authorization | Partial | Reads objects at numeric IDs with and without credentials. With one identity it cannot prove who owns an object, so findings are marked for manual review. |
| API2:2023 Broken Authentication | Partial | Looks for sensitive-looking paths that answer without credentials, and endpoints that reject missing credentials but accept invalid ones. |
| API3:2023 Broken Object Property Level Authorization | Partial, opt-in | Mass assignment only: PATCHes a privileged field, then reads the object again to confirm it was stored. |
| API4:2023 Unrestricted Resource Consumption | Partial | Sends one burst of 50 requests and reports if none are throttled. |
| API5:2023 Broken Function Level Authorization | Not covered | |
| API6:2023 Unrestricted Access to Sensitive Business Flows | Not covered | |
| API7:2023 Server Side Request Forgery | Not covered | |
| API8:2023 Security Misconfiguration | Partial | Looks for stack traces in error responses. |
| API9:2023 Improper Inventory Management | Not covered | |
| API10:2023 Unsafe Consumption of APIs | Not covered | |
| API8:2019 Injection | Partial | Sends 4 SQL and 4 shell payloads through the `q` query parameter. Looks for database syntax errors, or for the result of a sum that only a shell would compute. |

Injection was a category in the [2019 list](https://api-security.owasp.org/editions/2019/en/0xa8-injection/). The [2023 list](https://api-security.owasp.org/editions/2023/en/0x11-t10/) has no injection category, so those findings keep the 2019 ID.

## How it avoids false positives

- Each path is compared with a random path next to it. A server that answers 200 to everything looks the same on both and is not reported.
- Access findings need a JSON response with data in it, not just a 200.
- Injection findings need a specific error or computed output that a harmless value did not produce.
- Each finding is marked `firm` (the response demonstrates the problem) or `tentative` (a person has to check it).

## Run it

Needs Docker with Compose v2.

```bash
git clone https://github.com/BryanJ417/api-security-scanner.git
cd api-security-scanner
docker compose up --build
```

- UI: http://localhost
- API docs: http://localhost:8000/docs

Inside Docker, `localhost` is the container itself. To scan an API on your own machine, use `http://host.docker.internal:<port>`. On Linux that API must also listen on the Docker bridge address, not only on 127.0.0.1.

### Without Docker

Needs Python 3.13 and Node 22.

```bash
# terminal 1, from backend/
pip install -r requirements.txt
uvicorn main:app --port 8000

# terminal 2, from frontend/
npm ci
npm run dev        # http://localhost:3000
```

### Try it on the included vulnerable app

```bash
# from backend/
uvicorn tests.vulnerable_app:app --host 127.0.0.1 --port 8001

curl -X POST http://localhost:8000/api/scan \
  -H "Content-Type: application/json" \
  -d '{"target_url": "http://127.0.0.1:8001", "authorized": true}'
```

## Scan options

| Field | Default | Meaning |
| --- | --- | --- |
| `target_url` | required | Base URL. Test paths are added to the end of it. |
| `authorized` | `false` | Must be `true`. |
| `auth_type` | `none` | `none`, `bearer` (also for OAuth 2.0 access tokens), `basic` or `apikey`. |
| `auth_token` | | Token, `username:password`, or key. |
| `api_key_header` | `X-API-Key` | Header used with `apikey`. |
| `allow_writes` | `false` | Turns on the mass assignment check, which sends PATCH requests and can change data on the target. It tries to restore what it changed and says so when it cannot. |
| `verify_tls` | `true` | Set to `false` for self-signed test servers. |

## Limitations

- It only knows a fixed list of common paths (`/api/users`, `/admin`, `/v1/users` and similar). It does not crawl or read an OpenAPI file, so an API with other paths gets little testing. The report warns when no known path was found.
- REST with JSON only. No GraphQL or SOAP.
- Injection is tested only in the `q` parameter of GET requests. There is no blind or time-based detection.
- GET requests are not guaranteed to be harmless if the target changes data on GET.
- Redirects are not followed, so enter the final URL.
- Results are kept in memory and lost on restart.
- The scanner has no login and will send requests to any URL it is given. Compose publishes it on 127.0.0.1 only, and it rejects other host names. Do not expose it to a network.

## Tests

```bash
# from backend/
pip install -r requirements-dev.txt
pytest
```

The tests scan a deliberately vulnerable app, a safe version of the same API, and several catch-all servers, all on the local machine.

## Tech stack

- Backend: FastAPI, Python 3.13, Pydantic, HTTPX, Uvicorn
- Frontend: React 18, TypeScript, Vite, Tailwind CSS
- Infrastructure: Docker Compose, Nginx

## License

MIT License - See [LICENSE.txt](LICENSE.txt) for details

## Author

Bryan Jorge

[GitHub](https://github.com/BryanJ417) | [LinkedIn](https://linkedin.com/in/bryanjorge)

## Acknowledgments

- OWASP for API Security Top 10 framework
- FastAPI for the excellent Python framework
- React community for frontend tools
