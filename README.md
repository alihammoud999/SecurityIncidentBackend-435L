# Security Incident Detection and Response Management System — Backend

EECE 435L Final Project (Sprints I and II). A Flask + SQLite REST backend made of 9 services.

## Setup

```bash
python -m venv .venv
.venv\Scripts\activate          # Windows  (macOS/Linux: source .venv/bin/activate)
pip install -r requirements-dev.txt   # app + pytest, coverage, profilers, PyBuilder
copy .env.example .env          # then put a long random SECRET_KEY in .env (macOS/Linux: cp)

flask --app app seed-db         # creates 4 test accounts (see below)
python app.py                   # all 9 services on http://127.0.0.1:5000
```

`SECRET_KEY` signs the login tokens. It is read from `.env` (never committed); without it the server
uses a random key and tokens stop working after a restart.

## Running each service separately (Sprint II)

Each service can also run alone, on its own port:

| Service | Port | | Service | Port | | Service | Port |
|---|---|---|---|---|---|---|---|
| users | 5001 | | threats | 5004 | | vulnerabilities | 5007 |
| assets | 5002 | | audit_logs | 5005 | | notifications | 5008 |
| incidents | 5003 | | reports | 5006 | | playbooks | 5009 |

```bash
python serve.py users           # only the Users service, on http://127.0.0.1:5001
```

With Docker (Docker Desktop running, `.env` created as above):

```bash
docker compose up -d --build                        # all 9 containers
docker compose exec users flask --app app seed-db   # test accounts, once per fresh volume
docker compose ps                                   # status and port mapping
docker compose logs -f incidents                    # logs of one service
docker compose stop notifications                   # stop / start one service
docker compose down                                 # stop everything (data stays in the volume)
docker compose down -v                              # ... and delete the data volume
```

How it fits together:

- `docker-compose.yml` runs one container per service on the `secnet` network. Services call each other
  by name (`http://notifications:5008`), set through `<SERVICE>_URL` variables; without them, calls go
  to `SERVICE_BASE_URL` (all services in one app).
- All containers share one SQLite file in the `secdata` volume (`/data/security_system.db`), so data
  survives restarts and every service sees the same users and tokens.
- `docker/service.Dockerfile` is a shared starting point. Each owner writes their own
  `services/<service>/Dockerfile` and points their entry in `docker-compose.yml` at it.
- Errors: a database that is locked too long, read-only or missing returns **503**; any unexpected error
  returns **500** with only a generic message and an `error_id` (details go to the container log).
  Set `ENABLE_FAULT_DEMO=1` in `.env` to add `GET /debug/fault`, which triggers a 500 on purpose.

### Per-service build, tests, Docker and profiling (Sprint II)

Each service folder gets the same tools. `services/users/` is the complete example to copy:

```
services/users/
  run.py              start only this service (python run.py)
  build.py            PyBuilder: check code, tests + coverage (>= 90%), package into target/
  Makefile            make install | build | test | coverage | profile | profile-docker | run |
                      docker-build | docker-run | docker-logs | docker-stop | clean
  Dockerfile          this service's image (build context = project root)
  requirements.txt    runtime packages of this service only
  indexes.sql         this service's indexes, created when the service starts
  .coveragerc         measure only the service's own code
  tests/              pytest suite: fixtures, pytest.raises, boundaries (python -m pytest tests -v)
  profiling/          workload.py + cProfile / line_profiler / memory_profiler scripts,
                      results saved in profiling/before/ and profiling/after/
```

Indexes: put `CREATE INDEX IF NOT EXISTS ...` statements in `services/<service>/indexes.sql` and add
`create_indexes_on_start(bp, INDEXES_FILE)` in `routes.py` (see `services/assets/`): they are created
when the service starts, so nobody needs to edit `schema.sql` or reset the database.
`services/assets/profiling/benchmark_indexes.py` (`make benchmark`) measures requests with and without them.

To save a change and its audit record in one commit (faster, and never one without the other):
`repo.update(..., commit=False)`, `log_event(..., commit=False)`, then `get_db().commit()`.

Run the `make` targets from the service folder with the virtual environment active.
If Windows blocks `line_profiler` ("An Application Control policy has blocked this file"),
use `make profile-docker STAGE=before`, which runs all three profilers in a Linux container.
`make build` starts PyBuilder through `python` instead of `pyb.exe` for the same reason.
Always compare a "before" and an "after" measured the same way.

The Users login is rate limited (`services/users/rate_limit.py`): too many wrong passwords for
one username from one address, or too many logins from one address, get **429** with a
`Retry-After` header. The limits are set in `.env` (see `.env.example`).

The Incidents service calls the Notification service through a circuit breaker
(`services/incidents/circuit_breaker.py`). After `CIRCUIT_FAILURE_THRESHOLD` failed calls in a row
(unreachable, timed out after `NOTIFICATION_TIMEOUT_SECONDS`, or a 5xx answer) it stops calling for
`CIRCUIT_RESET_SECONDS`, so assignments answer at once instead of waiting; then one trial call decides
whether it closes again. The assignment itself always succeeds and says whether the notification was
sent. Every state change is written to the audit logs, and `GET /incidents/circuit-breaker` (admin,
auditor) shows the current state. To see it with Docker: `docker compose pause notifications`, assign
an incident 4 times, then `docker compose unpause notifications`.
`services/incidents/profiling/benchmark_circuit_breaker.py` measures it.

| Username | Role | Password |
|---|---|---|
| `admin` | Security Administrator | `Passw0rd!` |
| `analyst` | Security Analyst | `Passw0rd!` |
| `employee` | Regular Employee | `Passw0rd!` |
| `auditor` | Auditor | `Passw0rd!` |

Other commands: `flask --app app reset-db` (wipe and recreate tables), `flask --app app routes` (list all APIs), `python -m pytest` (run tests).

**Postman:** import both files in `postman/`: the collection and the environment
(`SecurityIncidentSystem.postman_environment.json`, which stores `{{baseUrl}}`). Select the
**Security Incident System - Local** environment (top-right in Postman). Start from a fresh database
(`flask --app app reset-db` then `flask --app app seed-db`) and send the requests in order: each
**Login as ...** request saves the token automatically for the requests after it. After sending a
request, use **Save Response → Save as example** to keep it as an example in the collection.

## Project structure

```
app.py                  Creates the app (all services, or only the ones asked for)
serve.py                Runs ONE service on its own port (python serve.py users)
config.py               Settings from environment variables / .env (see .env.example)
database.py             SQLite connection + Repository base class (safe CRUD/search)
schema.sql              ALL tables (shared by every service)
seed.py                 Test accounts
common/
  constants.py          Allowed values: roles, severities, statuses, lifecycles
  auth.py               Password hashing, JWT login tokens, @require_roles, @author
  audit.py              log_event() + automatic logging of every data change
  errors.py             Error classes -> {"status": "error", "message": ...}
  validators.py         Email, password, IP, domain, hash, CVE, CVSS, status transitions...
  responses.py          get_json_body(), success()
  service_client.py     Call another service's API (forwards the user's token)
services/<service>/
  routes.py             The service's API routes  <- each owner works here
  models.py             Repository for the service's table(s)
tests/                  pytest tests
docker/                 Shared starting-point Dockerfile
docker-compose.yml      One container per service, shared network and data volume
requirements.txt        Packages the services need to run (installed in the images)
requirements-dev.txt    + test, coverage, profiling and build tools
postman/                Postman collections (one per owner) + environment
```

| # | Service | Folder | Owner |
|---|---|---|---|
| 1 | Users and Identity Management | `services/users` | Ali Hammoud |
| 2 | Asset Management | `services/assets` | Ali Hammoud |
| 3 | Incident Management | `services/incidents` | Ali Hammoud |
| 4 | Threat Intelligence | `services/threats` | Karim Zarzour |
| 5 | Security Audit Logging | `services/audit_logs` | Karim Zarzour |
| 6 | Security Reports | `services/reports` | Karim Zarzour |
| 7 | Vulnerability Management | `services/vulnerabilities` | Taha Ramadan |
| 8 | Notification and Alert Management | `services/notifications` | Taha Ramadan |
| 9 | Security Playbook and Response Automation | `services/playbooks` | Taha Ramadan |

## Status

**Done (shared foundation):** database schema for all 10 tables, token authentication, role checks on every
route (already matching the spec's permission lists), consistent error responses, validators, automatic audit
logging (logins, failed logins, user creation, permission violations, every data modification), immutable audit logs.

**Done (services):** all 9 services, every route implemented, with tests (`python -m pytest`).

**Full working examples:** look at `services/assets/routes.py` (CRUD + search) and
`services/incidents/routes.py` (status lifecycle, "own records only" checks, calling another service).

## How to implement a route

Every route already exists as a stub with the correct roles. Replace the `raise NotImplementedYet(...)` and
put **your full name** in `@author` (it is sent back in the `X-Developed-By` response header, so it shows in
your Postman screenshots, as the project requires).

```python
@bp.route("/assets", methods=["POST"])
@author("Your Full Name")
@require_roles(Role.ADMIN)
def add_asset():
    data = get_json_body()
    fields = ("asset_name", "asset_type", "ip_address", "department", "owner_id", "criticality_level")
    reject_unknown_fields(data, fields + ("operating_system", "location", "status"))
    require_fields(data, fields)

    asset = assets.insert({
        "asset_name": clean_string(data["asset_name"], "asset_name"),
        "asset_type": validate_choice(data["asset_type"], "asset_type", AssetType.ALL),
        "ip_address": validate_ip(data["ip_address"]),
        ...
        "created_date": utc_now(),
    })
    return success(asset, "Asset created successfully", 201)
```

Rules for everyone:

- **Errors:** `raise NotFound("Asset not found")`, `ValidationError(...)`, `Conflict(...)`, `PermissionDenied(...)`.
  Never build error JSON by hand.
- **Success:** `return success(data, "message", status_code)`.
- **Database:** use your `models.py` repository (`insert`, `update`, `find_by_id`, `search`, `delete`, `count`).
  If you write raw SQL, always use `?` placeholders. Never put user input into an f-string query.
- **Allowed values:** use `common/constants.py` (e.g. `Severity.ALL`, `IncidentStatus.LIFECYCLE`), never retype strings.
- **"Own records only" rules:** `ensure_self_or_roles(owner_id, Role.ADMIN)`.
- **Logging:** data changes are logged automatically. For special events call
  `log_event("USER_DELETED", "User 'x' deleted")`.
- **Talking to another service** (required for Reports, and for notifications on incident assignment):
  `ServiceClient().get("/incidents")`. Test it with `python app.py` running, not with the test client.
- **Search endpoints:** read filters from `request.args`, e.g. `/assets/search?asset_type=Server&department=IT`.
- **Schema changes:** edit `schema.sql`, tell the team, then everyone runs `flask --app app reset-db`.

## Git workflow (to work in parallel)

- Each person works on their own branch, e.g. `feature/assets-service`, and only edits their own
  `services/<service>/` folders.
- Files under `common/`, `schema.sql` and `app.py` are shared: agree with the team before changing them.
- Commit small and often, with meaningful messages ("Implemented add asset API").
- Each member pushes their own work.
