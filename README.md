# Security Incident Detection and Response Management System — Backend

EECE 435L Final Project, Sprint I. A Flask + SQLite REST backend made of 9 services.

## Setup

```bash
python -m venv .venv
.venv\Scripts\activate          # Windows  (macOS/Linux: source .venv/bin/activate)
pip install -r requirements.txt

flask --app app seed-db         # creates 4 test accounts (see below)
python app.py                   # server on http://127.0.0.1:5000
```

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
app.py                  Creates the app and registers everything
config.py               Settings (database path, token expiry, ...)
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
