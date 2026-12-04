"""services/audit_logs/run.py starts only the Audit Logs service."""

import runpy

import serve
from services.audit_logs import run


def test_run_starts_the_audit_logs_service(monkeypatch):
    started = []
    monkeypatch.setattr(serve, "main", lambda name=None: started.append(name))
    run.main()
    assert started == ["audit_logs"]


def test_run_works_as_a_script(monkeypatch):
    started = []
    monkeypatch.setattr(serve, "main", lambda name=None: started.append(name))
    runpy.run_path(run.__file__, run_name="__main__")
    assert started == ["audit_logs"]
