"""services/reports/run.py starts only the Reports service."""

import runpy

import serve
from services.reports import run


def test_run_starts_the_reports_service(monkeypatch):
    started = []
    monkeypatch.setattr(serve, "main", lambda name=None: started.append(name))
    run.main()
    assert started == ["reports"]


def test_run_works_as_a_script(monkeypatch):
    started = []
    monkeypatch.setattr(serve, "main", lambda name=None: started.append(name))
    runpy.run_path(run.__file__, run_name="__main__")
    assert started == ["reports"]
