"""services/incidents/run.py starts only the Incidents service."""

import runpy

import serve
from services.incidents import run


def test_run_starts_the_incidents_service(monkeypatch):
    started = []
    monkeypatch.setattr(serve, "main", lambda name=None: started.append(name))
    run.main()
    assert started == ["incidents"]


def test_run_works_as_a_script(monkeypatch):
    started = []
    monkeypatch.setattr(serve, "main", lambda name=None: started.append(name))
    runpy.run_path(run.__file__, run_name="__main__")
    assert started == ["incidents"]
