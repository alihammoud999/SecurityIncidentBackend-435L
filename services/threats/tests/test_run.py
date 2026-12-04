"""services/threats/run.py starts only the Threats service."""

import runpy

import serve
from services.threats import run


def test_run_starts_the_threats_service(monkeypatch):
    started = []
    monkeypatch.setattr(serve, "main", lambda name=None: started.append(name))
    run.main()
    assert started == ["threats"]


def test_run_works_as_a_script(monkeypatch):
    started = []
    monkeypatch.setattr(serve, "main", lambda name=None: started.append(name))
    runpy.run_path(run.__file__, run_name="__main__")
    assert started == ["threats"]
