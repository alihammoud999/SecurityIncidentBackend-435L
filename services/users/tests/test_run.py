"""services/users/run.py starts only the Users service."""

import runpy

import serve
from services.users import run


def test_run_starts_the_users_service(monkeypatch):
    started = []
    monkeypatch.setattr(serve, "main", lambda name=None: started.append(name))
    run.main()
    assert started == ["users"]


def test_run_works_as_a_script(monkeypatch):
    started = []
    monkeypatch.setattr(serve, "main", lambda name=None: started.append(name))
    runpy.run_path(run.__file__, run_name="__main__")
    assert started == ["users"]
