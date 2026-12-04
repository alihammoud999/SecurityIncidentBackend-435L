"""Helpers shared by the three profiler scripts of this folder."""

import importlib
import inspect
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import workload  # noqa: E402


def phase_dir():
    """Output folder: profiling/before (default) or profiling/after (``python run_x.py after``)."""
    phase = sys.argv[1] if len(sys.argv) > 1 else os.environ.get("PROFILE_PHASE", "before")
    if phase not in ("before", "after"):
        raise SystemExit("phase must be 'before' or 'after'")
    folder = os.path.join(HERE, phase)
    os.makedirs(folder, exist_ok=True)
    return phase, folder


def prepared_app():
    """Build the service app on a fresh database and seed it; returns ``(app, headers)``."""
    app = workload.build_app()
    return app, workload.seed(app)


def resolve(target):
    """``"package.module:function"`` or ``"package.module:Class.method"`` -> the undecorated function."""
    module_name, _, attribute = target.partition(":")
    obj = importlib.import_module(module_name)
    for part in attribute.split("."):
        obj = getattr(obj, part)
    return inspect.unwrap(obj)


def header(phase, extra=""):
    return (f"Service: {workload.SERVICE} | phase: {phase} | seeded records: {workload.SEED_RECORDS} | "
            f"{time.strftime('%Y-%m-%d %H:%M:%S')}{extra}\n")


def save(folder, name, text):
    path = os.path.join(folder, name)
    with open(path, "w", encoding="utf-8") as output:
        output.write(text)
    print(text)
    print(f"Saved to {os.path.relpath(path)}")
