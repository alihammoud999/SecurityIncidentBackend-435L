"""Start only the Security Audit Logging service (Service 5), on its own port (default 5005).

Run it from this folder (``python run.py``) or from the project root
(``python services/audit_logs/run.py``). ``PORT`` and ``HOST`` can be set in the
environment; settings such as ``SECRET_KEY`` come from the project's ``.env``.
"""

import os
import sys

SERVICE = "audit_logs"
PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))

if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)


def main():
    from serve import main as serve
    serve(SERVICE)


if __name__ == "__main__":
    main()
