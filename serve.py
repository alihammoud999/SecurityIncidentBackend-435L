"""Run ONE service on its own port.

Usage::

    python serve.py users          # Users service on http://127.0.0.1:5001
    python serve.py incidents      # Incident service on http://127.0.0.1:5003

The service can also be chosen with the ``SERVICE_NAME`` environment variable
(that is what the Docker images do). Environment variables:

* ``SERVICE_NAME`` - which service to run (when no argument is given)
* ``PORT`` - port to listen on (default: the service's port in ``services.SERVICE_PORTS``)
* ``HOST`` - interface to listen on (default ``127.0.0.1``; containers use ``0.0.0.0``)
"""

import os
import sys

from app import create_app
from services import SERVICE_NAMES, SERVICE_PORTS


def build_service_app(name):
    """Create an app that serves only the service ``name``."""
    app = create_app(services=[name])
    app.config["SERVICE_NAME"] = name
    return app


def main(name=None):
    name = name or (sys.argv[1] if len(sys.argv) > 1 else os.environ.get("SERVICE_NAME"))
    if name not in SERVICE_PORTS:
        sys.exit(f"Usage: python serve.py <service>\nServices: {', '.join(SERVICE_NAMES)}")

    port = int(os.environ.get("PORT", SERVICE_PORTS[name]))
    host = os.environ.get("HOST", "127.0.0.1")
    app = build_service_app(name)
    print(f"Starting the {name} service on {host}:{port}", flush=True)
    # threaded=True: one request can wait for another service while others are served.
    app.run(host=host, port=port, debug=False, threaded=True)


if __name__ == "__main__":
    main()
