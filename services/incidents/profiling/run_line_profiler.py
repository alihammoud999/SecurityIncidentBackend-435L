"""line_profiler on the Incidents workload: time spent on each line of the busiest functions.

    python profiling/run_line_profiler.py before     (or: after)

Saves ``profiling/<before|after>/line_profiler.txt``.
"""

import os
import sys

from line_profiler import LineProfiler

import workload
from common import audit, auth
from common.service_client import ServiceClient
from database import Repository, get_db
from services.incidents import circuit_breaker, routes
from services.incidents.models import IncidentRepository, InvestigationNoteRepository


def original(view):
    """The route function itself, under the @require_roles wrapper."""
    return getattr(view, "__wrapped__", view)


FUNCTIONS = [
    original(routes.get_all_incidents),
    original(routes.get_incident),
    original(routes.create_incident),
    original(routes.assign_incident),
    original(routes.update_incident_status),
    original(routes.add_investigation_note),
    routes._get_incident_or_404,
    routes._ensure_incident_access,
    routes._notify_assigned_analyst,
    circuit_breaker.CircuitBreaker.call,
    ServiceClient.call,
    IncidentRepository.find_all_with_names,
    IncidentRepository.find_with_notes,
    InvestigationNoteRepository.find_by_incident,
    Repository.insert,
    Repository.update,
    auth.authenticate,
    audit.log_event,
    get_db,
]


def main():
    stage, folder = workload.output_folder(sys.argv)
    profiler = LineProfiler()
    for function in FUNCTIONS:
        profiler.add_function(function)

    with workload.incidents_app() as (_, client, headers):
        profiler.enable_by_count()
        workload.run(client, headers)
        profiler.disable_by_count()

    path = os.path.join(folder, "line_profiler.txt")
    with open(path, "w", encoding="utf-8") as out:
        out.write(f"line_profiler on the Incidents workload ({stage}); times in milliseconds\n\n")
        profiler.print_stats(stream=out, output_unit=1e-3, stripzeros=True)
    profiler.print_stats(output_unit=1e-3, stripzeros=True, summarize=True)
    print(f"\nline_profiler report saved to {path}")


if __name__ == "__main__":
    main()
