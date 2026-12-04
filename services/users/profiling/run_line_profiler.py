"""line_profiler on the Users workload: time spent on each line of the busiest functions.

    python profiling/run_line_profiler.py before     (or: after)

Saves ``profiling/<before|after>/line_profiler.txt``.
"""

import os
import sys

from line_profiler import LineProfiler

import workload
from common import audit, auth
from database import Repository, get_db
from services.users import routes
from services.users.models import UserRepository


def original(view):
    """The route function itself, under the @require_roles wrapper."""
    return getattr(view, "__wrapped__", view)


FUNCTIONS = [
    original(routes.get_all_users),
    original(routes.get_user_by_username),
    original(routes.update_user),
    UserRepository.find_by_username,
    UserRepository.to_public,
    Repository.update,
    Repository.find_all,
    auth.authenticate,
    auth.permissions_for_role,
    audit.log_event,
    get_db,
]


def main():
    stage, folder = workload.output_folder(sys.argv)
    profiler = LineProfiler()
    for function in FUNCTIONS:
        profiler.add_function(function)

    with workload.users_app() as (_, client, headers):
        profiler.enable_by_count()
        workload.run(client, headers)
        profiler.disable_by_count()

    path = os.path.join(folder, "line_profiler.txt")
    with open(path, "w", encoding="utf-8") as out:
        out.write(f"line_profiler on the Users workload ({stage}); times in milliseconds\n\n")
        profiler.print_stats(stream=out, output_unit=1e-3, stripzeros=True)
    profiler.print_stats(output_unit=1e-3, stripzeros=True, summarize=True)
    print(f"\nline_profiler report saved to {path}")


if __name__ == "__main__":
    main()
