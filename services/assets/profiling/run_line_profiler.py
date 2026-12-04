"""line_profiler on the Assets workload: time spent on each line of the busiest functions.

    python profiling/run_line_profiler.py before     (or: after)

Saves ``profiling/<before|after>/line_profiler.txt``.
"""

import os
import sys

from line_profiler import LineProfiler

import workload
from common import audit, auth
from database import Repository, get_db
from services.assets import routes
from services.assets.models import AssetRepository


def original(view):
    """The route function itself, under the @require_roles wrapper."""
    return getattr(view, "__wrapped__", view)


FUNCTIONS = [
    original(routes.get_all_assets),
    original(routes.get_asset),
    original(routes.search_assets),
    original(routes.add_asset),
    original(routes.update_asset),
    original(routes.delete_asset),
    routes._validate_owner,
    routes._get_asset_or_404,
    AssetRepository.find_all_with_owner,
    AssetRepository.find_with_relations,
    Repository.search,
    Repository.insert,
    Repository.update,
    Repository.delete,
    auth.authenticate,
    audit.log_event,
    get_db,
]


def main():
    stage, folder = workload.output_folder(sys.argv)
    profiler = LineProfiler()
    for function in FUNCTIONS:
        profiler.add_function(function)

    with workload.assets_app() as (_, client, headers):
        profiler.enable_by_count()
        workload.run(client, headers)
        profiler.disable_by_count()

    path = os.path.join(folder, "line_profiler.txt")
    with open(path, "w", encoding="utf-8") as out:
        out.write(f"line_profiler on the Assets workload ({stage}); times in milliseconds\n\n")
        profiler.print_stats(stream=out, output_unit=1e-3, stripzeros=True)
    profiler.print_stats(output_unit=1e-3, stripzeros=True, summarize=True)
    print(f"\nline_profiler report saved to {path}")


if __name__ == "__main__":
    main()
