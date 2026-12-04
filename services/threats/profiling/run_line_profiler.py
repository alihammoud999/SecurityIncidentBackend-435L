"""line_profiler on the service workload: time spent on each line of the busiest functions.

    python profiling/run_line_profiler.py before     (or: after)

Saves ``profiling/<before|after>/line_profiler.txt``.
"""

import os
import sys

from line_profiler import LineProfiler

import workload


def main():
    stage, folder = workload.output_folder(sys.argv)
    profiler = LineProfiler()
    for function in workload.line_profile_targets():
        profiler.add_function(function)

    with workload.service_app() as (_, client, headers):
        profiler.enable_by_count()
        workload.run(client, headers)
        profiler.disable_by_count()

    path = os.path.join(folder, "line_profiler.txt")
    with open(path, "w", encoding="utf-8") as out:
        out.write(f"line_profiler on the {workload.SERVICE} workload ({stage}); times in milliseconds\n\n")
        profiler.print_stats(stream=out, output_unit=1e-3, stripzeros=True)
    profiler.print_stats(output_unit=1e-3, stripzeros=True, summarize=True)
    print(f"\nline_profiler report saved to {path}")


if __name__ == "__main__":
    main()
