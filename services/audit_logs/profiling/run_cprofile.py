"""cProfile on the service workload: which functions take the time.

    python profiling/run_cprofile.py before     (or: after)

Saves into ``profiling/<before|after>/``:

* ``timings.txt``   wall time per request group without the profiler (best of 3 runs)
* ``cprofile.txt``  the 30 functions with the highest cumulative and own time
* ``cprofile.prof`` the raw data (open it with ``python -m pstats`` or snakeviz)
"""

import cProfile
import io
import os
import pstats
import sys

import workload


def main():
    stage, folder = workload.output_folder(sys.argv)

    timings = workload.format_timings(workload.best_of(), f"{workload.SERVICE} workload ({stage}), best of 3 runs")
    with open(os.path.join(folder, "timings.txt"), "w", encoding="utf-8") as out:
        out.write(timings + "\n")
    print(timings)

    with workload.service_app() as (_, client, headers):
        profiler = cProfile.Profile()
        profiler.enable()
        workload.run(client, headers)
        profiler.disable()

    profiler.dump_stats(os.path.join(folder, "cprofile.prof"))
    report = io.StringIO()
    for order in ("cumulative", "tottime"):
        report.write(f"===== Top 30 functions by {order} time ({stage}) =====\n")
        pstats.Stats(profiler, stream=report).strip_dirs().sort_stats(order).print_stats(30)
    with open(os.path.join(folder, "cprofile.txt"), "w", encoding="utf-8") as out:
        out.write(report.getvalue())
    print(f"\ncProfile report saved to {os.path.join(folder, 'cprofile.txt')}")


if __name__ == "__main__":
    main()
