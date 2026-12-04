"""memory_profiler on the Assets workload: how much memory the service uses, and where.

    python profiling/run_memory_profiler.py before     (or: after)

Saves ``profiling/<before|after>/memory_profiler.txt`` with:

* the process memory sampled every 10 ms while the whole workload runs (start, peak, end)
* line-by-line memory of ``GET /assets`` (the route that handles the most data)
"""

import io
import os
import sys

from memory_profiler import LineProfiler, memory_usage, show_results

import workload
from services.assets import routes
from services.assets.models import AssetRepository


def main():
    stage, folder = workload.output_folder(sys.argv)
    report = io.StringIO()

    with workload.assets_app() as (_, client, headers):
        samples = memory_usage((workload.run, (client, headers)), interval=0.01, include_children=False)
        report.write(f"Process memory during the Assets workload ({stage}), sampled every 10 ms\n")
        report.write(f"  start: {samples[0]:8.2f} MiB\n")
        report.write(f"  peak:  {max(samples):8.2f} MiB  (+{max(samples) - samples[0]:.2f} MiB)\n")
        report.write(f"  end:   {samples[-1]:8.2f} MiB  (+{samples[-1] - samples[0]:.2f} MiB)\n")
        report.write(f"  samples: {len(samples)}\n\n")

        profiler = LineProfiler()
        profiler.add_function(routes.get_all_assets.__wrapped__)
        profiler.add_function(AssetRepository.find_all_with_owner)
        profiler.enable_by_count()
        for _ in range(3):
            assert client.get("/assets", headers=headers["admin"]).status_code == 200
        profiler.disable_by_count()
        report.write(f"Line-by-line memory of GET /assets with about {workload.ASSET_COUNT} assets (3 calls)\n")
        show_results(profiler, stream=report, precision=2)

    path = os.path.join(folder, "memory_profiler.txt")
    with open(path, "w", encoding="utf-8") as out:
        out.write(report.getvalue())
    print(report.getvalue())
    print(f"memory_profiler report saved to {path}")


if __name__ == "__main__":
    main()
