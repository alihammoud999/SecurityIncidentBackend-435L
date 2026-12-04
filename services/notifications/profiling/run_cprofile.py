"""Run the workload under cProfile and save the 25 most expensive functions.

    python profiling/run_cprofile.py           # writes profiling/before/cprofile.txt (+ cprofile.prof)
    python profiling/run_cprofile.py after     # writes profiling/after/...
"""

import cProfile
import io
import os
import pstats
import time

from _common import header, phase_dir, prepared_app, save, workload


def main():
    phase, folder = phase_dir()
    app, headers = prepared_app()
    profiler = cProfile.Profile()
    start = time.perf_counter()
    profiler.enable()
    calls = workload.run(app, headers)
    profiler.disable()
    elapsed = time.perf_counter() - start
    profiler.dump_stats(os.path.join(folder, "cprofile.prof"))

    stream = io.StringIO()
    stats = pstats.Stats(profiler, stream=stream).strip_dirs()
    stream.write(header(phase))
    stream.write(f"Workload: {calls} requests in {elapsed:.3f} s = {elapsed / calls * 1000:.3f} ms per request\n")
    stream.write("\n=== Top 25 by cumulative time ===\n")
    stats.sort_stats("cumulative").print_stats(25)
    stream.write("\n=== Top 15 by own (total) time ===\n")
    stats.sort_stats("tottime").print_stats(15)
    save(folder, "cprofile.txt", stream.getvalue())


if __name__ == "__main__":
    main()
