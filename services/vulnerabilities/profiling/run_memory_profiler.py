"""Measure the memory used by the workload with memory_profiler.

Two views: the process memory sampled every 50 ms during the whole workload, and a
line-by-line report of ``workload.run`` (memory added by each phase of the workload).

    python profiling/run_memory_profiler.py           # writes profiling/before/memory_profiler.txt
    python profiling/run_memory_profiler.py after
"""

import io

from memory_profiler import LineProfiler, memory_usage, show_results

from _common import header, phase_dir, prepared_app, save, workload


def main():
    phase, folder = phase_dir()

    app, headers = prepared_app()
    samples, calls = memory_usage((workload.run, (app, headers)), interval=0.05, retval=True)
    stream = io.StringIO()
    stream.write(header(phase))
    stream.write(f"Workload: {calls} requests\n")
    stream.write(f"Memory at start: {samples[0]:.1f} MiB | peak: {max(samples):.1f} MiB | "
                 f"growth: {max(samples) - samples[0]:.1f} MiB | samples: {len(samples)}\n\n")

    app, headers = prepared_app()            # fresh database for the line-by-line view
    profiler = LineProfiler()
    profiler.add_function(workload.run)
    profiler.enable_by_count()
    try:
        workload.run(app, headers)
    finally:
        profiler.disable_by_count()
    show_results(profiler, stream=stream, precision=2)
    save(folder, "memory_profiler.txt", stream.getvalue())


if __name__ == "__main__":
    main()
