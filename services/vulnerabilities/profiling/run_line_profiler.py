"""Run the workload under line_profiler for the functions listed in ``workload.LINE_TARGETS``.

    python profiling/run_line_profiler.py           # writes profiling/before/line_profiler.txt
    python profiling/run_line_profiler.py after
"""

import io
import time

from line_profiler import LineProfiler

from _common import header, phase_dir, prepared_app, resolve, save, workload


def main():
    phase, folder = phase_dir()
    app, headers = prepared_app()
    profiler = LineProfiler()
    for target in workload.LINE_TARGETS:
        profiler.add_function(resolve(target))
    start = time.perf_counter()
    profiler.enable_by_count()
    calls = workload.run(app, headers)
    profiler.disable_by_count()
    elapsed = time.perf_counter() - start

    stream = io.StringIO()
    stream.write(header(phase, f" | {calls} requests in {elapsed:.3f} s (with line tracing)"))
    profiler.print_stats(stream=stream, output_unit=1e-3, stripzeros=True)
    save(folder, "line_profiler.txt", stream.getvalue())


if __name__ == "__main__":
    main()
