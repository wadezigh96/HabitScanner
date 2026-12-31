"""Benchmark package; re-export seed benchmark run() so
`import benchmark; benchmark.run()` (phase-1 test) and
`from benchmark.<chain>_benchmark import run` coexist."""
from .benchmark import run  # noqa: F401
