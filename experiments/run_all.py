"""Run every (target, mode, seed) fuzzing campaign, two at a time."""
import itertools
import json
import os
import sys
from concurrent.futures import ProcessPoolExecutor

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from sidekick.orchestrator import run  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BENCH = sorted(f[:-3] for f in os.listdir(os.path.join(ROOT, "bench"))
               if f[0] in "vs" and f[1].isdigit())
MODES = ["fuzz", "sidekick"]
SEEDS = [1, 2, 3, 4, 5]
BUDGET = 60


def one(job):
    target, mode, seed = job
    out = os.path.join(ROOT, "results", "runs", target, f"{mode}-s{seed}")
    if os.path.exists(os.path.join(out, "meta.json")):
        return job, "skip"
    os.makedirs(out, exist_ok=True)
    run(target, mode, BUDGET, out, seed)
    return job, "done"


if __name__ == "__main__":
    jobs = list(itertools.product(BENCH, MODES, SEEDS))
    with ProcessPoolExecutor(max_workers=2) as ex:
        for i, (job, st) in enumerate(ex.map(one, jobs), 1):
            print(i, len(jobs), job, st, flush=True)
