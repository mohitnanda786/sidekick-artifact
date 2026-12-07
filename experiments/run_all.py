"""Run every (target, mode, seed) fuzzing campaign, two at a time."""
import itertools
import json
import os
import sys
from concurrent.futures import ProcessPoolExecutor

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from sidekick.orchestrator import run  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if os.environ.get("SK_SUITE") == "real":
    BENCH = sorted(f[:-3] for f in os.listdir(os.path.join(ROOT, "realtargets")) if f.startswith("rc_"))
elif os.environ.get("SK_SUITE") == "controls":
    BENCH = sorted(f[:-3] for f in os.listdir(os.path.join(ROOT, "realtargets"))
                   if f.startswith("ctl_") and f != "ctl_build.py")
else:
    BENCH = sorted(f[:-3] for f in os.listdir(os.path.join(ROOT, "bench"))
                   if f[0] in "vs" and f[1].isdigit())
if os.environ.get("SK_TARGETS"):
    BENCH = [b for b in BENCH if b in os.environ["SK_TARGETS"].split(",")]
MODES = os.environ.get("SK_MODES", "fuzz,sidekick").split(",")
SEEDS = list(range(1, int(os.environ.get("SK_SEEDS", "5")) + 1))
BUDGET = int(os.environ.get("SK_BUDGET", "60"))
WORKERS = int(os.environ.get("SK_WORKERS", "2"))
RUNS_DIR = os.environ.get("SK_RUNS_DIR", os.path.join(ROOT, "results", "runs"))


def one(job):
    target, mode, seed = job
    out = os.path.join(RUNS_DIR, target, f"{mode}-s{seed}")
    if os.path.exists(os.path.join(out, "meta.json")):
        return job, "skip"
    if os.path.exists(out):  # interrupted earlier (e.g. PC slept): start this run again
        import shutil
        shutil.rmtree(out)
    os.makedirs(out, exist_ok=True)
    run(target, mode, BUDGET, out, seed)
    return job, "done"


if __name__ == "__main__":
    jobs = list(itertools.product(BENCH, MODES, SEEDS))
    with ProcessPoolExecutor(max_workers=WORKERS) as ex:
        for i, (job, st) in enumerate(ex.map(one, jobs), 1):
            print(i, len(jobs), job, st, flush=True)
