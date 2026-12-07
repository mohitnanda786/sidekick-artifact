"""Run the v2 oracle (and optionally v1) on every campaign under a runs directory.
Sequential; keep the machine otherwise idle.
Usage: python3 experiments/analyze_v2.py RUNS_DIR [--v1] [--modes fuzz,symbolic,sidekick]
"""
import glob
import json
import os
import sys
import traceback

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from sidekick.oracle import analyse  # noqa: E402
from sidekick.oracle2 import analyse2  # noqa: E402


def main():
    runs = sys.argv[1]
    do_v1 = "--v1" in sys.argv
    modes = None
    if "--modes" in sys.argv:
        modes = set(sys.argv[sys.argv.index("--modes") + 1].split(","))
    for d in sorted(glob.glob(os.path.join(runs, "*", "*"))):
        if not os.path.exists(os.path.join(d, "meta.json")):
            continue
        target, run = d.split(os.sep)[-2:]
        if modes and run.split("-s")[0] not in modes:
            continue
        seed = sum(map(ord, target + run))
        try:
            tag = os.environ.get("SK_V2_TAG", "_v21")
            if not os.path.exists(os.path.join(d, f"analysis{tag}.json")):
                r = analyse2(d, seed=seed)
                print("v2", target, run, r["n_candidates"], r["leak"], flush=True)
            if do_v1 and not os.path.exists(os.path.join(d, "analysis.json")):
                r = analyse(d, seed=seed)
                print("v1", target, run, r["n_candidates"], r["leak"], flush=True)
        except Exception:  # noqa: BLE001
            print("ERROR", target, run, flush=True)
            traceback.print_exc()


if __name__ == "__main__":
    main()
