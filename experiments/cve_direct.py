"""Attacker-view timing test for a CVE harness (run with the venv of the version under test):
one handler instance with the real secret, DIRECT['near'] vs DIRECT['far'] (same response),
20,000 calls per class in random order, five replicates; leak = all five p < 0.01, same sign."""
import importlib
import json
import os
import random
import sys
import warnings

warnings.filterwarnings("ignore")
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from experiments.direct_timing import measure_pair  # noqa: E402
from sidekick.oracle import welch  # noqa: E402
from sidekick.targets import module_name  # noqa: E402

target, out = sys.argv[1], sys.argv[2]
n = int(os.environ.get("SK_DIRECT_N", "20000"))
import experiments.direct_timing as dt  # noqa: E402
dt.N = n
mod = importlib.import_module(module_name(target))
near, far = mod.DIRECT["near"], mod.DIRECT["far"]
assert mod.entry(*near) == mod.entry(*far), "near and far must get the same response"
rng = random.Random(4242)
reps = []
for _ in range(5):
    a, b = measure_pair(mod, near, far, rng)
    p, d = welch(a, b)
    reps.append({"p": p, "delta_ns": d})
signs = {r["delta_ns"] > 0 for r in reps}
res = {"target": target, "n_per_class": n, "replicates": reps,
       "leak": all(r["p"] < 0.01 for r in reps) and len(signs) == 1}
json.dump(res, open(out, "w"), indent=1)
print(target, "leak" if res["leak"] else "no leak", [f"{r['p']:.1e}/{r['delta_ns']:+.0f}ns" for r in reps])
