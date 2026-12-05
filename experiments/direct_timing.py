"""Attacker-view timing test for comparisons SideKick's line-cost filter cannot see (built-in ==).

For each target, one handler instance with the real secret is called with two inputs of equal
length that receive the same response: a near-miss (only the last character wrong) and a
far-miss (no character right). 20,000 calls per class, interleaved in random order, five
independent replicates. A target counts as leaking only if all five replicates give
p < 0.01 (Welch's t-test after cropping above the pooled 95th percentile) with the same sign.
Positive control: V01 (pure-Python loop). Negative control: S01 (hmac.compare_digest).
"""
import importlib
import json
import os
import random
import sys
import warnings

warnings.filterwarnings("ignore")
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from sidekick.oracle import welch  # noqa: E402
from sidekick.targets import module_name  # noqa: E402

N = int(os.environ.get("SK_DIRECT_N", "20000"))
REPS = 5


def near_far(secret, fill="x"):
    last = "y" if secret[-1] != "y" else "z"
    far = "".join(fill if c != fill else "w" for c in secret)
    return secret[:-1] + last, far


def cases():
    out = {}
    for t in ["v01_apikey_loop", "s01_apikey_ct", "v12_builtin_eq", "rc_authlib_oauth1_verifier",
              "rc_gh_medwig_authorizer", "rc_gh_rswift_authoriser"]:
        mod = importlib.import_module(module_name(t))
        secret = mod.API_KEY if hasattr(mod, "API_KEY") else getattr(mod, "SECRET")
        near, far = near_far(secret)
        out[t] = (mod, [near], [far], secret)
    return out


def main():
    rng = random.Random(4242)
    res = {}
    for t, (mod, near, far, secret) in cases().items():
        out_n, out_f = mod.entry(*near), mod.entry(*far)
        assert out_n == out_f, (t, out_n, out_f)
        reps = []
        for _ in range(REPS):
            a, b = measure_pair(mod, near, far, rng)
            p, d = welch(a, b)
            reps.append({"p": p, "delta_ns": d})
        signs = {r["delta_ns"] > 0 for r in reps}
        leak = all(r["p"] < 0.01 for r in reps) and len(signs) == 1
        res[t] = {"secret_len": len(secret), "near": near, "far": far, "replicates": reps, "leak": leak}
        print(t, "leak" if leak else "no leak", [f"{r['p']:.1e}/{r['delta_ns']:+.1f}ns" for r in reps], flush=True)
    json.dump(res, open(os.environ.get("SK_DIRECT_OUT", os.path.join(ROOT, "results", "direct_timing.json")), "w"), indent=1)


def measure_pair(mod, near, far, rng):
    """Interleaved timing of mod.entry(*far) [class 0] and mod.entry(*near) [class 1]."""
    import gc
    import time
    import numpy as np
    order = [0] * N + [1] * N
    rng.shuffle(order)
    inputs = (far, near)
    se = ([], [])
    for _ in range(500):
        mod.entry(*far)
        mod.entry(*near)
    gc.collect()
    gc.disable()
    try:
        for o in order:
            args = inputs[o]
            s = time.perf_counter_ns()
            mod.entry(*args)
            e = time.perf_counter_ns()
            se[o].append((s, e))
    finally:
        gc.enable()
    return np.array(se[0], dtype=np.int64), np.array(se[1], dtype=np.int64)


if __name__ == "__main__":
    main()
