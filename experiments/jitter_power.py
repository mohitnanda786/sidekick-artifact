"""How many requests would a remote attacker need? (replaces the timer-resolution simulation)

For each vulnerable handler, take the strongest confirmed candidate from the SideKick campaigns,
measure it in-process (real vs. alternative secret, 5,000 calls per class, interleaved), then add
noise drawn from the real Azure measurement of the constant-time control S01 (cross-region round
trip minus its median). For sample sizes n per class, estimate power (share of 200 bootstrap
trials with p < 0.01, two-sided Mann-Whitney U) with and without that noise, and report the
smallest n with >= 80% power. Run on an idle machine.
"""
import csv
import glob
import json
import os
import random
import sys

import numpy as np
from scipy import stats

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from sidekick.oracle import instance, measure, safe_call, secret_defaults, alt_secret  # noqa: E402

RUNS = os.environ.get("SK_RUNS_DIR", os.path.join(ROOT, "results", "runs"))
AZURE = os.path.join(ROOT, "results-azure", "raw.csv")
OUT = os.environ.get("SK_OUT", os.path.join(ROOT, "results", "jitter_power.json"))
NS = [30, 100, 300, 1000, 3000, 10000, 30000, 100000]
TRIALS = 200


def azure_noise():
    rows = [r for r in csv.DictReader(open(AZURE)) if r["target"] == "s01_apikey_ct"]
    x = np.array([int(r["latency_ns"]) for r in rows], dtype=np.float64)
    return x - np.median(x)


def strongest_candidate(target):
    best = None
    for f in glob.glob(os.path.join(RUNS, target, "*", "analysis.json")):
        for c in json.load(open(f))["tested"]:
            if c.get("confirmed") and (best is None or abs(c["cost"] - c["cost_alt"]) > abs(best["cost"] - best["cost_alt"])):
                best = c
    return best


def n80(a, b, noise, rng):
    for n in NS:
        hits = 0
        for _ in range(TRIALS):
            x = rng.choice(a, n) + (rng.choice(noise, n) if noise is not None else 0)
            y = rng.choice(b, n) + (rng.choice(noise, n) if noise is not None else 0)
            hits += stats.mannwhitneyu(x, y).pvalue < 0.01
        if hits >= 0.8 * TRIALS:
            return n
    return None  # more than the largest n


def main():
    noise = azure_noise()
    rng = np.random.default_rng(11)
    prng = random.Random(12)
    res = {"noise_source": "Azure S01, Australia Southeast -> Australia East",
           "noise_iqr_us": float(np.subtract(*np.percentile(noise, [75, 25])) / 1e3), "handlers": {}}
    for target in sorted(d for d in os.listdir(RUNS) if d.startswith("v")):
        c = strongest_candidate(target)
        if c is None:
            continue
        env = secret_defaults(target)
        real = instance(target, env)
        alts = [instance(target, {k: alt_secret(v, prng) for k, v in env.items()}) for _ in range(2)]
        # same alternative-secret construction and order as the oracle (seeded differently, so re-check cost)
        from sidekick.replay import trace
        out, _, cost, _ = trace(real, c["args"])
        alt = next((m for m in alts if trace(m, c["args"])[0] == out and trace(m, c["args"])[2] != cost), None)
        if alt is None:
            continue
        a_se, b_se = measure(safe_call(real), safe_call(alt), c["args"], 5000, prng)
        a = (a_se[:, 1] - a_se[:, 0]).astype(np.float64)
        b = (b_se[:, 1] - b_se[:, 0]).astype(np.float64)
        res["handlers"][target] = {
            "delta_median_ns": float(np.median(a) - np.median(b)),
            "n80_in_process": n80(a, b, None, rng),
            "n80_with_azure_noise": n80(a, b, noise, rng),
        }
        print(target, res["handlers"][target], flush=True)
    json.dump(res, open(OUT, "w"), indent=1)


if __name__ == "__main__":
    main()
