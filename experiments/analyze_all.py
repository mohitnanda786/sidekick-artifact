"""Run the timing oracle on every campaign (sequentially, nothing else running),
then aggregate into results/summary.json, LaTeX tables and the coverage figure."""
import glob
import json
import os
import random
import statistics as st
import sys

import numpy as np
from scipy import stats

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from sidekick.oracle import aa_test, analyse, instance, measure, safe_call, secret_defaults, alt_secret, welch, RESOLUTIONS_NS  # noqa

RUNS = os.environ.get("SK_RUNS_DIR", os.path.join(ROOT, "results", "runs"))
OUT = os.environ.get("SK_OUT_DIR", os.path.join(ROOT, "results"))


def a12(x, y):
    """Vargha-Delaney A12: P(X > Y) + 0.5 P(X = Y)."""
    gt = sum(1 for a in x for b in y if a > b)
    eq = sum(1 for a in x for b in y if a == b)
    return (gt + 0.5 * eq) / (len(x) * len(y))


def arcs_at(curve, t):
    v = 0
    for tt, n in curve:
        if tt <= t:
            v = n
        else:
            break
    return v


def main(redo=False, expand=True, tag=""):
    results = {}
    for d in sorted(glob.glob(os.path.join(RUNS, "*", "*"))):
        target, run = d.split(os.sep)[-2:]
        f = os.path.join(d, f"analysis{tag}.json")
        if redo or not os.path.exists(f):
            r = analyse(d, seed=sum(map(ord, target + run)), expand=expand, tag=tag)
            print("analysed", target, run, r["leak"], r["t_detect"], flush=True)
        else:
            r = json.load(open(f))
        results.setdefault(target, {}).setdefault(r["mode"], []).append(r)

    summary = {}
    for target, modes in results.items():
        row = {}
        for mode, rs in modes.items():
            rs.sort(key=lambda r: r["seed"])
            det = [r for r in rs if r["leak"]]
            row[mode] = {
                "runs": len(rs),
                "detected": len(det),
                "t_detect": [r["t_detect"] for r in det],
                "t_detect_median": st.median([r["t_detect"] for r in det]) if det else None,
                "final_arcs": [r["final_arcs"] for r in rs],
                "arcs_median": st.median([r["final_arcs"] for r in rs]),
                "sym_rounds": [len(r["symbolic_rounds"]) for r in rs],
                "candidates": [r["n_candidates"] for r in rs],
            }
        if "fuzz" in row and "sidekick" in row:
            x, y = row["sidekick"]["final_arcs"], row["fuzz"]["final_arcs"]
            p = 1.0 if x == y or (len(set(x + y)) == 1) else stats.mannwhitneyu(x, y, alternative="two-sided").pvalue
            row["mwu_p"] = float(p)
            row["a12"] = a12(x, y)
        summary[target] = row

    # timer-resolution sensitivity: best confirmed candidate per vulnerable target
    res = {}
    for target, modes in results.items():
        best = None
        for r in modes.get("sidekick", []) + modes.get("fuzz", []):
            for c in r["tested"]:
                if c.get("confirmed") and (best is None or abs(c["cost"] - c["cost_alt"]) > abs(best["cost"] - best["cost_alt"])):
                    best = c
        if best:
            res[target] = {"delta_ns": best["delta_ns"], "p_by_resolution": best["p_by_resolution"],
                           "args": best["args"], "cost": best["cost"], "cost_alt": best["cost_alt"]}
    summary["_resolution"] = res

    # coverage curves summed over vulnerable targets, per seed
    budget = max((r["budget"] for m in results.values() for rs in m.values() for r in rs), default=60)
    grid = list(range(0, budget + 1))
    curves = {}
    for mode in ("fuzz", "sidekick", "symbolic"):
        per_seed = {}
        for target, modes in results.items():
            if not target.startswith("v"):
                continue
            for r in modes.get(mode, []):
                per_seed.setdefault(r["seed"], np.zeros(len(grid)))
                per_seed[r["seed"]] += np.array([arcs_at(r["curve"], t) for t in grid])
        curves[mode] = {str(s): v.tolist() for s, v in per_seed.items()}
    summary["_curves"] = {"grid": grid, "curves": curves}

    json.dump(summary, open(os.path.join(OUT, f"summary{tag}.json"), "w"), indent=1, default=str)
    return summary


def calibration():
    """A/A test (identical secrets) and a direct test of V12 (built-in ==)."""
    out = {}
    for name, target, args, trials, seed in [("aa_v01", "v01_apikey_loop", ["sk_7Qm2Xc9Lp4R\x01"], 50, 7),
                                             ("aa_v03", "v03_user_enum", ["m.chen", "x"], 20, 8),
                                             ("aa_v05", "v05_action_gate", ["rotate-keys", "adm-91c3e7f\x01"], 30, 9)]:
        rej, ps = aa_test(target, args, trials, seed=seed)
        single = sum(p < 0.01 for pair in ps for p in pair)
        out[name] = {"trials": trials, "false_rejections_two_batch_rule": rej,
                     "single_batch_rejections": single, "single_batches": 2 * trials, "p": ps}
    # V12: near-miss input (63 of 64 chars right) under real vs alternative secret
    rng = random.Random(9)
    env = secret_defaults("v12_builtin_eq")
    real = instance("v12_builtin_eq", env)
    alt = instance("v12_builtin_eq", {k: alt_secret(v, rng) for k, v in env.items()})
    sec = env["V12_SECRET"]
    near = [sec[:-1] + ("0" if sec[-1] != "0" else "1")]
    tests = []
    for _ in range(5):
        a, b = measure(safe_call(real), safe_call(alt), near, 20000, rng)
        tests.append(welch(a, b))
    out["v12_direct"] = {"n_per_class": 20000, "p_delta": tests}
    json.dump(out, open(os.path.join(OUT, "calibration.json"), "w"), indent=1)
    return out


if __name__ == "__main__":
    if "--calibration" in sys.argv:
        print(json.dumps(calibration(), indent=1)[:3000])
    elif "--noexp" in sys.argv:
        main(redo="--redo" in sys.argv, expand=False, tag="_noexp")
    else:
        main(redo="--redo" in sys.argv)
