"""Secret-differential timing oracle.

A timing leak is reported for input x when
  (1) replaying x under the real secret S and an alternative secret S'
      gives the SAME observable output but a DIFFERENT executed-line cost
      (deterministic candidate selection), and
  (2) wall-clock timing of x under S vs S' differs significantly
      (Welch's t-test, two independent batches, both p < alpha/k, same sign).
"""
import gc
import importlib.util
import json
import math
import os
import random
import re
import string
import time

import numpy as np
from scipy import stats

from sidekick.encoding import decode
from sidekick.replay import trace
from sidekick.targets import module_name, module_path
ALPHA = 0.01
N_PER_CLASS = 2000
MAX_CANDIDATES = 6
RESOLUTIONS_NS = [1, 1_000, 10_000, 100_000, 1_000_000]


def secret_defaults(target):
    src = open(module_path(target)).read()
    out = {}
    for var, expr in re.findall(r'os\.environ\.get\("(\w+)",\s*(.+?)\)', src):
        out[var] = eval(expr, {})  # trusted benchmark source
    return out


def alt_secret(value, rng):
    """Same length and character classes, every class character changed."""
    res = []
    for c in value:
        for pool in (string.ascii_lowercase, string.ascii_uppercase, string.digits):
            if c in pool:
                res.append(rng.choice([p for p in pool if p != c]))
                break
        else:
            res.append(c)
    return "".join(res)


_counter = [0]


def instance(target, env):
    old = {k: os.environ.get(k) for k in env}
    os.environ.update(env)
    try:
        _counter[0] += 1
        spec = importlib.util.spec_from_file_location(
            f"{module_name(target)}__inst{_counter[0]}", module_path(target))
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
    finally:
        for k, v in old.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
    return mod


def safe_call(mod):
    def f(*args):
        try:
            mod.entry(*args)
        except Exception:  # noqa: BLE001
            pass
    return f


def measure(fa, fb, args, n, rng):
    order = [0] * n + [1] * n
    rng.shuffle(order)
    se = ([], [])
    for _ in range(200):
        fa(*args)
        fb(*args)
    gc.collect()
    gc.disable()
    try:
        for o in order:
            f = fa if o == 0 else fb
            s = time.perf_counter_ns()
            f(*args)
            e = time.perf_counter_ns()
            se[o].append((s, e))
    finally:
        gc.enable()
    return np.array(se[0], dtype=np.int64), np.array(se[1], dtype=np.int64)


def welch(a_se, b_se, res_ns=1):
    da = (a_se[:, 1] // res_ns - a_se[:, 0] // res_ns) * res_ns
    db = (b_se[:, 1] // res_ns - b_se[:, 0] // res_ns) * res_ns
    cut = np.percentile(np.concatenate([da, db]), 95)
    da, db = da[da <= cut], db[db <= cut]
    if da.std() == 0 and db.std() == 0:
        return 1.0 if da.mean() == db.mean() else 0.0, float(db.mean() - da.mean())
    t, p = stats.ttest_ind(da, db, equal_var=False)
    return float(p), float(db.mean() - da.mean())


def confirm(fa, fb, args, k, rng, n=N_PER_CLASS):
    batches = [measure(fa, fb, args, n, rng) for _ in range(2)]
    ps = [welch(a, b) for a, b in batches]
    ok = all(p < ALPHA / k for p, _ in ps) and (ps[0][1] > 0) == (ps[1][1] > 0)
    quant = {}
    a, b = batches[0]
    for r in RESOLUTIONS_NS:
        quant[str(r)] = welch(a, b, r)[0]
    return ok, ps, quant


def load_corpus(run_dir):
    meta = json.load(open(os.path.join(run_dir, "meta.json")))
    cdir = os.path.join(run_dir, "corpus")
    items = []
    for name in os.listdir(cdir):
        p = os.path.join(cdir, name)
        items.append((os.path.getmtime(p) - meta["t0"], name, open(p, "rb").read()))
    items.sort()
    return meta, items


def analyse(run_dir, do_timing=True, seed=0, expand=True, tag=""):
    t_start = time.time()
    meta, items = load_corpus(run_dir)
    target = meta["target"]
    rng = random.Random(seed)
    real_env = secret_defaults(target)
    real = instance(target, real_env)
    alts = [instance(target, {k: alt_secret(v, rng) for k, v in real_env.items()})
            for _ in range(2)]
    n = len(real.FIELDS)

    # coverage over time + one representative input per path signature
    covered, curve, reps = set(), [], {}
    for t, name, data in items:
        args = decode(data, n)
        out, arcs, cost, sig = trace(real, args)
        covered |= arcs
        curve.append((max(t, 0.0), len(covered)))
        reps.setdefault(sig, (t, name, args, out, cost))

    candidates = []

    def consider(t, name, args, out, cost, source):
        for ai, alt in enumerate(alts):
            out2, _, cost2, _ = trace(alt, args)
            if out2 == out and cost2 != cost:
                candidates.append({"t": max(t, 0.0), "input": name, "args": args,
                                   "alt": ai, "cost": cost, "cost_alt": cost2,
                                   "output": out, "source": source})
                return None
        return out2

    for t, name, args, out, cost in reps.values():
        out2 = consider(t, name, args, out, cost, "corpus")
        if expand and out2 is not None and out2 != out:
            # output depends on the secret (e.g. x matches it): probe near-misses
            for i, f in enumerate(args):
                for j in sorted({len(f) - 1, len(f) // 2, 1}):
                    if len(f) < 2 or j < 1:
                        continue
                    v = list(args)
                    v[i] = f[:j] + "\x01" * (len(f) - j)
                    o, _, c, _ = trace(real, v)
                    consider(t, name + f"~f{i}p{j}", v, o, c, "near-miss")

    # frontier: at each point in time, the strongest candidate available so far
    candidates.sort(key=lambda c: (c["t"], -abs(c["cost"] - c["cost_alt"])))
    frontier, best = [], 0
    for c in candidates:
        d = abs(c["cost"] - c["cost_alt"])
        if d > best:
            frontier.append(c)
            best = d
    tested = frontier if len(frontier) <= MAX_CANDIDATES else (
        frontier[:MAX_CANDIDATES // 2] + frontier[-(MAX_CANDIDATES // 2):])
    t_replay = time.time() - t_start
    confirmed = []
    if do_timing:
        k = max(1, len(tested))
        fr = safe_call(real)
        for c in tested:
            ok, ps, quant = confirm(fr, safe_call(alts[c["alt"]]), c["args"], k, rng)
            c.update({"confirmed": ok, "p": [p for p, _ in ps],
                      "delta_ns": [d for _, d in ps], "p_by_resolution": quant})
            if ok:
                confirmed.append(c)
    result = {
        "target": target, "mode": meta["mode"], "seed": meta["seed"],
        "budget": meta["budget"], "corpus_size": len(items),
        "final_arcs": len(covered), "curve": curve,
        "n_candidates": len(candidates), "tested": tested,
        "leak": bool(confirmed),
        "t_detect": min((c["t"] for c in confirmed), default=None),
        "symbolic_rounds": meta["symbolic_rounds"],
        "oracle_replay_s": t_replay, "oracle_total_s": time.time() - t_start,
        "full_budget": meta.get("full_budget"),
    }
    with open(os.path.join(run_dir, f"analysis{tag}.json"), "w") as f:
        json.dump(result, f, indent=1, default=str)
    return result


def aa_test(target, args, trials, seed=0):
    """Calibration: two instances with the SAME secret; count false rejections."""
    rng = random.Random(seed)
    env = secret_defaults(target)
    rej = 0
    ps = []
    for _ in range(trials):
        a, b = instance(target, env), instance(target, env)
        bat = [measure(safe_call(a), safe_call(b), args, N_PER_CLASS, rng) for _ in range(2)]
        pp = [welch(x, y) for x, y in bat]
        ps.append([p for p, _ in pp])
        if all(p < ALPHA for p, _ in pp) and (pp[0][1] > 0) == (pp[1][1] > 0):
            rej += 1
    return rej, ps
