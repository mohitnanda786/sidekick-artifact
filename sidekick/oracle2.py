"""SideKick v2 oracle: comparison cost model, input-derived secrets, swapped-instance timing.

Stage 1 (replay, separate process: `python -m sidekick.oracle2 replay RUN_DIR SEED`):
  comparisons in the harness and its TRACE_PACKAGES are rewritten (sidekick.costmodel),
  so cost = executed lines + modelled cost of built-in ==/!=/in on str/bytes.
  Alternative secrets: 2 random same-shape secrets (as in v1) plus secrets derived from
  each input (each string field as the secret, and a near miss of it). A candidate is an
  (input, alternative secret) with the same output as the real secret but a different cost.
Stage 2 (timing, this process, UNMODIFIED code): N_BATCHES (4) batches of interleaved
  measurements of the real-secret vs the alternative-secret instance, alternating which instance
  is created first; every fresh instance is warmed up once. Confirmed if all batches give
  p < alpha/(k * attempts) with one sign. Secret length is public: derived secrets keep the
  real secret's length. Each candidate records line cost and modelled comparison cost separately
  ("type": comparison or path). See PREREGISTRATION.md.
"""
import json
import os
import random
import subprocess
import sys
import time

from sidekick.encoding import decode
from sidekick.oracle import (ALPHA, MAX_CANDIDATES, N_PER_CLASS, alt_secret, instance,
                             load_corpus, measure, safe_call, secret_defaults, welch)
from sidekick.targets import ROOT, module_name, module_path, trace_packages


def _site_aligned(a, b):
    """v2.2 (exploratory, not pre-registered): 'comparison' only if the SAME comparison site, at the
    same occurrence index, is executed under both secrets and does different modelled work."""
    from collections import defaultdict
    def index(seq):
        seen, out = defaultdict(int), {}
        for site, c in seq:
            out[(site, seen[site])] = c
            seen[site] += 1
        return out
    ia, ib = index([(x[0], x[1]) for x in a]), index([(x[0], x[1]) for x in b])
    return "comparison" if any(ia[k] != ib[k] for k in ia.keys() & ib.keys()) else "path"


def _tainted_sites(a, b):
    """Taint baseline: comparison sites (same site, same occurrence, both runs) whose operand values
    differ between the two secrets on the same public input, i.e. a secret-dependent operand."""
    from collections import defaultdict
    def index(seq):
        seen, out = defaultdict(int), {}
        for site, _, fa, fb in seq:
            out[(site, seen[site])] = (fa, fb)
            seen[site] += 1
        return out
    ia, ib = index(a), index(b)
    return {k[0] for k in ia.keys() & ib.keys() if ia[k] != ib[k]}


def _env_ok(s):
    """Derived secrets are passed through the environment: skip values it cannot hold."""
    if "\x00" in s:
        return False
    try:
        os.fsencode(s)
        return True
    except (UnicodeError, ValueError):
        return False


NO_COST = os.environ.get("SK_V2_NO_COST") == "1"        # ablation: no modelled comparison cost
NO_DERIVED = os.environ.get("SK_V2_NO_DERIVED") == "1"  # ablation: random alternative secrets only
NO_I2S = os.environ.get("SK_V2_NO_I2S") == "1"          # ablation: no input-to-state variants


def _warm(mod):
    try:
        mod.entry(*([""] * len(mod.FIELDS)))
    except Exception:  # noqa: BLE001
        pass


REPS_PER_PATH = 4
N_BATCHES = 4


def near_miss(v):
    if not v:
        return None
    last = v[-1]
    return v[:-1] + ("b" if last == "a" else "a")


# ---------------------------------------------------------------- stage 1: replay (rewritten code)
def _replay(run_dir, seed, expand=True):
    from sidekick import costmodel
    from sidekick.replay import trace
    meta, items = load_corpus(run_dir)
    target = meta["target"]
    costmodel.install(trace_packages(target))
    rng = random.Random(seed)
    real_env = secret_defaults(target)
    cache, counter = {}, [0]

    def inst(env):
        key = tuple(sorted(env.items()))
        if key not in cache:
            import importlib.util
            old = {k: os.environ.get(k) for k in env}
            os.environ.update(env)
            try:
                counter[0] += 1
                spec = importlib.util.spec_from_loader(f"{module_name(target)}__inst{counter[0]}", loader=None)
                mod = importlib.util.module_from_spec(spec)
                mod.__file__ = module_path(target)
                costmodel.exec_rewritten(mod, module_path(target))
                _warm(mod)   # first-call setup work must not count as a secret-dependent cost
            finally:
                for k, v in old.items():
                    if v is None:
                        os.environ.pop(k, None)
                    else:
                        os.environ[k] = v
            cache[key] = mod
        return cache[key]

    def bucket(n):
        for b in (0, 1, 2, 3, 4, 8, 16, 32, 128, 1024):
            if n <= b:
                return b
        return 4096

    last = {}

    def run(mod, args):
        e0 = costmodel.EXTRA[0]
        costmodel.SITES.clear()
        out, arcs, cost, sig = trace(mod, args)
        last["sites"] = list(costmodel.SITES)
        extra = 0 if NO_COST else costmodel.EXTRA[0] - e0
        last["line"], last["cmp"] = cost, extra
        # inputs on the same line path can differ in modelled comparison cost: keep them apart
        return out, arcs, cost + extra, (sig, bucket(extra))

    real = inst(real_env)
    rand_envs = [{k: alt_secret(v, rng) if isinstance(v, str) else v for k, v in real_env.items()}
                 for _ in range(2)]
    n = len(real.FIELDS)
    covered, curve, reps = set(), [], {}
    for t, name, data in items:
        args = decode(data, n)
        out, arcs, cost, sig = run(real, args)
        covered |= arcs
        curve.append((max(t, 0.0), len(covered)))
        group = reps.setdefault(sig, [])
        if len(group) < REPS_PER_PATH:   # several inputs per path: derived secrets need varied inputs
            group.append((t, name, args, out, cost))

    def derived_envs(args):
        envs = []
        for var, val in real_env.items():
            if not isinstance(val, str):
                continue
            for f in args:
                if isinstance(f, str) and f and f != val:
                    # secret length is public: derived secrets keep the real secret's length
                    g = (f + "\x01" * len(val))[:len(val)]
                    for s in (g, near_miss(g)):
                        if s and s != val and _env_ok(s):
                            envs.append(dict(real_env, **{var: s}))
        return envs

    candidates, n_alt_tried = [], 0
    taint = {}   # site -> first input name where a secret-dependent operand was seen

    def consider(t, name, args, out, cost, source):
        nonlocal n_alt_tried
        outs = []
        run(real, args)
        line_r, cmp_r, sites_r = last["line"], last["cmp"], last["sites"]
        groups = [("random", rand_envs)] + ([] if NO_DERIVED else [("derived", derived_envs(args))])
        for kind, envs in groups:
            for env in envs:
                n_alt_tried += 1
                out2, _, cost2, _ = run(inst(env), args)
                outs.append(out2)
                for st in _tainted_sites(sites_r, last["sites"]):
                    taint.setdefault(st, name)
                if out2 == out and cost2 != cost:
                    candidates.append({"t": max(t, 0.0), "input": name, "args": args,
                                       "alt_env": env, "alt_kind": kind, "cost": cost,
                                       "cost_alt": cost2, "output": out, "source": source,
                                       "line_cost": line_r, "line_cost_alt": last["line"],
                                       "cmp_cost": cmp_r, "cmp_cost_alt": last["cmp"],
                                       "type": "comparison" if cmp_r != last["cmp"] else "path",
                                       "type_v22": _site_aligned(sites_r, last["sites"])})
                    return outs
        return outs

    def i2s_variants(args):
        """Input-to-state: where a compared operand equals an input field (or its utf-8/latin-1
        bytes), replace that field by a near miss of the other operand."""
        found = []
        for env in [real_env] + rand_envs:
            costmodel.LOG.clear()
            run(inst(env), args)
            for a, b in list(costmodel.LOG):
                for x, y in ((a, b), (b, a)):
                    for i, f in enumerate(args):
                        if not isinstance(f, str):
                            continue
                        enc = None
                        if x == f and isinstance(y, str):
                            enc = y
                        elif isinstance(x, bytes) and isinstance(y, bytes):
                            for codec in ("utf-8", "latin-1"):
                                try:
                                    if x == f.encode(codec):
                                        enc = y.decode(codec)
                                        break
                                except (UnicodeError, ValueError):
                                    pass
                        if enc:
                            nm = near_miss(enc)
                            if nm is not None and nm != f:
                                v = list(args)
                                v[i] = nm
                                found.append((i, v))
        seen, uniq = set(), []
        for i, v in found:
            k = tuple(v)
            if k not in seen:
                seen.add(k)
                uniq.append((i, v))
        return uniq[:16]

    rep_list = [r for g in reps.values() for r in g]
    for t, name, args, out, cost in ([] if NO_I2S else rep_list):
        for i, v in i2s_variants(args):
            o, _, c, _ = run(real, v)
            consider(t, name + f"~i2s{i}", v, o, c, "input-to-state")
    for t, name, args, out, cost in rep_list:
        outs = consider(t, name, args, out, cost, "corpus")
        if expand and any(o != out for o in outs):
            for i, f in enumerate(args):
                if not isinstance(f, str) or len(f) < 2:
                    continue
                for j in sorted({len(f) - 1, len(f) // 2, 1}):
                    v = list(args)
                    v[i] = f[:j] + "\x01" * (len(f) - j)
                    o, _, c, _ = run(real, v)
                    consider(t, name + f"~f{i}p{j}", v, o, c, "near-miss")

    candidates.sort(key=lambda c: (c["t"], -abs(c["cost"] - c["cost_alt"])))
    frontier, best = [], 0
    for c in candidates:
        d = abs(c["cost"] - c["cost_alt"])
        if d > best:
            frontier.append(c)
            best = d
    tested = frontier if len(frontier) <= MAX_CANDIDATES else (
        frontier[:MAX_CANDIDATES // 2] + frontier[-(MAX_CANDIDATES // 2):])
    return {"meta": meta, "curve": curve, "final_arcs": len(covered), "corpus_size": len(items),
            "n_candidates": len(candidates), "n_derived_candidates": sum(c["alt_kind"] == "derived" for c in candidates),
            "n_alt_tried": n_alt_tried, "tested": tested, "taint_sites": taint}


# ---------------------------------------------------------------- stage 2: timing (unmodified code)
def confirm_swapped(target, real_env, alt_env, args, k, rng, schedule=(N_PER_CLASS, 10 * N_PER_CLASS)):
    """N_BATCHES batches, alternating the instance-creation order; all must be significant with one sign. For fast calls (< 50 us) an inconclusive
    result is retried once with 10x the samples; alpha is split over the attempts."""
    attempts = []
    # slow handlers (>= 0.5 ms per call) need far fewer samples for ms-scale effects
    probe = instance(target, real_env)
    f = safe_call(probe)
    t = time.perf_counter_ns()
    for _ in range(10):
        f(*args)
    if (time.perf_counter_ns() - t) / 10 >= 500_000:
        schedule = (400,)
    for n in schedule:
        res = []
        for order in [b % 2 for b in range(N_BATCHES)]:
            if order == 0:
                a, b = instance(target, real_env), instance(target, alt_env)
            else:
                b, a = instance(target, alt_env), instance(target, real_env)
            _warm(a)
            _warm(b)
            sa, sb = measure(safe_call(a), safe_call(b), args, n, rng)
            res.append(welch(sa, sb))
            call_ns = float((sa[:, 1] - sa[:, 0]).mean())
        ok = all(p < ALPHA / (k * len(schedule)) for p, _ in res) and len({d > 0 for _, d in res}) == 1
        attempts.append({"n": n, "p": [p for p, _ in res], "delta_ns": [d for _, d in res], "call_ns": call_ns})
        if ok or call_ns > 50_000:
            break
    return ok, attempts


def analyse2(run_dir, seed=0, do_timing=True, tag=None):
    tag = tag or os.environ.get("SK_V2_TAG", "_v21")
    t0 = time.time()
    tmp = os.path.join(run_dir, f"replay{tag}.json")
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
    subprocess.run([sys.executable, "-m", "sidekick.oracle2", "replay", run_dir, str(seed), tmp],
                   cwd=ROOT, env=env, check=True)
    rp = json.load(open(tmp))
    meta = rp["meta"]
    target = meta["target"]
    real_env = secret_defaults(target)
    rng = random.Random(seed)
    t_replay = time.time() - t0
    confirmed = []
    if do_timing:
        k = max(1, len(rp["tested"]))
        for c in rp["tested"]:
            ok, att = confirm_swapped(target, real_env, c["alt_env"], c["args"], k, rng)
            c.update({"confirmed": ok, "attempts": att, "p": att[-1]["p"], "delta_ns": att[-1]["delta_ns"], "n_used": att[-1]["n"]})
            if ok:
                confirmed.append(c)
    result = {
        "target": target, "mode": meta["mode"], "seed": meta["seed"], "budget": meta["budget"],
        "corpus_size": rp["corpus_size"], "final_arcs": rp["final_arcs"], "curve": rp["curve"],
        "n_candidates": rp["n_candidates"], "n_derived_candidates": rp["n_derived_candidates"],
        "tested": rp["tested"], "leak": bool(confirmed),
        "t_detect": min((c["t"] for c in confirmed), default=None),
        "oracle_replay_s": t_replay, "oracle_total_s": time.time() - t0,
        "full_budget": meta.get("full_budget"), "oracle": "v2",
    }
    with open(os.path.join(run_dir, f"analysis{tag}.json"), "w") as f:
        json.dump(result, f, indent=1, default=str)
    return result


if __name__ == "__main__":
    if sys.argv[1] == "replay":
        out = _replay(sys.argv[2], int(sys.argv[3]))
        json.dump(out, open(sys.argv[4], "w"), default=str)
    elif sys.argv[1] == "analyse":
        print(json.dumps({k: v for k, v in analyse2(sys.argv[2]).items() if k not in ("curve", "tested")}))
