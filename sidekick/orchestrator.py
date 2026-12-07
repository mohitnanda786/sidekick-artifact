"""Run one campaign in one of five configurations.

fuzz      Atheris (libFuzzer) alone for the whole budget.
dict      Atheris with an auto-dictionary of literals from the target (secret defaults excluded).
symbolic  CrossHair `cover` alone, with doubling time limits.
portfolio Atheris for the first half of the budget, then CrossHair for the second half.
sidekick  Atheris plus a stagnation detector: when coverage stalls, Atheris is paused
          with SIGSTOP and a CrossHair round runs; its inputs are added to the corpus.

Atheris runs with -timeout set above the longest SIGSTOP pause and is restarted if it
exits early. meta.json records `atheris_early_exits` and `full_budget`. CrossHair-based
configurations stop starting new rounds when less than 3 s remain.
"""
import argparse
import hashlib
import json
import os
import signal
import subprocess
import sys
import time

from sidekick.encoding import encode
from sidekick.replay import load
from sidekick.symbolic import crosshair_cover

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def write_input(corpus, data, prefix):
    name = prefix + hashlib.sha1(data).hexdigest()
    path = os.path.join(corpus, name)
    if not os.path.exists(path):
        with open(path, "wb") as f:
            f.write(data)
        return True
    return False


def literal_dictionary(target, path):
    """libFuzzer dictionary of string/number literals in the target's source (an AFL++-style auto-dictionary)."""
    import ast
    from sidekick.targets import module_path
    lits = set()
    for f in (module_path(target), os.path.join(ROOT, "bench", "_common.py")):
        if not os.path.exists(f):
            continue
        for node in ast.walk(ast.parse(open(f).read())):
            if isinstance(node, ast.Constant) and isinstance(node.value, (str, int)) \
                    and not isinstance(node.value, bool):
                v = str(node.value)
                if 1 <= len(v) <= 64 and "\n" not in v:
                    lits.add(v)
    # Secrets come from the environment in a real deployment, so their benchmark default values are not
    # literals a fuzzer could harvest from source; leave them out of the dictionary.
    from sidekick.oracle import secret_defaults
    secrets = [str(v) for v in secret_defaults(target).values()]
    lits = {v for v in lits if not any(len(v) >= 2 and v in sec for sec in secrets)}
    with open(path, "w") as out:
        for v in sorted(lits):
            enc = "".join(c if 32 <= ord(c) < 127 and c not in '"\\' else "\\x%02x" % (ord(c) & 0xFF)
                          for c in v)
            out.write(f'"{enc}"\n')
    return len(lits)


def run_symbolic_only(target, budget, outdir, corpus, t0, first_timeout=12.0):
    """Baseline: CrossHair alone, re-run with doubling time limits until the budget is spent
    (budget is measured from t0)."""
    events, timeout = [], first_timeout
    while True:
        remaining = budget - (time.time() - t0)
        if remaining < 3:
            break
        tlim = min(timeout, remaining - 2)
        s = time.time()
        examples = crosshair_cover(target, tlim)
        added = sum(write_input(corpus, encode(ex), "sym-") for ex in examples)
        events.append({"t": s - t0, "dur": time.time() - s, "examples": len(examples), "added": added})
        timeout *= 2
    return events


def run(target, mode, budget, outdir, seed, stall_s=5.0, sym_timeout=12.0, max_rounds=3):
    corpus = os.path.join(outdir, "corpus")
    os.makedirs(corpus, exist_ok=True)
    mod = load(target)
    n = len(mod.FIELDS)
    write_input(corpus, encode([""] * n), "seed-")
    seeds = list(getattr(mod, "SEEDS", []))  # valid inputs a developer would supply (real-code targets)
    if os.environ.get("SK_SEED_FREE") == "1":
        # seed-free mode: drop any seed that contains a secret value, add generic seeds
        from sidekick.oracle import secret_defaults
        secrets_ = [v for v in secret_defaults(target).values() if isinstance(v, str) and len(v) >= 3]
        seeds = [s for s in seeds if not any(sec in str(f) for f in s for sec in secrets_)]
        seeds += [["admin"] * n, ["a" * 8] * n]
        assert not any(sec in str(f) for s in seeds for f in s for sec in secrets_)
    for s in seeds:
        write_input(corpus, encode(s), "seed-")
    if mode == "seeds":  # ablation: no search at all, the corpus is the seeds
        t0 = time.time()
        meta = {"target": target, "mode": mode, "budget": 0, "seed": seed, "seed_free": os.environ.get("SK_SEED_FREE") == "1",
                "t0": t0, "t_end": t0, "full_budget": True}
        with open(os.path.join(outdir, "meta.json"), "w") as f:
            json.dump(meta, f, indent=1)
        return meta
    if mode == "symbolic":
        t0 = time.time()
        events = run_symbolic_only(target, budget, outdir, corpus, t0)
        meta = {"target": target, "mode": mode, "budget": budget, "seed": seed, "seed_free": os.environ.get("SK_SEED_FREE") == "1",
                "t0": t0, "t_end": time.time(), "symbolic_rounds": events}
        with open(os.path.join(outdir, "meta.json"), "w") as f:
            json.dump(meta, f, indent=1)
        return meta
    log = open(os.path.join(outdir, "atheris.log"), "w")
    t0 = time.time()

    extra = []
    if mode == "dict":
        dpath = os.path.join(outdir, "literals.dict")
        literal_dictionary(target, dpath)
        extra = [f"-dict={dpath}"]
    fuzz_budget = budget / 2 if mode == "portfolio" else budget

    def start_atheris(remaining):
        # -timeout must exceed the longest SIGSTOP pause (sym_timeout + slack), otherwise
        # libFuzzer's per-input watchdog fires on resume and kills the fuzzer.
        return subprocess.Popen(
            [sys.executable, "-m", "sidekick.harness", target, corpus,
             f"-max_total_time={max(1, int(remaining))}", "-reduce_inputs=0", "-reload=1",
             f"-seed={seed}", f"-timeout={int(sym_timeout) + 30}", "-rss_limit_mb=3000",
             "-print_final_stats=1", f"-artifact_prefix={outdir}/"] + extra,
            cwd=ROOT, stdout=log, stderr=subprocess.STDOUT)

    proc = start_atheris(fuzz_budget)
    events, exits = [], []
    last_count, last_new, rounds = 0, time.time(), 0
    while True:
        time.sleep(0.5)
        now = time.time()
        remaining = fuzz_budget - (now - t0)
        if proc.poll() is not None:
            if remaining <= 2:
                break
            # Atheris stopped early (e.g. a crash/timeout artefact): record it and resume on the same corpus
            exits.append({"t": now - t0, "returncode": proc.returncode})
            if len(exits) > 3:
                raise RuntimeError(f"Atheris keeps exiting early: {exits}; see {outdir}/atheris.log")
            proc = start_atheris(remaining)
            continue
        count = len(os.listdir(corpus))
        if count != last_count:
            last_count, last_new = count, now
            continue
        if (mode == "sidekick" and rounds < max_rounds and now - last_new >= stall_s
                and remaining > sym_timeout + 2):
            rounds += 1
            proc.send_signal(signal.SIGSTOP)
            s = time.time()
            examples = crosshair_cover(target, sym_timeout)
            added = sum(write_input(corpus, encode(ex), "sym-") for ex in examples)
            proc.send_signal(signal.SIGCONT)
            events.append({"t": s - t0, "dur": time.time() - s,
                           "examples": len(examples), "added": added})
            last_new = time.time()
    if mode == "portfolio":  # second half: CrossHair alone on the same corpus
        events = run_symbolic_only(target, budget, outdir, corpus, t0)
    meta = {"target": target, "mode": mode, "budget": budget, "seed": seed, "seed_free": os.environ.get("SK_SEED_FREE") == "1",
            "t0": t0, "t_end": time.time(), "symbolic_rounds": events,
            "stall_s": stall_s, "sym_timeout": sym_timeout,
            "atheris_early_exits": exits, "full_budget": time.time() - t0 >= budget - 3}
    with open(os.path.join(outdir, "meta.json"), "w") as f:
        json.dump(meta, f, indent=1)
    return meta


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("target")
    ap.add_argument("mode", choices=["fuzz", "sidekick", "symbolic", "dict", "portfolio", "seeds"])
    ap.add_argument("--budget", type=int, default=60)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    print(json.dumps(run(a.target, a.mode, a.budget, a.out, a.seed)))
