"""Run one fuzzing campaign: Atheris alone ("fuzz") or SideKick ("sidekick").

SideKick = Atheris + stagnation detector + CrossHair stage. While CrossHair
runs, Atheris is paused (SIGSTOP) so both configurations get the same CPU
budget; wall-clock budget is identical.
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


def run(target, mode, budget, outdir, seed, stall_s=5.0, sym_timeout=12.0, max_rounds=3):
    corpus = os.path.join(outdir, "corpus")
    os.makedirs(corpus, exist_ok=True)
    n = len(load(target).FIELDS)
    write_input(corpus, encode([""] * n), "seed-")
    log = open(os.path.join(outdir, "atheris.log"), "w")
    t0 = time.time()
    proc = subprocess.Popen(
        [sys.executable, "-m", "sidekick.harness", target, corpus,
         f"-max_total_time={budget}", "-reduce_inputs=0", "-reload=1",
         f"-seed={seed}", "-timeout=5", "-rss_limit_mb=3000", "-print_final_stats=1"],
        cwd=ROOT, stdout=log, stderr=subprocess.STDOUT)
    events = []
    last_count, last_new, rounds = 0, time.time(), 0
    while proc.poll() is None:
        time.sleep(0.5)
        count = len(os.listdir(corpus))
        now = time.time()
        if count != last_count:
            last_count, last_new = count, now
            continue
        remaining = budget - (now - t0)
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
    meta = {"target": target, "mode": mode, "budget": budget, "seed": seed,
            "t0": t0, "t_end": time.time(), "symbolic_rounds": events,
            "stall_s": stall_s, "sym_timeout": sym_timeout}
    with open(os.path.join(outdir, "meta.json"), "w") as f:
        json.dump(meta, f, indent=1)
    return meta


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("target")
    ap.add_argument("mode", choices=["fuzz", "sidekick"])
    ap.add_argument("--budget", type=int, default=60)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    print(json.dumps(run(a.target, a.mode, a.budget, a.out, a.seed)))
