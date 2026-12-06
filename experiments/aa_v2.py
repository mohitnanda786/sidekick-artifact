"""A/A calibration of the v2 confirmation rule (4 alternating batches, escalation, alpha split).

Both instances get the SAME secret, so every confirmation is a false positive. For each target,
`trials` independent A/A tests are run with k=1 (the most permissive Bonferroni setting).
The sign of each batch's difference is recorded.
Usage: python3 experiments/aa_v2.py OUT.json target:trials:field1|field2 ...
"""
import json
import os
import random
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from sidekick.oracle import secret_defaults  # noqa: E402
from sidekick.oracle2 import confirm_swapped  # noqa: E402


def main():
    out = {}
    for spec in sys.argv[2:]:
        target, trials, fields = spec.split(":", 2)
        args = fields.split("|")
        env = secret_defaults(target)
        rng = random.Random(7)
        res = []
        for _ in range(int(trials)):
            ok, att = confirm_swapped(target, env, env, args, 1, rng)
            res.append({"false_positive": ok, "attempts": att})
        fp = sum(r["false_positive"] for r in res)
        out[target] = {"trials": len(res), "false_positives": fp, "args": args, "runs": res}
        print(target, f"{fp}/{len(res)}", flush=True)
        json.dump(out, open(sys.argv[1], "w"), indent=1)


if __name__ == "__main__":
    main()
