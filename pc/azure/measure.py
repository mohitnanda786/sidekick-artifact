"""Remote timing measurement of the deployed handlers (run in Cloud Shell or any client).
python3 measure.py <base_url> [samples_per_class] -> raw.csv + summary.json in ~/sidekick-azure"""
import csv
import json
import os
import platform
import random
import sys
import time

import requests

CASES = {
    "v01_apikey_loop": {"near": ["sk_7Qm2Xc9Lp4R!"], "far": ["xxxxxxxxxxxxxxx"]},
    "v03_user_enum": {"near": ["m.chen", "wrong-password"], "far": ["z.chen", "wrong-password"]},
    "v05_action_gate": {"near": ["rotate-keys", "adm-91c3e7f!"], "far": ["rotate-keys", "xxxxxxxxxxxx"]},
    "v10_zip_all": {"near": ["a7f3c90e1!"], "far": ["xxxxxxxxxx"]},
    "s01_apikey_ct": {"near": ["sk_7Qm2Xc9Lp4R!"], "far": ["xxxxxxxxxxxxxxx"]},
    "s03_user_dummy_hash": {"near": ["m.chen", "wrong-password"], "far": ["z.chen", "wrong-password"]},
}


def main():
    base = sys.argv[1].rstrip("/")
    n = int(sys.argv[2]) if len(sys.argv) > 2 else 2000
    out = os.path.expanduser(os.environ.get("SK_OUT", "~/sidekick-azure"))
    os.makedirs(out, exist_ok=True)
    rng = random.Random(2026)
    s = requests.Session()
    meta = {"base": base.split("//")[1].split(".")[0], "samples": n, "client": platform.platform(),
            "start": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "errors": {}}
    with open(os.path.join(out, "raw.csv"), "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["target", "class", "index", "latency_ns", "status", "same_response"])
        for t in rng.sample(list(CASES), len(CASES)):
            url = f"{base}/{t}"
            body = {c: json.dumps({"args": a}) for c, a in CASES[t].items()}
            hdr = {"content-type": "application/json"}
            ref = None
            for _ in range(200):  # warm-up
                for c in ("near", "far"):
                    r = s.post(url, data=body[c], headers=hdr, timeout=15)
                    ref = ref or r.text
            order = ["near"] * n + ["far"] * n
            rng.shuffle(order)
            bad = 0
            for i, c in enumerate(order):
                t0 = time.perf_counter_ns()
                r = s.post(url, data=body[c], headers=hdr, timeout=15)
                t1 = time.perf_counter_ns()
                same = r.text == ref
                bad += (not same) or r.status_code != 200
                w.writerow([t, c, i, t1 - t0, r.status_code, int(same)])
            meta["errors"][t] = bad
            print(t, "done", "errors:", bad, flush=True)
    meta["end"] = time.strftime("%Y-%m-%dT%H:%M:%S%z")
    json.dump(meta, open(os.path.join(out, "meta.json"), "w"), indent=1)


if __name__ == "__main__":
    main()
