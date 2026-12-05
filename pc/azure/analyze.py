"""Welch's t-test (cropped at pooled 95th percentile) and Mann-Whitney U on near vs far, per handler,
plus a subsampling estimate of the samples per class needed for p < 0.01. Prints JSON."""
import csv
import json
import os
import sys

import numpy as np
from scipy import stats

out = os.path.expanduser(os.environ.get("SK_OUT", "~/sidekick-azure"))
rows = list(csv.DictReader(open(os.path.join(out, "raw.csv"))))
res = {}
rng = np.random.default_rng(7)
for t in sorted({r["target"] for r in rows}):
    near = np.array([int(r["latency_ns"]) for r in rows if r["target"] == t and r["class"] == "near"]) / 1e3
    far = np.array([int(r["latency_ns"]) for r in rows if r["target"] == t and r["class"] == "far"]) / 1e3
    cut = np.percentile(np.concatenate([near, far]), 95)
    a, b = near[near <= cut], far[far <= cut]
    p_w = float(stats.ttest_ind(a, b, equal_var=False).pvalue)
    p_u = float(stats.mannwhitneyu(near, far).pvalue)
    need = None
    for k in (50, 100, 200, 500, 1000, 2000, 5000):
        if k >= min(len(near), len(far)):  # subsamples of the full size would just repeat the data
            break
        hits = 0
        for _ in range(100):
            x, y = rng.choice(near, k, replace=False), rng.choice(far, k, replace=False)
            c = np.percentile(np.concatenate([x, y]), 95)
            hits += stats.ttest_ind(x[x <= c], y[y <= c], equal_var=False).pvalue < 0.01
        if hits >= 80:
            need = k
            break
    res[t] = {"n": [len(near), len(far)], "median_us": [float(np.median(near)), float(np.median(far))],
              "mean_cropped_diff_us": float(a.mean() - b.mean()), "p_welch": p_w, "p_mannwhitney": p_u,
              "samples_per_class_for_80pct_power": need,
              "p10_p50_p90_near_us": [float(x) for x in np.percentile(near, [10, 50, 90])],
              "p10_p50_p90_far_us": [float(x) for x in np.percentile(far, [10, 50, 90])]}
json.dump(res, open(os.path.join(out, "summary.json"), "w"), indent=1)
print(json.dumps(res))
