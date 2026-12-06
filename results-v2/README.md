# results-v2: results after the budget-enforcement fix

These are the results the current paper reports. Earlier SideKick results in `results/`, `results-realcode/` and `results-long/` were produced before the fix to the libFuzzer `-timeout` / SIGSTOP interaction. Most of those SideKick campaigns ended early, so they are **superseded** and should not be used. The Atheris-only and CrossHair-only runs in those folders are unaffected.

| Folder | Contents |
|---|---|
| `bench60/` | 16 benchmark handlers × {fuzz, symbolic, sidekick, dict, portfolio} × 5 seeds × 60 s. Per-run `meta.json` (with `full_budget`, `atheris_early_exits`), `analysis.json` (oracle, with near-miss expansion), `analysis_noexp.json` (ablation), `summary*.json`, `calibration.json` (A/A), `jitter_power.json`. `corpora.tar.gz` holds the fuzzing corpora. |
| `realcode60/` | 14 real-code targets × {fuzz, symbolic, sidekick} × 5 seeds × 60 s. |
| `cve/` | 5 PyPA timing advisories, each as a vulnerable/fixed version: per-version runs, `direct.json` (direct near/far test, 20,000 per class, 5 replicates) and `screen_cve.json` (static screen). |
| `bench60_detections.csv`, `cve_table.csv` | The tables behind Table I and the CVE table. |

Reproduce:

```
SK_MODES=sidekick,dict,portfolio SK_SEEDS=5 SK_BUDGET=60 python3 experiments/run_all.py
python3 experiments/analyze_all.py
python3 experiments/analyze_all.py --noexp
python3 experiments/analyze_all.py --calibration
python3 experiments/jitter_power.py
VENVS=... OUT=... bash experiments/run_cve.sh campaigns
VENVS=... OUT=... bash experiments/run_cve.sh analysis
```

Run the analyses on an otherwise idle machine.
