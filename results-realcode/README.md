# Real-code study results

- `runs/<target>/<mode>-s<seed>/meta.json, analysis.json`: 210 campaigns (14 real targets x Atheris only /
  SideKick / CrossHair only x 5 seeds x 60 s). Full corpora: `runs_corpora.tar.gz`.
- `summary.json`: aggregate per target (no candidate and no confirmed leak in any campaign).
- `direct_timing.json`: attacker-view test (near-miss vs far-miss, 20,000 calls per class, 5 replicates)
  for the built-in `==` sites, V12, and the V01/S01 controls (`experiments/direct_timing.py`).
- `environment.txt`: tool versions. Library versions: `../realtargets/requirements-real.txt`.

Reproduce: `pip install -r realtargets/requirements-real.txt`, `bash realtargets/fetch_gh.sh`, then
`SK_SUITE=real SK_MODES=fuzz,sidekick,symbolic python3 experiments/run_all.py` and
`SK_RUNS_DIR=... python3 experiments/analyze_all.py --redo`.
