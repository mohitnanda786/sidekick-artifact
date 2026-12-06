# SideKick

Research artifact for **SideKick: Combining Fuzzing and Symbolic Execution to Detect
Timing Side Channels in Python Serverless Handlers** (paper in preparation, not yet published).

SideKick detects timing side channels in Python AWS-Lambda-style handlers by combining
coverage-guided fuzzing ([Atheris](https://github.com/google/atheris) / libFuzzer),
symbolic execution triggered by fuzzing stagnation ([CrossHair](https://github.com/pschanely/CrossHair)),
and a secret-differential timing oracle (Welch's t-test).

A leak is reported for an input `x` when, under the real secret and an alternative secret of
the same shape, `x` gives the **same response** but a **different executed-line cost**, and
wall-clock timing confirms the difference in two independent batches.

## Layout

| Path | Contents |
|---|---|
| `bench/` | 12 seeded vulnerable handlers (`v01`–`v12`) and 4 constant-time controls (`s01`–`s04`). Each declares `FIELDS`, `SECRET_ENV`, `handler(event, context)` and a typed `entry(...)` used by the fuzzer and CrossHair. |
| `sidekick/harness.py` | Atheris harness. |
| `sidekick/orchestrator.py` | One campaign. Configurations `fuzz`, `dict`, `symbolic`, `portfolio`, `sidekick` (see the module docstring). |
| `sidekick/oracle.py` | Replays the corpus under the real and two alternative secrets, selects candidates, confirms them with Welch t-tests (two batches, Bonferroni). |
| `sidekick/symbolic.py` | Wrapper around `crosshair cover`. |
| `experiments/` | `run_all.py` (campaigns; `SK_MODES`, `SK_SEEDS`, `SK_BUDGET`, `SK_SUITE=real`), `analyze_all.py` (oracle, aggregation, ablation, calibration), `direct_timing.py` (attacker-view test of built-in `==`), `plot.py` (figure). |
| `realtargets/` | Harnesses for 14 real verification paths (11 PyPI libraries, 3 public Lambda authorizers; `fetch_gh.sh` fetches the analysed commits). |
| `realcode_study/` | PyPI corpus (88 packages), static screen and per-package classification; `screen_bench.py` (screen as a benchmark baseline); `pypa_timing_advisories.csv` (the 41 keyword-matched PyPA advisories, classified, with the selection reason for each). |
| `realtargets/rc_cve_*` | Harnesses for the 5 CVE vulnerable/fixed pairs; `experiments/run_cve.sh`, `experiments/cve_direct.py`. Package versions: `results-v2/cve/venv_versions.txt`. |
| `results-v2/` | **Results used by the current paper** (after the budget-enforcement fix): 60 s benchmark in 5 configurations, real-code SideKick re-run, CVE ground-truth study, A/A calibration, jitter power, static-screen baseline. See `results-v2/README.md`. |
| `results-realcode/` | Real-code campaigns and direct timing results. Atheris/CrossHair runs valid; SideKick runs **superseded** by `results-v2/`. |
| `results-azure/` | Real Azure Functions deployment: raw timings and summary. |
| `results-long/` | 10-minute campaigns (10 seeds) run with `pc/long_runs.sh`. Atheris/CrossHair runs valid; SideKick runs **superseded** (pre-fix). |
| `pc/` | Resumable long-run kit for WSL2 (`long_runs.sh`), Azure deploy/measure scripts, and an AWS Lambda variant. |
| `results/` | Raw results used in the paper: every campaign's corpus, `meta.json` and `analysis*.json`, plus `summary.json`, `summary_noexp.json`, `calibration.json` and the coverage figure. |
| `paper/` | LaTeX source (`sidekick.tex`, `refs.bib`), figure and compiled PDF. |

## Requirements

Linux, Python 3.13, and the pinned packages in `requirements.txt`:

```
pip install -r requirements.txt
```

## Reproduce

```
SK_MODES=fuzz,sidekick,symbolic python3 experiments/run_all.py   # 240 campaigns of 60 s, ~2 h on 2 cores
python3 experiments/analyze_all.py --redo           # timing oracle; run on an otherwise idle machine
python3 experiments/analyze_all.py --redo --noexp   # ablation: no near-miss step
python3 experiments/analyze_all.py --calibration    # A/A tests and direct V12 test
python3 experiments/plot.py                         # results/coverage_plot.pdf
```

To re-run only the oracle on the included corpora, skip `run_all.py`. Timing results vary
slightly between machines and re-measurements; effects below about 110 ns (V04, V09) are the
least stable.

Build the paper (needs a TeX installation with IEEEtran):

```
cd paper && pdflatex sidekick && bibtex sidekick && pdflatex sidekick && pdflatex sidekick
```

## Environment used for the paper

Python 3.13.18, Atheris 3.1.0, CrossHair 0.0.116, SciPy 1.18.1, NumPy 2.5.3,
Matplotlib 3.11.2; Linux VM with 2 vCPUs and 7 GB RAM. Handlers are invoked in-process
using the Lambda handler signature (no AWS deployment or LocalStack).

## Limitations

The seeded handlers were written for this study. The real-code study found no instance of the leak
class SideKick targets; the cloud measurement covers one Azure region pair. See the paper's
Limitations section.

## Citation

The paper has not been published yet. Until then, please cite this repository:

```bibtex
@misc{sidekick-artifact,
  title        = {{SideKick}: Combining Fuzzing and Symbolic Execution to Detect Timing Side Channels in {Python} Serverless Handlers (research artifact)},
  author       = {Nanda, Mohit},
  howpublished = {\url{https://github.com/mohitnanda786/sidekick-artifact}},
  note         = {Paper in preparation},
  year         = {2026}
}
```
