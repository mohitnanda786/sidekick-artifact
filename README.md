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
| `sidekick/orchestrator.py` | One campaign. `fuzz` = Atheris only; `sidekick` = Atheris + stagnation detector + CrossHair (Atheris is paused with SIGSTOP while CrossHair runs, so both get the same CPU and wall-clock budget). |
| `sidekick/oracle.py` | Replays the corpus under the real and two alternative secrets, selects candidates, confirms them with Welch t-tests (two batches, Bonferroni). |
| `sidekick/symbolic.py` | Wrapper around `crosshair cover`. |
| `experiments/` | `run_all.py` (160 campaigns), `analyze_all.py` (oracle, aggregation, ablation, calibration), `plot.py` (figure). |
| `results/` | Raw results used in the paper: every campaign's corpus, `meta.json` and `analysis*.json`, plus `summary.json`, `summary_noexp.json`, `calibration.json` and the coverage figure. |
| `paper/` | LaTeX source (`sidekick.tex`, `refs.bib`), figure and compiled PDF. |

## Requirements

Linux, Python 3.13, and the pinned packages in `requirements.txt`:

```
pip install -r requirements.txt
```

## Reproduce

```
python3 experiments/run_all.py                      # 160 campaigns of 60 s, ~80 min on 2 cores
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

The benchmark handlers and their secrets were written for this study; SideKick has not yet
been evaluated on real PyPI packages or deployed functions. See Section VIII of the paper.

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

## License

MIT. See [LICENSE](LICENSE).
