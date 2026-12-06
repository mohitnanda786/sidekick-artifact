# results-v3: SideKick v2 on real advisories (seed-free)

## What changed in SideKick v2

| File | Change |
|---|---|
| `sidekick/costmodel.py` | For the deterministic replay only, `==` / `!=` / `in` / `not in` on str, bytes, tuples and lists are rewritten to add CPython's work: a length check, then the common prefix. Timing is never measured on rewritten code. |
| `sidekick/oracle2.py` | Alternative secrets are now random ones (as in v1) **plus secrets derived from each input**. **Input-to-state guidance** turns logged comparison operands into near-miss inputs. Confirmation uses 4 timing batches with alternating instance-creation order: all must be significant (α/k, split over at most 2 sample sizes) with one sign. |
| `sidekick/orchestrator.py` | `SK_SEED_FREE=1` drops any seed containing a secret value, adds generic seeds, and asserts that none remains. |
| `realtargets/adv_build.py` | Generates the `rc_adv_*` harnesses. Each copies the changed function **verbatim** from the vulnerable and fixed package archives (sha256 in each file) and adds minimal framework stubs. |

## Folders

| Folder | Contents |
|---|---|
| `advisories/` | 10 PyPA timing advisories × {vulnerable, fixed} × {fuzz, symbolic, sidekick} × 5 seeds × 60 s, seed-free. Each run has `analysis.json` (v1) and `analysis_v2.json` (v2). `screen_adv.json` is the static screen; `version_pairs.json` lists the versions. |
| `cve_seedfree/` | The 5 CVE pairs from `results-v2/cve`, re-run seed-free in their own virtualenvs, with v1 and v2 analyses. |
| `bench_v2/` | v2 analyses of the `results/` 60 s benchmark runs (fuzz, symbolic, sidekick), used as a false-positive check. |
| `*.csv` | One row per run, the tables behind the paper. |

## Advisories not harnessed

Reasons per advisory are in `realcode_study/pypa_timing_advisories.csv`. In short:

- gradio ×2: the advisory's last vulnerable version already contains the fix.
- pyquorum: Rust.
- swift: not on PyPI.
- ecdsa, lollms, openslides: no fixed version on PyPI.
- fides, vantage6 ×2, signxml, zope: deferred (heavier stubs).
- django CVE-2016-2513: Django 1.9 does not run on Python 3.13.
