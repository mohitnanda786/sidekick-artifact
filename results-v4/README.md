# results-v4: SideKick v2.1, evaluated as pre-registered

The verdict rule and evaluation plan are in `../PREREGISTRATION.md`, committed (e5d776a, 2026-12-07 11:38 AEDT) before any run below. Every run is seed-free: no seed contains a secret, which the orchestrator asserts. Per run, the rule is:

- **flagged** = (C) a candidate with a modelled-comparison-cost difference, OR (T) a timing-confirmed candidate;
- a version is flagged if at least 8 of its 15 runs are;
- a pair is separated if the vulnerable version is flagged and the fixed one is not.

| Folder | Contents |
|---|---|
| `advisories/`, `cve/` | The 15 advisory pairs (10 extracted-function + 5 CVE library pairs). Per run: `analysis_v21.json` (v2.1) and `analysis.json` (v1). |
| `bench/` | v2.1 analyses of the synthetic benchmark (fuzz/symbolic/sidekick × 5 seeds). |
| `controls/` | 20 constant-time idioms + 6 leaky variants (`realtargets/ctl_*`, generated after pre-registration). |
| `heldout/` | 4 advisory pairs harnessed after pre-registration (gradio ×2 with corrected version pairs, vantage6-server, signxml). |
| `newfind/` | 3 candidate new findings from the ecosystem screen (aiohttp-basicauth, flask-basicauth, django-oidc-provider), latest releases, plus patched variants. |
| `ablation_pc/` | The ablation, run on a second machine (the author's PC, WSL2, `pc/v2_ablation.sh`): `analysis_pc_{full,seeds,nocost,noder,noi2s}.tar.gz`. |
| `baselines/baselines.json` | CodeQL 2.27.6 (5 CWE-208 queries), Precli 0.8.6, Bandit 1.9.4, Semgrep 1.188.0 with the community rules at 8eb1ac1, and our static screen, on every evaluated version. |
| `*.csv` | The tables behind the paper. |

## Headline numbers (pre-registered rule)

**Separation of the 15 advisory pairs:**

| Tool | Pairs separated |
|---|---|
| SideKick v2.1 | 11 |
| Static screen | 9 |
| CodeQL | 5 |
| Precli | 0 |
| Bandit | 0 |
| Semgrep | 0 |
| v1 oracle | 1 |

v2.1 flags no fixed version except rsa's: that harness's secret is the RSA key, which is out of scope for this oracle.

- **Same rule on a second machine (PC):** 11/15.
- **Ablation:** seeds-only 9, without the cost model 1, without input-to-state 10, without derived secrets 11.
- **Held-out:** 3/4 pairs separated (v1: 0/4). Misses the vantage6 user enumeration (length-public policy).
- **Benchmark:** 11/12 vulnerable handlers flagged, 0/4 controls.
- **Control suite:** 6/6 leaky variants flagged, 2/20 constant-time idioms flagged:
  - double HMAC then `==`;
  - an XOR loop over UTF-8 bytes, where the policy counts characters but the loop compares bytes.
- **New findings:** aiohttp-basicauth, flask-basicauth and django-oidc-provider are each flagged 15/15; each patched variant 0/15.
