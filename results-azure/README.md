# Azure Functions measurement (real deployment)

- Deployed with `pc/azure/deploy.sh` on 2026-12-05 to a Flex Consumption Function App
  (Python 3.12, 2048 MB instance memory) in **Australia East**; 6 handlers behind one app.
- Client: `pc/azure/measure.py` run in Azure Cloud Shell, region **Australia Southeast**
  (cross-region attacker), 200 warm-up pairs, then 2,000 requests per class per handler in random
  interleaved order over one keep-alive HTTPS session. 11:52-12:03 UTC.
- `raw.csv`: every timed request; `summary.json`: Welch's t-test (cropped at the pooled 95th percentile),
  Mann-Whitney U, and `samples_per_class_for_80pct_power`. Note: this field was computed by a version of
  analyze.py that also tried subsamples of the full size (2,000), which simply repeat the data; the value
  2000 for V03 therefore only means that 1,000 per class was not enough (the script is fixed).
- All resources in `sidekick-rg` were deleted after the measurement.
