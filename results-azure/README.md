# Azure Functions measurement (real deployment)

- Deployed with `pc/azure/deploy.sh` on 2026-12-05 to a Flex Consumption Function App
  (Python 3.12, 2048 MB instance memory) in **Australia East**; 6 handlers behind one app.
- Client: `pc/azure/measure.py` run in Azure Cloud Shell, region **Australia Southeast**
  (cross-region attacker), 200 warm-up pairs, then 2,000 requests per class per handler in random
  interleaved order over one keep-alive HTTPS session. 11:52-12:03 UTC.
- `raw.csv`: every timed request; `summary.json`: Welch's t-test (cropped at the pooled 95th percentile),
  Mann-Whitney U, and the smallest subsample size (from 50 to 2,000) at which >= 80 of 100 subsamples gave p < 0.01.
- All resources in `sidekick-rg` were deleted after the measurement.
