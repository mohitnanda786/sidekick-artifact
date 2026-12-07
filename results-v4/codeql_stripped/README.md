# CodeQL and the screen re-run on harness files without test-vector scaffolding

`DIRECT`, and module-level helpers used only by it, are removed before scanning. The scan covers 58 harness files: advisory, held-out, new-finding and control harnesses.

Only four results change, all from CodeQL:
- jose fixed: 1 → 0
- jose vuln: 2 → 1
- richie fixed: 2 → 0
- richie vuln: 4 → 2

The screen's results are unchanged. With scaffolding removed, CodeQL separates 7/15 advisory pairs and 8/19 overall, the same as the earlier "scaffolding discounted" scoring.
