# v2.2 site-aligned comparison typing (exploratory, NOT pre-registered)

v2.1 types a candidate "comparison" when the total modelled comparison cost differs between the two secrets.
v2.2 types it "comparison" only when the same comparison site (file:line:col), at the same occurrence index,
executes under both secrets and does different modelled work. Timing (T) is unchanged (reused from v2.1).

Replay only (`replay_all.py`, seed as in analyze_v2.py), 1,050 runs (advisory, CVE, controls, held-out, new findings).

- Run level (C21, C22): (no,no) 727, (yes,yes) 322, (yes,no) 1 (rsa 4.6, out of scope).
- Version verdicts under the pre-registered rule (>= 8/15 runs): no change for any version.
- Re-replayed candidate sets identical to v2.1's in 1,026/1,050 runs; differences in rsa 4.6 (15, randomized
  padding), rsa 4.7 (1), vantage6 fixed (7), lightrag vuln (1).
- Versions flagged by timing only (no site-aligned comparison): openwebui vuln, ctl_lk_user_enum, ctl_ct_xor_bytes, rsa.
