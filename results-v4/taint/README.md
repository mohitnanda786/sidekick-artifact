# Differential-taint baseline (added after the pre-registration; not pre-registered)

**Rule.** A run is flagged when some comparison site (`==`, `!=`, `in`, `not in`), at the same occurrence index and on the same public input, gets different operand values under the real and an alternative secret. Values are compared by value for str, bytes and numbers, and by type otherwise. A version is flagged if at least 8 of its 15 runs are, the same aggregation as the pre-registered rule.

**Instrumentation.** It uses SideKick's comparison rewriting, so it sees only rewritten modules. It needs no cost model and no timing. `sidekick/oracle2.py` stores the flagged sites in `replay_v23.json` as `taint_sites`. Run with `replay_v23.py`. There are 1,290 runs: 1,050 study runs plus 240 benchmark runs.

**Results (versions).**
- 15 advisory pairs separated: taint 10, SideKick v2.1 11. The only discordant pair is open-webui, where SideKick alone separates it (path leak). McNemar p = 1.0.
- Held-out pairs: 3/4 for both. 19 pairs: 13 vs 14. New findings: 3/3 for both.
- Constant-time controls flagged: taint 4/20 (sha256_eq, double_hmac, xor_bytes, xor_loop), SideKick 2/20.
- Leaky controls: taint 5/6 (misses user_enum), SideKick 6/6.
- Benchmark vulnerable handlers: taint 4/12, SideKick 11/12. Benchmark constant-time handlers: 0/4 for both.
- Taint flags BOTH versions of django_unusable and rsa, and flags only the FIXED version of django_modwsgi (`hashers.py`, a secret-dependent but non-steerable operand).
