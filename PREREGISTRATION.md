# Pre-registration: SideKick v2.1 verdict rule and evaluation

This was written and committed **before** any v2.1 run. The commit timestamp is the record. It responds to a review finding that the v2 "12/15" result used a separation rule that depended on the fixed version's outcome.

## Leak policy

- **Secret length is public.** Alternative secrets, random or derived from an input, always have the same length as the real secret. A comparison that exits early only on a length mismatch (`len(a) != len(b)`, then a constant-time compare) is therefore not a leak.
- **Only values a deployment keeps confidential are secrets:** passwords, keys, tokens, MAC keys, and the set of existing accounts. Usernames that are fixed configuration defaults (e.g. Mailman's `restadmin`) are public.

## Per-run verdict (one version, no reference to any other version)

A run is **flagged** if its oracle output has either of these:

- **(C) Comparison leak:** a candidate whose real-vs-alternative cost difference includes a difference in *modelled comparison cost*. That is a built-in `==`/`!=`/`in` on secret-dependent operands whose work differs while the output is the same. This is deterministic; no timing is needed.
- **(T) Confirmed timing leak:** any candidate confirmed by the timing rule (4 batches, alternating instance-creation order, all p < α/(k·attempts), one sign).

Candidates whose cost difference comes only from executed Python lines (different paths that may be time-balanced, e.g. a dummy hash) need (T).

## Per-version and per-pair verdicts

- A version is **flagged** if at least 8 of its 15 runs (3 front ends × 5 seeds) are flagged.
- A pair is **separated** if the vulnerable version is flagged and the fixed version is not.
- A tool that flags a fixed version is scored as a false positive on that version, unless the residual leak is verified by hand and reported as such.

## Fixed before the re-run

1. **Warm-up.** Every freshly created instance is called once, with empty inputs, before any traced or timed call. This removes first-call setup cost.
2. **Length-public alternative secrets** (see Leak policy).
3. **Mailman harness:** the REST username is public; only the password is a secret.
4. **Candidate typing:** each candidate records its line cost and modelled comparison cost separately for the real and alternative secrets.

## Evaluation

The following are reported as they come out. No rule or parameter may change after this point.

- All 30 advisory/CVE versions.
- The benchmark.
- A constant-time control suite.
- The ablations: seeds-only, −cost model, −derived secrets, −input-to-state.
- The baselines: CodeQL, Semgrep, Bandit, Precli, static screen, v1.
- A held-out set of advisories harnessed **after** this commit.
