#!/usr/bin/env bash
# Run SideKick (and the Atheris-only / CrossHair-only baselines) on each CVE harness in the
# virtualenv of the vulnerable and the fixed version, then the oracle and the direct test.
# Usage: VENVS=/path/to/venvs OUT=/path/to/out bash experiments/run_cve.sh [campaigns|analysis]
set -euo pipefail
cd "$(dirname "$0")/.."
VENVS=${VENVS:-/home/claude/cve/venvs}; OUT=${OUT:-/home/claude/cve_results}
PAIRS="django_5.2.10:rc_cve_django_modwsgi django_5.2.11:rc_cve_django_modwsgi
django_5.0.6:rc_cve_django_unusable django_5.0.7:rc_cve_django_unusable
rsa_4.6:rc_cve_rsa_pkcs1 rsa_4.7:rc_cve_rsa_pkcs1
oauthlib_3.3.1:rc_cve_oauthlib_pkce oauthlib_4.0.0:rc_cve_oauthlib_pkce
websockets_9.0.2:rc_cve_websockets_basic websockets_9.1:rc_cve_websockets_basic"
for p in $PAIRS; do v=${p%%:*}; t=${p##*:}; py=$VENVS/$v/bin/python; mkdir -p "$OUT/$v"
  if [ "${1:-campaigns}" = campaigns ]; then
    SK_SUITE=real SK_TARGETS=$t SK_MODES=${SK_MODES:-fuzz,sidekick,symbolic} SK_SEEDS=${SK_SEEDS:-5} SK_BUDGET=${SK_BUDGET:-60} \
      SK_WORKERS=${SK_WORKERS:-2} SK_RUNS_DIR="$OUT/$v/runs" PYTHONWARNINGS=ignore $py experiments/run_all.py >> "$OUT/$v/run_all.log" 2>&1
    echo "$(date) campaigns done: $v $t"
  else
    SK_RUNS_DIR="$OUT/$v/runs" SK_OUT_DIR="$OUT/$v" PYTHONWARNINGS=ignore $py experiments/analyze_all.py --redo > "$OUT/$v/analyze.log" 2>&1
    $py experiments/cve_direct.py $t "$OUT/$v/direct.json"
    echo "$(date) analysis done: $v $t"
  fi
done
