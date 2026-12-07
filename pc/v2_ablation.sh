#!/usr/bin/env bash
# SideKick v2.1 ablation study, run on one machine (the author's PC under WSL2).
# For the corpora in results-v3, it runs the full v2.1 oracle and three single-component
# ablations (no cost model, no derived secrets, no input-to-state), plus seeds-only corpora
# (no search). Rules are frozen per PREREGISTRATION.md.
# Keep the PC otherwise idle while it runs: the timing stage measures nanoseconds.
# Usage (from the repo root, branch sidekick-v2):  bash pc/v2_ablation.sh
set -euo pipefail
cd "$(dirname "$0")/.."
OUT=${OUT:-/mnt/c/Users/MOHIT/sidekick-paper/v2_ablation}
W=${W:-$HOME/sk_v2_work}
mkdir -p "$OUT" "$W"
log() { echo "$(date) $*" | tee -a "$OUT/progress.log"; }

log "setup: base virtualenv"
python3 -m venv .venv
.venv/bin/pip install -q --upgrade pip
.venv/bin/pip install -q numpy scipy bcrypt "django==5.2.11" crosshair-tool
mkdir -p .cvevenvs
for spec in django:5.0.6 django:5.0.7 django:5.2.10 django:5.2.11 oauthlib:3.3.1 oauthlib:4.0.0 websockets:9.0.2 websockets:9.1 rsa:4.6 rsa:4.7; do
  pkg=${spec%%:*}; ver=${spec##*:}; v=.cvevenvs/${pkg}_${ver}
  if [ ! -x "$v/bin/python" ]; then
    python3 -m venv "$v"; "$v/bin/pip" install -q numpy scipy bcrypt crosshair-tool "${pkg}==${ver}"
  fi
done
log "setup done"

log "rebuild run directories from results-v3"
rm -rf "$W/adv" "$W/cve"; mkdir -p "$W/adv" "$W/cve"
tar -xzf results-v3/advisories/corpora.tar.gz -C "$W/adv"
(cd results-v3/advisories && find . -name meta.json | tar -cf - -T -) | tar -xf - -C "$W/adv"
tar -xzf results-v3/cve_seedfree/corpora.tar.gz -C "$W/cve"
(cd results-v3/cve_seedfree && find . -name meta.json | tar -cf - -T -) | tar -xf - -C "$W/cve"

export PYTHONWARNINGS=ignore SK_SEED_FREE=1
log "seeds-only corpora (no search)"
ADV=$(ls realtargets/rc_adv_*.py | xargs -n1 basename | sed 's/.py//' | paste -sd,)
SK_SUITE=real SK_TARGETS=$ADV SK_MODES=seeds SK_SEEDS=5 SK_BUDGET=1 SK_WORKERS=4 SK_RUNS_DIR=$W/seeds/adv/runs .venv/bin/python experiments/run_all.py > "$OUT/seeds_runs.log" 2>&1
for d in "$W"/cve/*/; do n=$(basename "$d"); t=$(ls "$d/runs"); p=${n%_*}; ver=${n##*_}
  SK_SUITE=real SK_TARGETS=$t SK_MODES=seeds SK_SEEDS=5 SK_BUDGET=1 SK_WORKERS=4 SK_RUNS_DIR=$W/seeds/cve/$n/runs .cvevenvs/${p}_${ver}/bin/python experiments/run_all.py >> "$OUT/seeds_runs.log" 2>&1
done

analyse_all () {   # $1 = tag; analyses run one at a time
  local tag=$1
  SK_V2_TAG=$tag .venv/bin/python experiments/analyze_v2.py "$2" >> "$OUT/analysis.log" 2>&1
}
for variant in full seeds nocost noder noi2s; do
  unset SK_V2_NO_COST SK_V2_NO_DERIVED SK_V2_NO_I2S
  case $variant in nocost) export SK_V2_NO_COST=1;; noder) export SK_V2_NO_DERIVED=1;; noi2s) export SK_V2_NO_I2S=1;; esac
  if [ "$variant" = seeds ]; then A=$W/seeds/adv/runs; C=$W/seeds/cve; else A=$W/adv; C=$W/cve; fi
  tag=_pc_$variant
  log "analysis: $variant"
  SK_V2_TAG=$tag .venv/bin/python experiments/analyze_v2.py "$A" >> "$OUT/analysis.log" 2>&1
  for d in "$C"/*/; do n=$(basename "$d"); p=${n%_*}; ver=${n##*_}
    SK_V2_TAG=$tag .cvevenvs/${p}_${ver}/bin/python experiments/analyze_v2.py "$d/runs" >> "$OUT/analysis.log" 2>&1
  done
  (cd "$W" && find . -name "analysis${tag}.json" | tar -czf "$OUT/analysis${tag}.tar.gz" -T -)
  log "saved $OUT/analysis${tag}.tar.gz"
done
log "ALL DONE"
