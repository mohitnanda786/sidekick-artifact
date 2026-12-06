#!/usr/bin/env bash
# Long campaigns for the paper: 16 handlers x 3 configurations (Atheris only, SideKick,
# CrossHair only) x SK_SEEDS seeds x SK_BUDGET seconds, then the timing oracle.
# Resumable: if the PC sleeps or restarts, run the same command again; finished runs are kept.
set -euo pipefail
REPO="$(cd "$(dirname "$0")/.." && pwd)"          # this folder, on the Windows drive
WORK="$HOME/sidekick-long"                         # fast Linux filesystem for the runs
OUT="$REPO/results-long"                           # copied back to the Windows folder
BUDGET=${SK_BUDGET:-600}
SEEDS=${SK_SEEDS:-10}
MODES=${SK_MODES:-fuzz,sidekick,symbolic,dict,portfolio}
NMODES=$(echo "$MODES" | tr ',' '\n' | wc -l)
CORES=$(nproc)
WORKERS=${SK_WORKERS:-$(( CORES > 2 ? CORES - 1 : 1 ))}
source "$HOME/sidekick-venv/bin/activate"
mkdir -p "$WORK/runs" "$OUT"
# Runs made with the buggy orchestrator (before the SIGSTOP/-timeout fix) are moved aside once, not deleted.
for m in ${SK_REDO_MODES:-sidekick}; do
  if [ ! -e "$WORK/.redone_$m" ]; then
    mkdir -p "$WORK/runs_old"
    for d in "$WORK"/runs/*/"$m"-s*; do [ -d "$d" ] || continue
      t=$(basename "$(dirname "$d")"); mkdir -p "$WORK/runs_old/$t"; mv "$d" "$WORK/runs_old/$t/"; done
    touch "$WORK/.redone_$m"
  fi
done
rsync -a --delete --exclude results --exclude results-long --exclude .git "$REPO/" "$WORK/code/"
TODO=0; for t in $(ls "$REPO/bench" | grep -E '^[vs][0-9]' | sed 's/\.py$//'); do for m in $(echo $MODES | tr ',' ' '); do for i in $(seq 1 $SEEDS); do [ -e "$WORK/runs/$t/$m-s$i/meta.json" ] || TODO=$((TODO+1)); done; done; done
JOBS=$TODO
echo "$(date) Campaigns still to run: $JOBS x ${BUDGET}s on $WORKERS workers -> about $(( JOBS * BUDGET / WORKERS / 3600 + 1 )) hours" | tee -a "$OUT/progress.log"
pip freeze > "$OUT/environment.txt"; { uname -a; lscpu | grep -E 'Model name|^CPU\(s\)'; free -g | head -2; } > "$OUT/machine.txt"
cd "$WORK/code"
( while sleep 300; do date >> "$OUT/progress.log"; tail -n 2 "$WORK/run_all.log" >> "$OUT/progress.log" 2>/dev/null || true; done ) &
SYNC=$!
trap 'kill $SYNC 2>/dev/null || true' EXIT
SK_MODES=$MODES SK_SEEDS=$SEEDS SK_BUDGET=$BUDGET SK_WORKERS=$WORKERS \
  SK_RUNS_DIR="$WORK/runs" python3 experiments/run_all.py >> "$WORK/run_all.log" 2>&1
echo "$(date) campaigns finished; running timing oracle (keep the PC idle)" | tee -a "$OUT/progress.log"
SK_RUNS_DIR="$WORK/runs" SK_OUT_DIR="$WORK" python3 experiments/analyze_all.py --redo >> "$WORK/analyze.log" 2>&1
SK_RUNS_DIR="$WORK/runs" SK_OUT_DIR="$WORK" python3 experiments/analyze_all.py --redo --noexp >> "$WORK/analyze.log" 2>&1
cp "$WORK"/summary*.json "$WORK"/*.log "$OUT/"
tar -czf "$OUT/runs.tar.gz" -C "$WORK" runs
python3 - "$WORK/runs" >> "$OUT/progress.log" <<'PY'
import glob, json, sys
m = [json.load(open(f)) for f in glob.glob(sys.argv[1] + "/*/*/meta.json")]
short = [x for x in m if x.get("full_budget") is False]
print(f"budget check: {len(m)} campaigns, {len(short)} shorter than their budget")
PY
echo "$(date) ALL DONE" | tee -a "$OUT/progress.log"
