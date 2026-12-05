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
CORES=$(nproc)
WORKERS=${SK_WORKERS:-$(( CORES > 2 ? CORES - 1 : 1 ))}
source "$HOME/sidekick-venv/bin/activate"
mkdir -p "$WORK/runs" "$OUT"
rsync -a --delete --exclude results --exclude results-long --exclude .git "$REPO/" "$WORK/code/"
JOBS=$(( 16 * 3 * SEEDS ))
echo "Campaigns: $JOBS x ${BUDGET}s on $WORKERS workers -> about $(( JOBS * BUDGET / WORKERS / 3600 + 1 )) hours" | tee -a "$OUT/progress.log"
pip freeze > "$OUT/environment.txt"; { uname -a; lscpu | grep -E 'Model name|^CPU\(s\)'; free -g | head -2; } > "$OUT/machine.txt"
cd "$WORK/code"
( while sleep 300; do date >> "$OUT/progress.log"; tail -n 2 "$WORK/run_all.log" >> "$OUT/progress.log" 2>/dev/null || true; done ) &
SYNC=$!
trap 'kill $SYNC 2>/dev/null || true' EXIT
SK_MODES=fuzz,sidekick,symbolic SK_SEEDS=$SEEDS SK_BUDGET=$BUDGET SK_WORKERS=$WORKERS \
  SK_RUNS_DIR="$WORK/runs" python3 experiments/run_all.py >> "$WORK/run_all.log" 2>&1
echo "$(date) campaigns finished; running timing oracle (keep the PC idle)" | tee -a "$OUT/progress.log"
SK_RUNS_DIR="$WORK/runs" SK_OUT_DIR="$WORK" python3 experiments/analyze_all.py --redo >> "$WORK/analyze.log" 2>&1
SK_RUNS_DIR="$WORK/runs" SK_OUT_DIR="$WORK" python3 experiments/analyze_all.py --redo --noexp >> "$WORK/analyze.log" 2>&1
cp "$WORK"/summary*.json "$WORK"/*.log "$OUT/"
tar -czf "$OUT/runs.tar.gz" -C "$WORK" runs
echo "$(date) ALL DONE" | tee -a "$OUT/progress.log"
