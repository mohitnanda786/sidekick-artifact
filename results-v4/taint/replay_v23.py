import glob, os, subprocess, sys
from concurrent.futures import ThreadPoolExecutor
ROOT = "/home/claude/sidekick-artifact"
dirs = sorted(os.path.dirname(f) for base in ["adv_results/runs","cve_sf","ctl_results/runs","ho_results","nf_results/runs","sidekick/results/runs"]
              for f in glob.glob(f"/home/claude/{base}/**/analysis_v21.json", recursive=True))
def py(d):
    for base in ("/home/claude/cve_sf/", "/home/claude/ho_results/"):
        if d.startswith(base):
            pv = d[len(base):].split("/")[0]
            if pv != "runs":
                return f"/home/claude/cve/venvs/{pv}/bin/python"
    return sys.executable
def job(d):
    out = os.path.join(d, "replay_v23.json")
    if os.path.exists(out): return d, 0
    target, run = d.split(os.sep)[-2:]
    seed = sum(map(ord, target + run))
    r = subprocess.run([py(d), "-m", "sidekick.oracle2", "replay", d, str(seed), out], cwd=ROOT,
                       env=dict(os.environ, PYTHONDONTWRITEBYTECODE="1"), capture_output=True, text=True)
    if r.returncode: print("ERR", d, r.stderr[-300:], flush=True)
    return d, r.returncode
print(len(dirs), flush=True)
with ThreadPoolExecutor(2) as ex:
    for i, (d, rc) in enumerate(ex.map(job, dirs)):
        if i % 50 == 0: print(i, d, rc, flush=True)
print("DONE", flush=True)
