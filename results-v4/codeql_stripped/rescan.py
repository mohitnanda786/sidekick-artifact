"""Re-scan harness files with the test-vector scaffolding (DIRECT and helpers used only by it) removed.
CodeQL + the static screen only; other baselines report nothing on these files either way."""
import glob, json, os, re, shutil, sys
sys.path.insert(0, "/home/claude/sidekick-artifact"); sys.path.insert(0, "/home/claude/sidekick-artifact/experiments")
import baselines as B
work = "/home/claude/v22/strip/work"; os.makedirs(work, exist_ok=True)
def strip(src):
    lines = open(src).read().split("\n")
    di = [i for i, l in enumerate(lines) if l.startswith("DIRECT")]
    if not di: return "\n".join(lines), 0
    direct = lines[di[0]]; drop = {di[0]}
    for i, l in enumerate(lines):
        m = re.match(r"^(_\w+) = ", l)
        if m:
            name = m.group(1); uses = [j for j, x in enumerate(lines) if re.search(rf"\b{name}\b", x)]
            if set(uses) <= {i, di[0]}: drop.add(i)
    return "\n".join(("DIRECT = {}" if i == di[0] else l) for i, l in enumerate(lines) if i not in drop or i == di[0]), len(drop)
files = sorted(glob.glob("/home/claude/sidekick-artifact/realtargets/rc_adv_*.py") + glob.glob("/home/claude/sidekick-artifact/realtargets/rc_ho_*_*.py")
               + glob.glob("/home/claude/sidekick-artifact/realtargets/rc_new_*.py") + [f for f in glob.glob("/home/claude/sidekick-artifact/realtargets/ctl_*.py") if not f.endswith("ctl_build.py")])
outp = os.path.join(work, "stripped.json"); out = json.load(open(outp)) if os.path.exists(outp) else {}
for f in files:
    name = os.path.basename(f)[:-3]
    if name in out: continue
    d = os.path.join(work, "src", name); os.makedirs(d, exist_ok=True)
    txt, nd = strip(f); open(os.path.join(d, os.path.basename(f)), "w").write(txt)
    compile(txt, f, "exec")
    out[name] = {"dropped_lines": nd, "screen": B.screen(d), "codeql": B.codeql(d, work, name)}
    json.dump(out, open(outp, "w"), indent=1); print(name, nd, out[name]["screen"]["n"], out[name]["codeql"].get("n", "ERR"), flush=True)
print("DONE", flush=True)
