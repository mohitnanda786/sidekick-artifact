"""Static screen as a baseline on the benchmark handlers.

Runs both parts of the screen, the `==` matcher (screen_pkg) and the early-exit
loop detector (loop_compares), on each handler file. A handler that calls
bench/_common.loop_equal also counts that helper's hits, because it runs that code.
Usage: python3 realcode_study/screen_bench.py [out.json]
"""
import json, os, re, shutil, sys, tempfile
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from screen import screen_pkg, loop_compares  # noqa: E402

BENCH = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "bench")


def hits(path):
    d = tempfile.mkdtemp()
    shutil.copy(path, d)
    out = [h["expr"] for h in screen_pkg(d)["eq_hits"]] + [h["expr"] for h in loop_compares(d)]
    shutil.rmtree(d)
    return out


common = hits(os.path.join(BENCH, "_common.py"))
res = {}
for f in sorted(os.listdir(BENCH)):
    if not re.match(r"[sv]\d\d_.*\.py$", f):
        continue
    own = hits(os.path.join(BENCH, f))
    # count the helper's hits only where the handler calls the flagged helper function
    uses_common = "loop_equal" in open(os.path.join(BENCH, f)).read()
    via = common if uses_common else []
    res[f[:-3]] = {"own_hits": own, "helper_hits": via, "flagged": bool(own or via)}
v = [k for k in res if k.startswith("v")]
c = [k for k in res if k.startswith("s")]
print("vulnerable flagged:", sum(res[k]["flagged"] for k in v), "of", len(v), [k for k in v if not res[k]["flagged"]], "missed")
print("controls flagged:", sum(res[k]["flagged"] for k in c), "of", len(c))
if len(sys.argv) > 1:
    json.dump(res, open(sys.argv[1], "w"), indent=1)
