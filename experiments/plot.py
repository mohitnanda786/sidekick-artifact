"""Coverage-over-time figure: branch arcs summed over the 12 vulnerable handlers."""
import json
import os

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RES = os.environ.get("SK_OUT_DIR", os.path.join(ROOT, "results"))
s = json.load(open(os.path.join(RES, "summary.json")))
g = np.array(s["_curves"]["grid"])
plt.rcParams.update({"font.family": "serif", "font.size": 8, "pdf.fonttype": 42})
fig, ax = plt.subplots(figsize=(3.4, 1.9))
style = {"fuzz": ("Atheris only", "#1f77b4", "--"), "symbolic": ("CrossHair only", "#d62728", ":"), "sidekick": ("SideKick", "#2ca02c", "-")}
for mode, (label, color, ls) in style.items():
    if not s["_curves"]["curves"].get(mode):
        continue
    m = np.array(list(s["_curves"]["curves"][mode].values()))
    ax.plot(g, np.median(m, axis=0), ls, color=color, lw=1.4, label=label + " (median)")
    ax.fill_between(g, m.min(axis=0), m.max(axis=0), color=color, alpha=0.18, lw=0)
ax.set_xlabel("Time (s)")
ax.set_ylabel("Branch arcs covered\n(sum over V01–V12)")
ax.set_xlim(0, 60)
ax.set_ylim(bottom=0)
ax.grid(alpha=0.3, lw=0.5)
ax.legend(frameon=False, loc="lower right")
fig.tight_layout(pad=0.2)
fig.savefig(os.path.join(RES, "coverage_plot.pdf"))
fig.savefig(os.path.join(RES, "coverage_plot.png"), dpi=200)
print("saved")
