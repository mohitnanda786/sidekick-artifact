"""Symbolic stage: ask CrossHair for inputs that cover new paths of entry()."""
import ast
import os
import subprocess
import sys

from sidekick.targets import module_name

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def crosshair_cover(target, timeout_s):
    """Return a list of argument lists produced by `crosshair cover`."""
    cmd = [sys.executable, "-m", "crosshair", "cover",
           f"{module_name(target)}.entry",
           "--coverage_type=path",
           "--example_output_format=arg_dictionary",
           "--per_condition_timeout", str(max(1.0, timeout_s - 2)),
           "--per_path_timeout", "2"]
    try:
        p = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True,
                           timeout=timeout_s + 5)
        text = p.stdout
    except subprocess.TimeoutExpired as e:
        text = (e.stdout or b"").decode() if isinstance(e.stdout, bytes) else (e.stdout or "")
    examples = []
    for line in text.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            d = ast.literal_eval(line)
        except Exception:  # noqa: BLE001
            continue
        if isinstance(d, dict):
            examples.append([str(v) for v in d.values()])
    return examples
