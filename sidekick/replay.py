"""Deterministic replay of an input: observable output, branch arcs, cost.

Cost is the number of Python line events executed inside the benchmark
package; it is a deterministic proxy for work done and is used only to
*select* candidate input pairs. Leaks are confirmed with wall-clock timing
by the oracle.
"""
import importlib
import json
import os
import sys

from sidekick.targets import module_name, trace_dirs


def load(target):
    return importlib.import_module(module_name(target))


def observe(mod, args):
    try:
        out = mod.entry(*args)
    except Exception as e:  # noqa: BLE001
        out = {"statusCode": 500, "body": type(e).__name__}
    return json.dumps(out, sort_keys=True)


def trace(mod, args, dirs=None):
    """Return (output, frozenset of arcs, cost, path signature)."""
    if dirs is None:
        dirs = (trace_dirs(mod.__name__.split(".")[-1].split("__inst")[0]))
    arcs = set()
    hits = {}
    cost = 0
    last = {}

    def local(frame, event, arg):
        nonlocal cost
        if event == "line":
            key = id(frame)
            here = (frame.f_code.co_filename, frame.f_lineno)
            prev = last.get(key, (frame.f_code.co_filename, -frame.f_code.co_firstlineno))
            arc = (here[0], prev[1], here[1])
            arcs.add(arc)
            hits[arc] = hits.get(arc, 0) + 1
            last[key] = here
            cost += 1
        return local

    def glob(frame, event, arg):
        if frame.f_code.co_filename.startswith(dirs):
            return local
        return None

    sys.settrace(glob)
    try:
        out = observe(mod, args)
    finally:
        sys.settrace(None)
    # AFL-style hit-count buckets make the path signature robust to tiny changes
    def bucket(n):
        for b in (1, 2, 3, 4, 8, 16, 32, 128):
            if n <= b:
                return b
        return 256
    sig = frozenset((a, bucket(c)) for a, c in hits.items())
    return out, frozenset(arcs), cost, sig
