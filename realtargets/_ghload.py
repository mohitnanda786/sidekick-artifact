"""Load a handler file from a cloned GitHub repository (realtargets/gh/...) as a fresh module."""
import importlib.util
import os
import sys

GH = os.environ.get("SK_GH_DIR", os.path.join(os.path.dirname(os.path.abspath(__file__)), "gh"))
_n = [0]


def load(relpath, extra_path=None, replace=None):
    path = os.path.join(GH, relpath)
    if extra_path:
        p = os.path.join(GH, extra_path)
        if p not in sys.path:
            sys.path.insert(0, p)
    _n[0] += 1
    name = f"gh_{os.path.basename(relpath)[:-3]}_{_n[0]}"
    if replace:  # parameterise a secret that the original code hard-codes as a string literal
        src = open(path).read()
        for old, new in replace.items():
            assert old in src, old
            src = src.replace(old, new)
        mod = type(sys)(name)
        mod.__file__ = path
        exec(compile(src, path, "exec"), mod.__dict__)
        return mod
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod
