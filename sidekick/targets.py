"""Where a target lives: the synthetic benchmark (bench/) or real-code harnesses (realtargets/, names start with rc_)."""
import ast
import functools
import importlib.util
import os

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def package_of(target):
    return "realtargets" if target.startswith(("rc_", "ctl_")) else "bench"


def module_name(target):
    return f"{package_of(target)}.{target}"


def module_path(target):
    return os.path.join(ROOT, package_of(target), target + ".py")


@functools.lru_cache(maxsize=None)
def trace_packages(target):
    """TRACE_PACKAGES declared in the target file (third-party packages whose code is traced/instrumented)."""
    tree = ast.parse(open(module_path(target)).read())
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(getattr(t, "id", None) == "TRACE_PACKAGES" for t in node.targets):
            return list(ast.literal_eval(node.value))
    return []


@functools.lru_cache(maxsize=None)
def trace_dirs(target):
    dirs = [os.path.join(ROOT, "bench"), os.path.join(ROOT, "realtargets")]
    for pkg in trace_packages(target):
        spec = importlib.util.find_spec(pkg)
        if spec and spec.submodule_search_locations:
            dirs += list(spec.submodule_search_locations)
        elif spec and spec.origin:
            dirs.append(spec.origin)
    extra = os.environ.get("SK_GH_DIR")
    if extra:
        dirs.append(extra)
    return tuple(dirs)
