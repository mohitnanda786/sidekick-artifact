"""Cost model for CPython's built-in comparisons (SideKick v2).

`a == b` on str/bytes runs in C, so line counting cannot see its early exit.
For the deterministic replay ONLY, this module rewrites comparisons in the
traced code into calls that compute the same result and add a modelled cost:

  ==, !=   on two str or two bytes: 1 if the lengths differ (CPython checks the
           length first), otherwise 1 + length of the common prefix. On two tuples or
           two lists: 1 if the lengths differ, otherwise 1 + the element costs up to and
           including the first unequal element.
  in, not in   with a list/tuple of str/bytes: the sum of the element costs up
           to and including the first equal element.

Everything else costs 0 extra. Results are unchanged: each operand is evaluated
once and the original operator decides the result.

Timing is never measured on rewritten code: the replay runs in its own process
(sidekick.oracle2), and confirmation imports the unmodified code.
"""
import ast
import importlib.abc
import importlib.machinery
import importlib.util
import operator
import sys

EXTRA = [0]
SITES = []        # (site, occurrence-free) modelled cost per executed comparison, for site-aligned typing (v2.2)
LOG = []          # comparison operands seen during a replay (input-to-state guidance)
LOG_MAX = 256
_OPS = {ast.Eq: "eq", ast.NotEq: "ne", ast.In: "in", ast.NotIn: "notin"}
_FN = {"eq": operator.eq, "ne": operator.ne,
       "in": lambda a, b: a in b, "notin": lambda a, b: a not in b}


def _eqcost(a, b):
    if isinstance(a, (tuple, list)) and isinstance(b, (tuple, list)) and type(a) is type(b):
        # CPython: unequal lengths answer == at once; otherwise elements are compared in order
        # until the first unequal one
        if len(a) != len(b):
            return 1
        n = 1
        for x, y in zip(a, b):
            n += _eqcost(x, y)
            if x != y:
                break
        return n
    if (isinstance(a, str) and isinstance(b, str)) or (
            isinstance(a, (bytes, bytearray)) and isinstance(b, (bytes, bytearray))):
        if len(a) != len(b):
            return 1
        n = 0
        for x, y in zip(a, b):
            if x != y:
                break
            n += 1
        return 1 + n
    return 0


def _log(a, b):
    if len(LOG) >= LOG_MAX:
        return
    if isinstance(a, (str, bytes)) and isinstance(b, (str, bytes)):
        LOG.append((a, b))
    elif isinstance(a, (tuple, list)) and isinstance(b, (tuple, list)):
        for x, y in zip(a, b):
            _log(x, y)


_PLAIN = (str, bytes, int, float, bool, type(None))


def _fp(v):
    """Value fingerprint for differential taint: plain values (and flat tuples/lists of them) by value,
    anything else by type only, so object identities and addresses never count as a difference."""
    if isinstance(v, _PLAIN):
        return hash(v)
    if isinstance(v, (tuple, list)) and len(v) <= 64 and all(isinstance(x, _PLAIN) for x in v):
        return hash(tuple(v))
    return type(v).__name__


def sk_cmp(op, a, b, site=None):
    e0 = EXTRA[0]
    if op in ("eq", "ne"):
        _log(a, b)
        EXTRA[0] += _eqcost(a, b)
    elif isinstance(b, (list, tuple)) and isinstance(a, (str, bytes, bytearray)):
        for e in b:
            _log(a, e)
            EXTRA[0] += _eqcost(a, e)
            if type(e) is type(a) and e == a:
                break
    if len(SITES) < 100000:
        SITES.append((site, EXTRA[0] - e0, _fp(a), _fp(b)))
    return _FN[op](a, b)


class _Rewrite(ast.NodeTransformer):
    def __init__(self, filename=""):
        self.filename = filename

    def visit_Compare(self, node):
        self.generic_visit(node)
        if len(node.ops) != 1 or type(node.ops[0]) not in _OPS:
            return node
        site = f"{self.filename}:{node.lineno}:{node.col_offset}"
        call = ast.Call(func=ast.Name(id="__sk_cmp__", ctx=ast.Load()),
                        args=[ast.Constant(_OPS[type(node.ops[0])]), node.left, node.comparators[0], ast.Constant(site)],
                        keywords=[])
        return ast.copy_location(call, node)


def rewrite_source(src, filename):
    tree = _Rewrite(filename).visit(ast.parse(src, filename))
    ast.fix_missing_locations(tree)
    return compile(tree, filename, "exec")


def exec_rewritten(mod, path):
    mod.__dict__["__sk_cmp__"] = sk_cmp
    code = rewrite_source(open(path, encoding="utf-8").read(), path)
    exec(code, mod.__dict__)


class _Loader(importlib.machinery.SourceFileLoader):
    def get_code(self, fullname):
        # never use cached bytecode: always compile the rewritten source
        path = self.get_filename(fullname)
        return rewrite_source(importlib.util.decode_source(self.get_data(path)), path)

    def exec_module(self, module):
        module.__dict__["__sk_cmp__"] = sk_cmp
        super().exec_module(module)


class _Finder(importlib.abc.MetaPathFinder):
    def __init__(self, prefixes):
        self.prefixes = tuple(prefixes)

    def find_spec(self, name, path, target=None):
        if not any(name == p or name.startswith(p + ".") for p in self.prefixes):
            return None
        for finder in sys.meta_path:
            if finder is self or not hasattr(finder, "find_spec"):
                continue
            spec = finder.find_spec(name, path, target)
            if spec is not None:
                if spec.origin and spec.origin.endswith(".py"):
                    spec.loader = _Loader(name, spec.origin)
                return spec
        return None


def install(packages):
    """Rewrite comparisons in these packages when they are imported. Call before importing them."""
    if packages:
        sys.meta_path.insert(0, _Finder(packages))
        # importlib caches bytecode in __pycache__; the custom loader recompiles from source
        sys.dont_write_bytecode = True
