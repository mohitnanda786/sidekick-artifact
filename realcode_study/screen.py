"""Static screen: find equality comparisons whose operands look like secrets or
secret-derived values (signatures, MACs, digests, tokens, passwords, OTPs, API keys),
and count uses of constant-time comparison helpers."""
import ast, json, os, re, sys

SECRETISH = re.compile(r'(sig|signature|digest|\bmac\b|hmac|token|passw|pwd|secret|otp|nonce|verifier|api_?key|\bcode\b|hash)', re.I)
CT = re.compile(r'(compare_digest|constant_time|consteq|safe_str_cmp|strings_equal|safe_string_equals|ct_eq|timingsafe)')

def trivial(node):
    if isinstance(node, ast.Constant):
        return True
    if isinstance(node, (ast.List, ast.Tuple, ast.Dict, ast.Set)) and not getattr(node, 'elts', [1]):
        return True
    if isinstance(node, ast.Call):
        fn = ast.unparse(node.func)
        if fn in ('len', 'type', 'id', 'bool', 'int', 'isinstance', 'getattr') or fn.endswith('.lower') and False:
            return True
    if isinstance(node, ast.Attribute) and node.attr.isupper():  # constants / enums
        return True
    return False

def screen_pkg(root):
    hits, ct_uses, files = [], 0, 0
    for dp, dn, fn in os.walk(root):
        for f in fn:
            if not f.endswith('.py'):
                continue
            p = os.path.join(dp, f)
            rel = os.path.relpath(p, root)
            is_test = bool(re.search(r'(^|/)(tests?|testing|docs?|examples?)(/|$)|test_|_test\.py', rel))
            try:
                src = open(p, encoding='utf-8', errors='replace').read()
                tree = ast.parse(src)
            except Exception:
                continue
            files += 1
            ct_uses += len(CT.findall(src)) if not is_test else 0
            for node in ast.walk(tree):
                if isinstance(node, ast.Compare) and len(node.ops) == 1 and isinstance(node.ops[0], (ast.Eq, ast.NotEq)):
                    l, r = node.left, node.comparators[0]
                    if trivial(l) or trivial(r):
                        continue
                    txt = ast.unparse(node)
                    if SECRETISH.search(txt) and not is_test:
                        hits.append({"file": rel, "line": node.lineno, "expr": txt[:160]})
    return {"files": files, "ct_uses": ct_uses, "eq_hits": hits}

if __name__ == '__main__':
    out = {pkg: screen_pkg(os.path.join(sys.argv[1], pkg)) for pkg in sorted(os.listdir(sys.argv[1]))}
    json.dump(out, open(sys.argv[2], 'w'), indent=1)
    for k, v in out.items():
        print(f"{k:45s} files {v['files']:4d}  ct {v['ct_uses']:3d}  eq-hits {len(v['eq_hits']):3d}")


def loop_compares(root):
    """Early-exit comparison loops: a for-loop whose body returns/breaks on a != / == test
    between two subscripted or loop-variable values (the V01-style pattern)."""
    out = []
    for dp, dn, fn in os.walk(root):
        for f in fn:
            if not f.endswith('.py'):
                continue
            p = os.path.join(dp, f)
            rel = os.path.relpath(p, root)
            if re.search(r'(^|/)(tests?|testing|docs?|examples?)(/|$)|test_|_test\.py', rel):
                continue
            try:
                tree = ast.parse(open(p, encoding='utf-8', errors='replace').read())
            except Exception:
                continue
            for node in ast.walk(tree):
                if not isinstance(node, (ast.For, ast.While)):
                    continue
                for sub in node.body:
                    if isinstance(sub, ast.If) and isinstance(sub.test, ast.Compare) \
                            and isinstance(sub.test.ops[0], (ast.NotEq, ast.Eq)) \
                            and any(isinstance(s, (ast.Return, ast.Break)) for s in sub.body):
                        l, r = sub.test.left, sub.test.comparators[0]
                        if not (trivial(l) or trivial(r)):
                            out.append({"file": rel, "line": sub.lineno, "expr": ast.unparse(sub.test)[:120]})
    return out
