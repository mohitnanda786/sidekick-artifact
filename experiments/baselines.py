"""Static baselines (CodeQL CWE-208 queries, Precli, Bandit, Semgrep community rules, our screen)
on every evaluated version: advisory harnesses (verbatim code), the library files changed by each
CVE fix, benchmark handlers and the control suite. A version is flagged by a tool if the tool
reports any finding in its scan directory.
Usage: python3 experiments/baselines.py OUT_DIR
"""
import glob
import json
import os
import shutil
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "realcode_study"))
from screen import loop_compares, screen_pkg  # noqa: E402

CODEQL = os.environ.get("CODEQL", "/home/claude/codeql/codeql/codeql")
QDIR = glob.glob("/home/claude/codeql/codeql/qlpacks/codeql/python-queries/*/experimental/Security/CWE-208")[0]
QUERIES = sorted(glob.glob(QDIR + "/**/*.ql", recursive=True))
VENVS = "/home/claude/cve/venvs"
SEMGREP_RULES = "/home/claude/semgrep-rules/python"
CVE_FILES = {
    "rc_cve_django_modwsgi": ("django", ["django/contrib/auth/handlers/modwsgi.py", "django/contrib/auth/backends.py"]),
    "rc_cve_django_unusable": ("django", ["django/contrib/auth/backends.py"]),
    "rc_cve_oauthlib_pkce": ("oauthlib", ["oauthlib/oauth2/rfc6749/grant_types/authorization_code.py"]),
    "rc_cve_websockets_basic": ("websockets", ["websockets/legacy/auth.py", "websockets/auth.py"]),
    "rc_cve_rsa_pkcs1": ("rsa", ["rsa/pkcs1.py"]),
}
CVE_VERSIONS = {
    "rc_cve_django_modwsgi": ["django_5.2.10", "django_5.2.11"],
    "rc_cve_django_unusable": ["django_5.0.6", "django_5.0.7"],
    "rc_cve_oauthlib_pkce": ["oauthlib_3.3.1", "oauthlib_4.0.0"],
    "rc_cve_websockets_basic": ["websockets_9.0.2", "websockets_9.1"],
    "rc_cve_rsa_pkcs1": ["rsa_4.6", "rsa_4.7"],
}


def scan_dirs(work):
    dirs = {}

    def mk(name, files):
        d = os.path.join(work, "src", name)
        os.makedirs(d, exist_ok=True)
        for src, rel in files:
            dst = os.path.join(d, rel)
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            shutil.copy(src, dst)
        dirs[name] = d

    for f in sorted(glob.glob(os.path.join(ROOT, "realtargets", "rc_adv_*.py"))):
        mk(os.path.basename(f)[:-3], [(f, os.path.basename(f))])
    for f in sorted(glob.glob(os.path.join(ROOT, "realtargets", "rc_ho_*_*.py"))) + sorted(glob.glob(os.path.join(ROOT, "realtargets", "rc_new_*.py"))):
        mk(os.path.basename(f)[:-3], [(f, os.path.basename(f))])
    for ver in ("4.0.3", "4.0.4"):   # held-out library harness: scan the installed verifier
        site = glob.glob(f"{VENVS}/signxml_{ver}/lib/python3*/site-packages")
        if site:
            mk(f"rc_ho_signxml@signxml_{ver}", [(os.path.join(site[0], "signxml/verifier.py"), "signxml/verifier.py")])
    for f in sorted(glob.glob(os.path.join(ROOT, "realtargets", "ctl_*.py"))):
        if not f.endswith("ctl_build.py"):
            mk(os.path.basename(f)[:-3], [(f, os.path.basename(f))])
    for f in sorted(glob.glob(os.path.join(ROOT, "bench", "[sv][0-9][0-9]_*.py"))):
        files = [(f, os.path.basename(f))]
        if "loop_equal" in open(f).read():   # include the shared helper only where the handler calls it
            files.append((os.path.join(ROOT, "bench", "_common.py"), "_common.py"))
        mk(os.path.basename(f)[:-3], files)
    for tgt, (pkg, rels) in CVE_FILES.items():
        for ver in CVE_VERSIONS[tgt]:
            site = glob.glob(f"{VENVS}/{ver}/lib/python3*/site-packages")[0]
            files = [(os.path.join(site, r), r) for r in rels if os.path.exists(os.path.join(site, r))]
            mk(f"{tgt}@{ver}", files)
    return dirs


def run(cmd, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, **kw)


def codeql(d, work, name):
    db = os.path.join(work, "db", name.replace("@", "_"))
    sarif = os.path.join(work, "sarif", name.replace("@", "_") + ".sarif")
    os.makedirs(os.path.dirname(sarif), exist_ok=True)
    if not os.path.exists(sarif):
        shutil.rmtree(db, ignore_errors=True)
        os.makedirs(os.path.dirname(db), exist_ok=True)
        r = run(["nice", "-n", "19", CODEQL, "database", "create", db, "--language=python",
                 f"--source-root={d}", "--threads=1", "--overwrite"])
        if r.returncode:
            return {"error": r.stderr[-400:]}
        r = run(["nice", "-n", "19", CODEQL, "database", "analyze", db, *QUERIES, "--format=sarif-latest",
                 f"--output={sarif}", "--threads=1", "--rerun"])
        if r.returncode:
            return {"error": r.stderr[-400:]}
    res = json.load(open(sarif))["runs"][0]["results"]
    return {"n": len(res), "rules": sorted({x["ruleId"] for x in res})}


def precli(d):
    r = run(["precli", "--json", "-r", d])
    try:
        out = json.loads(r.stdout or "{}")
        res = out.get("results", out if isinstance(out, list) else [])
    except json.JSONDecodeError:
        return {"error": r.stdout[-300:] + r.stderr[-300:]}
    return {"n": len(res), "rules": sorted({x.get("rule_id", "?") for x in res})}


def bandit(d):
    r = run(["bandit", "-r", d, "-f", "json", "-q"])
    try:
        res = json.loads(r.stdout)["results"]
    except (json.JSONDecodeError, KeyError):
        return {"error": r.stderr[-300:]}
    return {"n": len(res), "rules": sorted({x["test_id"] for x in res})}


def semgrep(d):
    r = run(["semgrep", "--config", SEMGREP_RULES, "--json", "--metrics=off", "--quiet", d])
    try:
        res = json.loads(r.stdout)["results"]
    except (json.JSONDecodeError, KeyError):
        return {"error": r.stderr[-300:]}
    return {"n": len(res), "rules": sorted({x["check_id"] for x in res})}


def screen(d):
    hits = [h["expr"] for h in screen_pkg(d)["eq_hits"]] + [h["expr"] for h in loop_compares(d)]
    return {"n": len(hits), "rules": hits[:5]}


def main():
    work = sys.argv[1]
    os.makedirs(work, exist_ok=True)
    out_path = os.path.join(work, "baselines.json")
    out = json.load(open(out_path)) if os.path.exists(out_path) else {}
    dirs = scan_dirs(work)
    for name, d in dirs.items():
        r = out.get(name, {})
        for tool, fn in (("screen", lambda: screen(d)), ("precli", lambda: precli(d)), ("bandit", lambda: bandit(d)),
                         ("semgrep", lambda: semgrep(d)), ("codeql", lambda: codeql(d, work, name))):
            if tool not in r or "error" in r[tool]:
                r[tool] = fn()
        out[name] = r
        json.dump(out, open(out_path, "w"), indent=1)
        print(name, {t: v.get("n", "ERR") for t, v in r.items()}, flush=True)


if __name__ == "__main__":
    main()
