"""Candidate NEW findings from the ecosystem screen (no advisory exists).

For each package, the latest release on PyPI is harnessed verbatim ("vuln"), together with a
"patched" variant in which only the flagged comparison is replaced by hmac.compare_digest (the
fix we would propose). Both go through the frozen v2.1 pipeline: the patched variant shows that
the flag is caused by that comparison. Usage: HUNT_DL=/home/claude/hunt/dl python3 realtargets/newfind_build.py
"""
import ast
import hashlib
import os
import tarfile
import textwrap
import zipfile

from adv_build import COMMON, as_method

DL = os.environ.get("HUNT_DL", "/home/claude/hunt/dl")
HERE = os.path.dirname(os.path.abspath(__file__))


def extract(pkg, suffix, name):
    f = next(x for x in os.listdir(DL) if x.startswith(pkg + "=="))
    path = os.path.join(DL, f)
    if path.endswith((".whl", ".zip")):
        z = zipfile.ZipFile(path)
        member = next(n for n in z.namelist() if n.endswith(suffix))
        src = z.read(member).decode()
    else:
        t = tarfile.open(path)
        member = next(m.name for m in t.getmembers() if m.name.endswith(suffix))
        src = t.extractfile(member).read().decode()
    node = next(n for n in ast.walk(ast.parse(src)) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.name == name)
    code = textwrap.dedent("\n".join(src.splitlines()[node.lineno - 1:node.end_lineno]))
    sha = hashlib.sha256(open(path, "rb").read()).hexdigest()
    ver = f.split("==", 1)[1].split("__", 1)[0]
    return code, ver, f"{f.split('__', 1)[1]} :: {member} :: {name} (lines {node.lineno}-{node.end_lineno}); sha256 {sha}"


SPECS = []


def spec(fn):
    SPECS.append(fn)
    return fn


@spec
def aiohttp_basicauth():
    code, ver, prov = extract("aiohttp-basicauth", "aiohttp_basicauth/__init__.py", "check_credentials")
    patch = ("return username == self.username and password == self.password",
             "return hmac.compare_digest(username, self.username) & hmac.compare_digest(password, self.password)")
    body = COMMON + '''import asyncio
USER = "admin"   # public
PASS = os.environ.get("RC_NEW_AIOBA_PASS", "Basic-Pa55-q7Lz")

''' + as_method(code) + '''

_h = _Host()
_h.username, _h.password = USER, PASS
FIELDS = ["username", "password"]
SEEDS = [["admin", "password"], ["", ""], ["user", "123456"]]
DIRECT = {"near": [USER, PASS[:-1] + "#"], "far": [USER, "#" * len(PASS)]}


def entry(username: str, password: str) -> dict:
    ok = asyncio.run(_h.check_credentials(username, password, None))
    return {"status": 200 if ok else 401}
'''
    return "aiohttp_basicauth", "aiohttp-basicauth", ver, prov, body, patch


@spec
def flask_basicauth():
    code, ver, prov = extract("flask-basicauth", "flask_basicauth.py", "check_credentials")
    patch = ("return username == correct_username and password == correct_password",
             "return hmac.compare_digest(username, correct_username) & hmac.compare_digest(password, correct_password)")
    body = COMMON + '''class _App:
    config = {"BASIC_AUTH_USERNAME": "admin", "BASIC_AUTH_PASSWORD": os.environ.get("RC_NEW_FLBA_PASS", "Flask-Pa55-w2Rt")}
current_app = _App()

''' + as_method(code) + '''

_h = _Host()
FIELDS = ["username", "password"]
SEEDS = [["admin", "password"], ["", ""], ["user", "123456"]]
DIRECT = {"near": ["admin", _App.config["BASIC_AUTH_PASSWORD"][:-1] + "#"], "far": ["admin", "#" * 15]}


def entry(username: str, password: str) -> dict:
    return {"status": 200 if _h.check_credentials(username, password) else 401}
'''
    return "flask_basicauth", "flask-basicauth", ver, prov, body, patch


@spec
def oidc_provider():
    code, ver, prov = extract("django-oidc-provider", "oidc_provider/lib/endpoints/token.py", "validate_params")
    patch = ('if not (self.client.client_secret == self.params["client_secret"]):',
             'if not hmac.compare_digest(self.client.client_secret, self.params["client_secret"]):')
    body = COMMON + '''import logging
logger = logging.getLogger("rc_new_oidc")
class TokenError(Exception):
    def __init__(self, error):
        self.error = error
class DatabaseError(Exception):
    pass
class _Client:
    client_id = "app-1"   # public
    client_type = "confidential"
    client_secret = os.environ.get("RC_NEW_OIDC_SECRET", "cs-9f2KqL7xWm3Zp")
    redirect_uris = ["https://app.example/cb"]
class _ClientMgr:
    def get(self, client_id):
        if client_id != _Client.client_id:   # public identifier
            raise Client.DoesNotExist()
        return _Client()
class Client:
    class DoesNotExist(Exception):
        pass
    objects = _ClientMgr()
class _Codes:
    def select_for_update(self, nowait=True):
        return self
    def get(self, code):
        raise Code.DoesNotExist()
class Code:
    class DoesNotExist(Exception):
        pass
    objects = _Codes()

''' + as_method(code) + '''

FIELDS = ["client_secret"]
SEEDS = [["secret"], [""], ["aaaaaaaa"]]
DIRECT = {"near": [_Client.client_secret[:-1] + "#"], "far": ["#" * len(_Client.client_secret)]}


def entry(client_secret: str) -> dict:
    h = _Host()
    h.params = {"client_id": "app-1", "client_secret": client_secret, "grant_type": "authorization_code",
                "redirect_uri": "https://app.example/cb", "code": "c0de"}
    try:
        h.validate_params()
        return {"status": 200}
    except TokenError as e:
        return {"status": 400, "error": e.error}
'''
    return "oidc_provider", "django-oidc-provider", ver, prov, body, patch


def main():
    for fn in SPECS:
        key, pkg, ver, prov, body, (old, new) = fn()
        for which, b in (("vuln", body), ("patched", body.replace(old, new))):
            if which == "patched":
                assert old in body and new in b, key
            head = (f'"""Generated by realtargets/newfind_build.py -- candidate new finding in {pkg} {ver} (latest on PyPI).\n'
                    f'Verbatim source: {prov}\n{"Patched: only the flagged comparison replaced by hmac.compare_digest." if which == "patched" else ""}\n"""\n')
            out = head + f'TRACE_PACKAGES = []\nADVISORY = {{"pkg": "{pkg}", "version": "{ver}", "which": "{which}", "new": True}}\n' + b
            ast.parse(out)
            name = f"rc_new_{key}_{which}"
            open(os.path.join(HERE, name + ".py"), "w").write(out)
            print(name)


if __name__ == "__main__":
    main()
