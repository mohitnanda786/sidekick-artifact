"""Generate seed-free harnesses for PyPA timing advisories (vulnerable and fixed version).

For each advisory, the function that the fix changed is copied VERBATIM from the package
archive of each version (archives in $ADV_DL, sha256 recorded in the generated file) and
wrapped with minimal stubs for its framework (request objects, settings, DB lookups).
Seeds never contain a secret. Secrets are declared with os.environ.get defaults, as in the
other harnesses. Work factors of password hashes are lowered and stated in each file.

Usage: ADV_DL=/path/to/archives python3 realtargets/adv_build.py
"""
import ast
import hashlib
import io
import os
import tarfile
import textwrap
import zipfile

DL = os.environ.get("ADV_DL", "/home/claude/adv/dl")
HERE = os.path.dirname(os.path.abspath(__file__))


def archive(pkg, ver):
    for f in os.listdir(DL):
        if f.startswith(f"{pkg}=={ver}__"):
            return os.path.join(DL, f)
    raise FileNotFoundError(f"{pkg}=={ver}")


def read_member(path, suffix):
    if path.endswith((".zip", ".whl")):
        z = zipfile.ZipFile(path)
        name = next(n for n in z.namelist() if n.endswith(suffix))
        return z.read(name).decode("utf-8"), name
    t = tarfile.open(path)
    m = next(m for m in t.getmembers() if m.name.endswith(suffix))
    return t.extractfile(m).read().decode("utf-8"), m.name


def extract(pkg, ver, suffix, name, cls=None):
    """Verbatim source of function `name` (inside class `cls` if given), dedented."""
    path = archive(pkg, ver)
    src, member = read_member(path, suffix)
    tree = ast.parse(src)
    scope = tree
    if cls:
        scope = next(n for n in ast.walk(tree) if isinstance(n, ast.ClassDef) and n.name == cls)
    node = next(n for n in ast.walk(scope) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.name == name)
    lines = src.splitlines()[node.lineno - 1:node.end_lineno]
    code = textwrap.dedent("\n".join(lines))
    sha = hashlib.sha256(open(path, "rb").read()).hexdigest()
    return code, f"{os.path.basename(path).split('__', 1)[1]} :: {member} :: {name} (lines {node.lineno}-{node.end_lineno}); archive sha256 {sha}"


def as_method(code, host="_Host"):
    return f"class {host}:\n" + textwrap.indent(code, "    ")


SPECS = {}


def spec(key, cve, pkg, vuln, fixed, kind):
    def deco(fn):
        SPECS[key] = dict(cve=cve, pkg=pkg, vuln=vuln, fixed=fixed, kind=kind, build=fn)
        return fn
    return deco


COMMON = '''import base64
import hmac
import os
from django.utils.crypto import constant_time_compare  # used by some fixed versions
'''


@spec("baipw", "CVE-2020-4071", "django-basic-auth-ip-whitelist", "0.3.3", "0.3.4", "string-compare")
def b_baipw(ver):
    code, prov = extract("django-basic-auth-ip-whitelist", ver, "baipw/utils.py", "authorize")
    body = COMMON + '''
CONF_USER = os.environ.get("RC_BAIPW_USER", "ops-admin")
CONF_PASS = os.environ.get("RC_BAIPW_PASS", "Tr0ub4dor-3x9")
class Unauthorized(Exception):
    pass
class settings:  # BASIC_AUTH_DISABLE_CONSUMING_AUTHORIZATION_HEADER unset -> False
    pass
class _Req:
    def __init__(self, header):
        self.META = {"HTTP_AUTHORIZATION": header}

''' + code + '''


FIELDS = ["username", "password"]
SEEDS = [["admin", "password"], ["user", "123456"], ["", ""]]
DIRECT = {"near": ["ops-admin", CONF_PASS[:-1] + "#"], "far": ["ops-admin", "#" * len(CONF_PASS)]}


def entry(username: str, password: str) -> dict:
    header = "Basic " + base64.b64encode(f"{username}:{password}".encode("utf-8", "replace")).decode()
    try:
        authorize(_Req(header), CONF_USER, CONF_PASS)
        return {"status": 200}
    except Unauthorized:
        return {"status": 401}
'''
    return body, prov


@spec("anymail", "CVE-2018-6596", "django-anymail", "1.2", "1.2.1", "string-compare")
def b_anymail(ver):
    code, prov = extract("django-anymail", ver, "anymail/webhooks/base.py", "validate_request")
    body = COMMON + '''
WEBHOOK_AUTH = os.environ.get("RC_ANYMAIL_AUTH", "hook:9fK2pQ7xLmZt")
class AnymailWebhookValidationFailure(Exception):
    pass
def get_request_basic_auth(request):
    return request

''' + as_method(code) + '''

_host = _Host()
_host.basic_auth = [WEBHOOK_AUTH]
_host.esp_name = "Test"

FIELDS = ["basic_auth"]
SEEDS = [["user:pass"], [""], ["anymail:secret"]]
DIRECT = {"near": [WEBHOOK_AUTH[:-1] + "#"], "far": ["#" * len(WEBHOOK_AUTH)]}


def entry(basic_auth: str) -> dict:
    try:
        _host.validate_request(basic_auth)
        return {"status": 200}
    except AnymailWebhookValidationFailure:
        return {"status": 400}
'''
    return body, prov


@spec("mailman", "CVE-2021-34337", "mailman", "3.3.4", "3.3.5", "string-compare")
def b_mailman(ver):
    code, prov = extract("mailman", ver, "src/mailman/rest/wsgiapp.py", "process_resource")
    body = COMMON + '''from base64 import b64decode
REALM = "mailman3-rest"
UTF8 = "utf-8"
class HTTPUnauthorized(Exception):
    def __init__(self, *a, **k):
        super().__init__(*a)
class _WS:
    admin_user = "restadmin"   # public: the documented default REST user (PREREGISTRATION.md)
    admin_pass = os.environ.get("RC_MAILMAN_PASS", "Qe7vB2nW9xKp")
class config:
    webservice = _WS
class _Req:
    def __init__(self, auth):
        self.auth = auth

''' + as_method(code) + '''

_host = _Host()

FIELDS = ["username", "password"]
SEEDS = [["admin", "admin"], ["user", "password"], ["", ""]]
DIRECT = {"near": ["restadmin", _WS.admin_pass[:-1] + "#"], "far": ["restadmin", "#" * len(_WS.admin_pass)]}


def entry(username: str, password: str) -> dict:
    auth = "Basic " + base64.b64encode(f"{username}:{password}".encode("utf-8", "replace")).decode()
    try:
        _host.process_resource(_Req(auth), None, None, None)
        return {"status": 200}
    except HTTPUnauthorized:
        return {"status": 401}
'''
    return body, prov


@spec("jose", "CVE-2016-7036", "python-jose", "1.3.1", "1.3.2", "string-compare")
def b_jose(ver):
    code, prov = extract("python-jose", ver, "jose/jwk.py", "verify", cls="HMACKey")
    body = COMMON + '''import hashlib
from hmac import compare_digest as _cd
def constant_time_string_compare(a, b):  # jose.utils helper added in 1.3.2 (hmac.compare_digest)
    return _cd(a, b)
KEY = os.environ.get("RC_JOSE_KEY", "k3y-Hs256-7qL9mZ")

''' + as_method(code) + '''

    def sign(self, msg):
        return hmac.new(self.prepared_key, msg, self.hash_alg).digest()


_host = _Host()
_host.prepared_key = KEY.encode()
_host.hash_alg = hashlib.sha256

FIELDS = ["msg", "sig"]
SEEDS = [["hello", "sig"], ["", ""], ["{}", "AAAA"]]
_good = hmac.new(KEY.encode(), b"hello", hashlib.sha256).digest().decode("latin-1")
DIRECT = {"near": ["hello", _good[:-1] + ("a" if _good[-1] != "a" else "b")], "far": ["hello", "\\x00" * len(_good)]}


def entry(msg: str, sig: str) -> dict:
    ok = _host.verify(msg.encode("utf-8", "replace"), sig.encode("latin-1", "replace"))
    return {"status": 200 if ok else 401}
'''
    return body, prov


@spec("lightrag", "CVE-2026-85725", "lightrag-hku", "1.5.4", "1.5.5", "string-compare")
def b_lightrag(ver):
    code, prov = extract("lightrag-hku", ver, "lightrag/api/passwords.py", "verify_password")
    body = COMMON + '''import bcrypt
BCRYPT_PASSWORD_PREFIX = "{bcrypt}"
STORED = os.environ.get("RC_LIGHTRAG_PASS", "plainS3cret!x")   # plaintext spec in AUTH_ACCOUNTS

''' + code + '''


FIELDS = ["password"]
SEEDS = [["password"], [""], ["admin123"]]
DIRECT = {"near": [STORED[:-1] + "#"], "far": ["#" * len(STORED)]}


def entry(password: str) -> dict:
    return {"status": 200 if verify_password(password, STORED) else 401}
'''
    return body, prov


@spec("wagtail", "CVE-2020-11037", "wagtail", "2.8.1", "2.8.2", "string-compare")
def b_wagtail(ver):
    code, prov = extract("wagtail", ver, "wagtail/core/forms.py", "clean_password", cls="PasswordViewRestrictionForm")
    body = COMMON + '''class ValidationError(Exception):
    pass
class forms:
    ValidationError = ValidationError
def _(s):
    return s
class _Restriction:
    password = os.environ.get("RC_WAGTAIL_PASS", "sh4red-Pa55word")

''' + as_method(code) + '''

FIELDS = ["password"]
SEEDS = [["password"], [""], ["letmein"]]
DIRECT = {"near": [_Restriction.password[:-1] + "#"], "far": ["#" * len(_Restriction.password)]}


def entry(password: str) -> dict:
    h = _Host()
    h.cleaned_data = {"password": password}
    h.restriction = _Restriction
    try:
        h.clean_password()
        return {"status": 200}
    except ValidationError:
        return {"status": 403}
'''
    return body, prov


@spec("vllm", "CVE-2025-59425", "vllm", "0.10.2", "0.11.0", "string-compare")
def b_vllm(ver):
    # 0.10.2: membership test on a set of "Bearer <key>" strings; 0.11.0 changed the middleware
    code, prov = extract("vllm", ver, "vllm/entrypoints/openai/api_server.py", "__call__", cls="AuthenticationMiddleware")
    init, _ = extract("vllm", ver, "vllm/entrypoints/openai/api_server.py", "__init__", cls="AuthenticationMiddleware")
    try:  # 0.11.0 adds a verify_token helper
        vt, _ = extract("vllm", ver, "vllm/entrypoints/openai/api_server.py", "verify_token", cls="AuthenticationMiddleware")
        init = init + "\n\n" + vt
    except StopIteration:
        pass
    body = COMMON + '''import hashlib
import secrets
from typing import Awaitable
API_KEY = os.environ.get("RC_VLLM_KEY", "sk-vllm-4Hq8ZpT2mW")
ASGIApp = Scope = Receive = Send = object
class URL:
    def __init__(self, scope):
        self.path = scope["path"]
class Headers(dict):
    def __init__(self, scope):
        super().__init__(scope["headers"])
class JSONResponse:
    def __init__(self, content, status_code):
        self.status_code = status_code
    def __call__(self, scope, receive, send):
        return self.status_code

''' + as_method(init + "\n\n" + code) + '''

def _app(scope, receive, send):
    return 200
_mw = _Host(_app, [API_KEY])

FIELDS = ["authorization"]
SEEDS = [["Bearer token"], [""], ["Bearer "]]
DIRECT = {"near": ["Bearer " + API_KEY[:-1] + "#"], "far": ["Bearer " + "#" * len(API_KEY)]}


def entry(authorization: str) -> dict:
    scope = {"type": "http", "method": "GET", "path": "/v1/models", "root_path": "", "headers": {"Authorization": authorization}}
    return {"status": _mw(scope, None, None)}
'''
    return body, prov


@spec("openwebui", "CVE-2026-59218", "open-webui", "0.9.6", "0.10.0", "user-enum")
def b_openwebui(ver):
    code, prov = extract("open-webui", ver, "backend/open_webui/models/auths.py", "authenticate_user")
    vp, prov2 = extract("open-webui", ver, "backend/open_webui/utils/auth.py", "verify_password")
    body = COMMON + '''import asyncio
import logging
import bcrypt
log = logging.getLogger("rc_adv_openwebui")
PASSWORD_BCRYPT_MAX_BYTES = 72
ROUNDS = 4  # bcrypt work factor lowered from the default 12 for both the stored and placeholder hash
USER_EMAIL = os.environ.get("RC_OWUI_EMAIL", "m.chen@corp.example")
_STORED = bcrypt.hashpw(b"correct horse battery", bcrypt.gensalt(ROUNDS)).decode()
PLACEHOLDER_HASH = bcrypt.hashpw(b"placeholder", bcrypt.gensalt(ROUNDS)).decode()
class _Rec:
    def __init__(self, id, password=None, active=True):
        self.id, self.password, self.active = id, password, active
_USERS = {USER_EMAIL: _Rec("u1")}  # dict lookup: the stub adds no modelled comparison cost
class Users:
    @staticmethod
    async def get_user_by_email(email, db=None):
        return _USERS.get(email)
class Auth:
    pass
class _Session:
    async def get(self, model, id):
        return _Rec(id, _STORED, True)
class get_async_db_context:
    def __init__(self, db):
        pass
    async def __aenter__(self):
        return _Session()
    async def __aexit__(self, *a):
        return False
UserModel = AsyncSession = object

''' + vp + "\n\n" + as_method(code) + '''

_host = _Host()

FIELDS = ["email", "password"]
SEEDS = [["user@example.com", "password"], ["", ""], ["admin@localhost", "admin"]]
DIRECT = {"near": [USER_EMAIL, "wrong-password"], "far": ["nobody@corp.example", "wrong-password"]}


AWAITS_VP = AWAITS_VP_PLACEHOLDER


def entry(email: str, password: str) -> dict:
    async def go():
        if AWAITS_VP:          # 0.10.0: the router passes an async verifier
            async def vp(pw):
                return await verify_password(password, pw)
        else:                  # 0.9.6: synchronous verifier
            def vp(pw):
                return verify_password(password, pw)
        return await _host.authenticate_user(email, vp)
    user = asyncio.run(go())
    return {"status": 200 if user else 400}
'''
    body = body.replace("AWAITS_VP_PLACEHOLDER", str("await verify_password" in code))
    return body, prov + " | " + prov2


@spec("octoprint", "CVE-2026-23892", "octoprint", "1.11.5", "1.11.6", "string-compare")
def b_octoprint(ver):
    code, prov = extract("octoprint", ver, "src/octoprint/server/util/__init__.py", "get_user_for_apikey")
    body = COMMON + '''import datetime
import logging
from typing import Optional
GLOBAL_KEY = os.environ.get("RC_OCTO_KEY", "A1B2C3D4E5F6A7B8C9D0E1F2A3B4C5D6")
class _Settings:
    def get(self, path):
        return GLOBAL_KEY
def settings():
    return _Settings()
class _UserManager:  # no per-user keys configured; only the global key is a secret here
    def find_user(self, apikey=None):
        return None
    def api_user_factory(self):
        return "api-user"
class _Server:
    userManager = _UserManager()
class octoprint:
    server = _Server
class _PM:
    def get_hooks(self, name):
        return {}
def plugin_manager():
    return _PM()
class _flask:
    session = {}
class LoginMechanism:
    APIKEY = "apikey"

''' + code + '''


FIELDS = ["apikey"]
SEEDS = [["0" * 32], [""], ["abcdef"]]
DIRECT = {"near": [GLOBAL_KEY[:-1] + "#"], "far": ["#" * len(GLOBAL_KEY)]}


def entry(apikey: str) -> dict:
    return {"status": 200 if get_user_for_apikey(apikey) else 403}
'''
    return body, prov


@spec("richie", "CVE-2026-26717", "richie", "3.2.1", "3.3.0", "string-compare")
def b_richie(ver):
    code, prov = extract("richie", ver, "src/richie/apps/courses/api.py", "sync_course_runs_from_request")
    sig, prov2 = extract("richie", ver, "src/richie/apps/courses/utils.py", "get_signature")
    body = COMMON + '''import hashlib
class settings:
    RICHIE_COURSE_RUN_SYNC_SECRETS = [os.environ.get("RC_RICHIE_SECRET", "sync-Secr3t-9QwE")]
class Response:
    def __init__(self, data, status=200):
        self.data, self.status = data, status
class ValidationError(Exception):
    pass
class MissingResourceLinkError(Exception):
    pass
def as_serializer_error(e):
    return {}
def sync_course_run(data):
    if "resource_link" not in data:
        raise MissingResourceLinkError()
class _Req:
    def __init__(self, body, auth):
        self.body = body.encode("utf-8", "replace")
        self.headers = {"Authorization": auth} if auth else {}
        self.data = {"resource_link": "https://lms.example/courses/x"}

''' + sig + "\n\n" + code + '''


FIELDS = ["message", "authorization"]
SEEDS = [["{}", "SIG-HMAC-SHA256 00"], ["", ""], ["hello", "token"]]
_good = get_signature("{}", settings.RICHIE_COURSE_RUN_SYNC_SECRETS[0])
DIRECT = {"near": ["{}", _good[:-1] + ("a" if _good[-1] != "a" else "b")], "far": ["{}", "SIG-HMAC-SHA256 " + "#" * 64]}


def entry(message: str, authorization: str) -> dict:
    return {"status": sync_course_runs_from_request(_Req(message, authorization), "v1").status}
'''
    return body, prov + " | " + prov2


HEADER = '''"""Generated by realtargets/adv_build.py -- do not edit.
Advisory {cve} ({kind}); {pkg} {ver} ({which}).
Verbatim source: {prov}
"""
'''


def main():
    made = []
    for key, s in SPECS.items():
        for which in ("vuln", "fixed"):
            ver = s[which]
            body, prov = s["build"](ver)
            name = f"rc_adv_{key}_{which}"
            out = HEADER.format(cve=s["cve"], kind=s["kind"], pkg=s["pkg"], ver=ver, which=which, prov=prov)
            out += f'TRACE_PACKAGES = []\nADVISORY = {{"cve": "{s["cve"]}", "pkg": "{s["pkg"]}", "version": "{ver}", "which": "{which}", "kind": "{s["kind"]}"}}\n'
            out += body
            ast.parse(out)
            open(os.path.join(HERE, name + ".py"), "w").write(out)
            made.append(name)
    print("\n".join(made))


if __name__ == "__main__":
    main()
