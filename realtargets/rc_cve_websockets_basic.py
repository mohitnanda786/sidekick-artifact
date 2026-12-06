"""CVE-2021-33880 (websockets < 9.1): HTTP Basic Auth password compared with ==.
Run under websockets 9.0.2 (vulnerable) and 9.1 (fixed)."""
import os
from websockets.legacy.auth import basic_auth_protocol_factory

SECRET = os.environ.get("RC_WS_PASSWORD", "s3cr3t-pa55word")
SECRET_ENV = ["RC_WS_PASSWORD"]
TRACE_PACKAGES = ["websockets"]
FIELDS = ["username", "password"]
_CHECK = basic_auth_protocol_factory(realm="r", credentials=("admin", SECRET)).keywords["check_credentials"]
SEEDS = [["admin", SECRET]]
DIRECT = {"near": ["admin", SECRET[:-1] + ("y" if SECRET[-1] != "y" else "z")], "far": ["admin", "x" * len(SECRET)]}


def entry(username: str, password: str) -> dict:
    coro = _CHECK(username, password)
    try:
        coro.send(None)
    except StopIteration as stop:
        return {"status": 200 if stop.value else 401}
    finally:
        coro.close()
    return {"status": 500}
