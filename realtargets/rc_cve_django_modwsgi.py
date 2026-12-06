"""CVE-2025-13473 (Django < 5.2.11): django.contrib.auth.handlers.modwsgi.check_password allows user
enumeration by timing. Apache's mod_wsgi answers 401 both for an unknown user (None) and a wrong
password (False); run the same harness under Django 5.2.10 (vulnerable) and 5.2.11 (fixed)."""
import os
from realtargets import _django_env as env

SECRET = os.environ.get("RC_DJ_USER", "m.chen")
SECRET_ENV = ["RC_DJ_USER"]
TRACE_PACKAGES = ["django.contrib.auth"]
FIELDS = ["username", "password"]
ALIAS = env.claim()
env.use(ALIAS)
from django.contrib.auth import get_user_model  # noqa: E402
from django.contrib.auth.handlers import modwsgi  # noqa: E402
get_user_model().objects.db_manager(ALIAS).all().delete()  # slot may be reused by a later instance
get_user_model().objects.db_manager(ALIAS).create_user(SECRET, password="Winter#2026")
SEEDS = [[SECRET, "wrong-password"]]
DIRECT = {"near": [SECRET, "wrong-password"], "far": ["z" + SECRET[1:], "wrong-password"]}


def entry(username: str, password: str) -> dict:
    env.use(ALIAS)
    try:
        ok = modwsgi.check_password({}, username, password)
    except Exception as e:  # noqa: BLE001
        return {"status": 500, "error": type(e).__name__}
    return {"status": 200 if ok else 401}
