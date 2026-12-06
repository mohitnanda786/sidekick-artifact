"""CVE-2024-39329 (Django 5.0 < 5.0.7): ModelBackend.authenticate() lets an attacker enumerate users
that have an unusable password (no hashing is done for them). Run under Django 5.0.6 (vulnerable)
and 5.0.7 (fixed)."""
import os
from realtargets import _django_env as env

SECRET = os.environ.get("RC_DJ_UNUSABLE_USER", "svc.backup")
SECRET_ENV = ["RC_DJ_UNUSABLE_USER"]
TRACE_PACKAGES = ["django.contrib.auth"]
FIELDS = ["username", "password"]
ALIAS = env.claim()
env.use(ALIAS)
from django.contrib.auth import get_user_model  # noqa: E402
from django.contrib.auth.backends import ModelBackend  # noqa: E402
get_user_model().objects.db_manager(ALIAS).all().delete()  # slot may be reused by a later instance
_u = get_user_model()(username=SECRET)
_u.set_unusable_password()
_u.save(using=ALIAS)
BACKEND = ModelBackend()
SEEDS = [[SECRET, "anything"]]
DIRECT = {"near": [SECRET, "anything"], "far": ["z" + SECRET[1:], "anything"]}


def entry(username: str, password: str) -> dict:
    env.use(ALIAS)
    try:
        u = BACKEND.authenticate(None, username=username, password=password)
    except Exception as e:  # noqa: BLE001
        return {"status": 500, "error": type(e).__name__}
    return {"status": 200 if u else 401}
