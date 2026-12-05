"""authlib 1.9.11: TemporaryCredential.check_verifier (OAuth 1 verifier; uses built-in ==)."""
import os
from authlib.oauth1.rfc5849.models import TemporaryCredential
from realtargets._common import ok, denied

SECRET = os.environ.get("RC_AUTHLIB_VERIFIER", "verifier8f2c91d04e7b")
SECRET_ENV = ["RC_AUTHLIB_VERIFIER"]
TRACE_PACKAGES = ["authlib"]
FIELDS = ["oauth_verifier"]
CRED = TemporaryCredential(oauth_verifier=SECRET, client_id="c1", oauth_token="t1")
SEEDS = [[SECRET]]


def entry(oauth_verifier: str) -> dict:
    return ok() if CRED.check_verifier(oauth_verifier) else denied()
