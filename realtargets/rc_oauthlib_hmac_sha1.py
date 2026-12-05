"""oauthlib 4.0.1: OAuth 1.0a HMAC-SHA1 signature verification (server side)."""
import os
from oauthlib.common import Request
from oauthlib.oauth1.rfc5849 import signature as sig
from realtargets._common import ok, denied

SECRET = os.environ.get("RC_OAUTHLIB_SECRET", "client-secret-2026")
SECRET_ENV = ["RC_OAUTHLIB_SECRET"]
TRACE_PACKAGES = ["oauthlib"]
FIELDS = ["oauth_signature"]
URI = "https://api.example.com/photos?size=original"
BASE = [("oauth_consumer_key", "key1"), ("oauth_nonce", "n0nce"), ("oauth_signature_method", "HMAC-SHA1"),
        ("oauth_timestamp", "1796400000"), ("oauth_version", "1.0")]


def _mk(signature):
    r = Request(URI, http_method="GET")
    # As in oauthlib's endpoints, request.params excludes oauth_signature
    # (collect_parameters(..., exclude_oauth_signature=True)); the signature travels separately.
    r.params = [("size", "original")] + BASE
    r.signature = signature
    return r


def _expected():
    r = _mk("")
    base = sig.signature_base_string(r.http_method, sig.base_string_uri(r.uri),
                                     sig.normalize_parameters(r.params))
    return sig.sign_hmac_sha1(base, SECRET, "")


SEEDS = [[_expected()]]


def entry(oauth_signature: str) -> dict:
    try:
        return ok() if sig.verify_hmac_sha1(_mk(oauth_signature), SECRET, "") else denied()
    except Exception as e:  # noqa: BLE001
        return denied(e)
