"""CVE-2026-49265 (oauthlib 3.0.0 < 4.0.0): PKCE "plain" challenge compared with ==.
Run under oauthlib 3.3.1 (vulnerable) and 4.0.0 (fixed)."""
import os
from oauthlib.oauth2.rfc6749.grant_types import authorization_code as ac

SECRET = os.environ.get("RC_PKCE_CHALLENGE", "dBjftJeZ4CVPmB92K27uhbUJU1p1rwW1gFWFOEjXk")
SECRET_ENV = ["RC_PKCE_CHALLENGE"]
TRACE_PACKAGES = ["oauthlib"]
FIELDS = ["code_verifier"]
SEEDS = [[SECRET]]
DIRECT = {"near": [SECRET[:-1] + ("y" if SECRET[-1] != "y" else "z")], "far": ["x" * len(SECRET)]}


def entry(code_verifier: str) -> dict:
    return {"status": 200 if ac.code_challenge_method_plain(code_verifier, SECRET) else 401}
