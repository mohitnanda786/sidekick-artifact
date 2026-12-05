"""mukulmantosh/ServerlessDemo@f297883, organizations/user/authorizer/app.py: JWT authorizer (PyJWT, HS256)."""
import os
import jwt
from realtargets._ghload import load

SECRET = os.environ.get("RC_SDEMO_SECRET", "serverless-demo-secret-2026-32bytes!")
SECRET_ENV = ["RC_SDEMO_SECRET"]
TRACE_PACKAGES = ["jwt"]
FIELDS = ["token"]
os.environ["SECRET_KEY"] = SECRET
MOD = load("mukulmantosh_ServerlessDemo/organizations/user/authorizer/app.py")
SEEDS = [[jwt.encode({"sub": "u1"}, SECRET, algorithm="HS256")]]


def entry(token: str) -> dict:
    os.environ["SECRET_KEY"] = SECRET  # the handler reads it per call
    try:
        r = MOD.lambda_handler({"authorizationToken": token,
                                "methodArn": "arn:aws:execute-api:ap-southeast-2:123456789012:abc/prod/GET/x"}, None)
        return {"effect": r["policyDocument"]["Statement"][0]["Effect"]}
    except Exception as e:  # noqa: BLE001
        return {"error": type(e).__name__}
