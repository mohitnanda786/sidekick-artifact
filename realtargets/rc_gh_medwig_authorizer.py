"""medwig/serverless-python-custom-authorizer-example@fa019c2, auth.py: API-key authorizer (built-in ==).
The repository hard-codes ACCESS_TOKEN = "123abc"; we set it from the environment."""
import os
from realtargets._ghload import load

SECRET = os.environ.get("RC_MEDWIG_TOKEN", "123abc")
SECRET_ENV = ["RC_MEDWIG_TOKEN"]
FIELDS = ["token"]
SEEDS = [[SECRET]]
MOD = load("medwig_serverless-python-custom-authorizer-example/auth.py")
MOD.ACCESS_TOKEN = SECRET


def entry(token: str) -> dict:
    try:
        r = MOD.handler({"authorizationToken": "Bearer " + token,
                         "methodArn": "arn:aws:execute-api:ap-southeast-2:123456789012:abc/prod/GET/x"}, None)
        return {"effect": r["policyDocument"]["Statement"][0]["Effect"]}
    except Exception as e:  # noqa: BLE001
        return {"error": type(e).__name__}
