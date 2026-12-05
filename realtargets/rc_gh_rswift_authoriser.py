"""rswift/sturdy-dollop@eb27272, authoriser/lambda_function.py: HTTP API authoriser (built-in ==).
The literal "correct-horse:battery/staple" is replaced by a value from the environment."""
import logging
import os
from realtargets._ghload import load

logging.disable(logging.CRITICAL)
SECRET = os.environ.get("RC_RSWIFT_TOKEN", "correct-horse:battery/staple")
SECRET_ENV = ["RC_RSWIFT_TOKEN"]
FIELDS = ["token"]
SEEDS = [[SECRET]]
MOD = load("rswift_sturdy-dollop/authoriser/lambda_function.py",
           replace={'"correct-horse:battery/staple"': repr(SECRET)})


class _Ctx:
    function_name, function_version = "authoriser", "1"


def entry(token: str) -> dict:
    try:
        r = MOD.lambda_handler({"headers": {"authorization": token}}, _Ctx())
        return {"isAuthorized": r["isAuthorized"]}
    except Exception as e:  # noqa: BLE001
        return {"error": type(e).__name__}
