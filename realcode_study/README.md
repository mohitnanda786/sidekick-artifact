# Real-code study

## Corpus A: PyPI packages (systematic)
- Source: `hugovk/top-pypi-packages` at commit 5993325 (data updated 2026-12-01), top 5,000 packages.
- Inclusion: project name matches
  `webhook|signature|signing|jwt|jose|otp|totp|hotp|hmac|apikey|api-key|api_key|auth|password|passlib|bcrypt|token|itsdangerous|nacl|crypto`
  (88 packages, `pypi_candidates.txt`), latest release downloaded with `pip download --no-deps`.
- Static screen (`screen.py`): equality comparisons whose operands look secret-derived, early-exit
  comparison loops, and uses of constant-time helpers. Every flagged site in server-side packages was
  reviewed by hand. Classification with reasons and evidence: `pypi_classification.csv`.
- Dynamic analysis: harnesses in `../realtargets/rc_*.py` for the server-side verification paths that
  run standalone (PyJWT, python-jose, joserfc, jwcrypto, itsdangerous, pyotp, passlib,
  standardwebhooks, oauthlib, authlib OAuth 1 verifier, django-otp TOTP).

## Corpus B: public Lambda handlers on GitHub
Found via GitHub topic pages (`api-gateway-custom-authorizer`, `lambda-authorizer`, Python filter) and
web search for Python Lambda authorizers; 8 repositories cloned. Runnable on a current Python and
containing a secret check: medwig/serverless-python-custom-authorizer-example, rswift/sturdy-dollop,
mukulmantosh/ServerlessDemo (authorizer). Excluded: awslabs blueprint (no secret), approov (vendored
PyJWT 1.4.2 fails to import on Python >= 3.10), nprapps and SungardAS (Python 2 only),
michaelruocco (missing `jwt_auth_handler` dependency). `../realtargets/fetch_gh.sh` fetches the
analysed commits.

Harness changes to third-party code are limited to replacing hard-coded secrets with a value from
the environment (medwig, rswift) and freezing the clock (standardwebhooks timestamp check;
fixed `for_time`/`time` for the TOTP libraries).
