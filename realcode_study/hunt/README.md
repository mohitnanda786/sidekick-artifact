# Ecosystem screen (candidate new findings)

1. **Package list.** `top-pypi-packages.min.json` (hugovk/top-pypi-packages, snapshot 2026-12-01; 15,000 packages).
2. **Selection.** Names matching this regex (case-insensitive) were kept, 280 packages, saved in `selected.json`:
   `auth|oauth|jwt|jose|token|webhook|session|login|passw|signature|signing|hmac|otp|totp|apikey|api-key|saml|sso|csrf|secret|credential|basicauth|basic-auth|keycloak|oidc|openid|bearer|captcha|2fa|mfa|signed|itsdangerous|cookie`
3. **Download.** The latest release of each (pure wheel, else sdist, ≤ 30 MB): 274 downloaded, 6 skipped. See `downloaded.json`.
4. **Screen.** The static screen (`realcode_study/screen.py`: `==` matcher + loop detector), keeping hits that have a secret-like operand name and a non-constant other side, and that are outside tests, docs and examples: 82 packages, 398 hits. See `screen_hits.json`.
5. **Triage and confirmation.** Hits were triaged by hand. Three were confirmed with SideKick v2.1 (`realtargets/newfind_build.py`, `results-v4/newfind`).
