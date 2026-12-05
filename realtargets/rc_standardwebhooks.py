"""standardwebhooks 1.4.2: Webhook.verify. The timestamp-freshness check is disabled
(patched to accept the fixed timestamp) so the experiment does not depend on the clock."""
import base64
import os
import standardwebhooks.webhooks as sw
from datetime import datetime, timezone
from realtargets._common import ok, denied

SECRET = os.environ.get("RC_SWH_SECRET", "standardwebhooks-secret-2026")
SECRET_ENV = ["RC_SWH_SECRET"]
TRACE_PACKAGES = ["standardwebhooks"]
FIELDS = ["signature"]
TS = 1_796_400_000
sw._verify_timestamp = lambda h: datetime.fromtimestamp(int(h), tz=timezone.utc)  # freeze clock
WH = sw.Webhook(base64.b64encode(SECRET.encode()).decode())
BODY = '{"type":"invoice.paid","id":"evt_1"}'
SEEDS = [[WH.sign("msg_1", datetime.fromtimestamp(TS, tz=timezone.utc), BODY)]]


def entry(signature: str) -> dict:
    headers = {"webhook-id": "msg_1", "webhook-timestamp": str(TS), "webhook-signature": signature}
    try:
        WH.verify(BODY, headers)
        return ok()
    except Exception as e:  # noqa: BLE001
        return denied(e)
