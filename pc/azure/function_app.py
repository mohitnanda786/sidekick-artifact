"""Azure Functions (Python v2 model) app exposing selected SideKick benchmark handlers.
POST /api/t/<target> with JSON {"args": [...]} calls bench.<target>.entry(*args)."""
import importlib
import json

import azure.functions as func

ALLOWED = {"v01_apikey_loop", "v03_user_enum", "v05_action_gate", "v10_zip_all",
           "s01_apikey_ct", "s03_user_dummy_hash"}
MODS = {t: importlib.import_module("bench." + t) for t in ALLOWED}
app = func.FunctionApp(http_auth_level=func.AuthLevel.ANONYMOUS)


@app.route(route="t/{target}", methods=["POST"])
def run(req: func.HttpRequest) -> func.HttpResponse:
    mod = MODS.get(req.route_params.get("target"))
    if mod is None:
        return func.HttpResponse("not found", status_code=404)
    out = mod.entry(*req.get_json()["args"])
    return func.HttpResponse(json.dumps(out, sort_keys=True), mimetype="application/json")
