"""Deploy selected SideKick benchmark handlers to real AWS Lambda, measure them
remotely through public function URLs, then delete everything.

Run from WSL2 after `aws configure`:
    python3 pc/aws/deploy_and_measure.py            # default: 3000 samples per class
    python3 pc/aws/deploy_and_measure.py --teardown-only

What it creates (all named sidekick-*), in --region (default ap-southeast-2):
  * IAM role  sidekick-lambda-role  (trust: lambda.amazonaws.com; policy: AWSLambdaBasicExecutionRole)
  * Lambda functions  sidekick-<handler>  (python3.12, 1024 MB) with public function URLs
The secrets inside are the benchmark's dummy values. Everything is deleted at the end,
also when the script fails or is interrupted (Ctrl-C).
"""
import argparse
import csv
import io
import json
import os
import platform
import random
import socket
import sys
import time
import zipfile

import boto3
import requests
from botocore.exceptions import ClientError

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
ROLE = "sidekick-lambda-role"
PREFIX = "sidekick-"

# Two input classes per handler. Both classes receive the SAME response from the handler,
# so only response time can tell them apart. "near" shares a long prefix with the secret
# (or names an existing user); "far" shares none.
CASES = {
    "v01_apikey_loop": {"near": ["sk_7Qm2Xc9Lp4R!"], "far": ["xxxxxxxxxxxxxxx"]},
    "v03_user_enum": {"near": ["m.chen", "wrong-password"], "far": ["z.chen", "wrong-password"]},
    "v05_action_gate": {"near": ["rotate-keys", "adm-91c3e7f!"], "far": ["rotate-keys", "xxxxxxxxxxxx"]},
    "v10_zip_all": {"near": ["a7f3c90e1!"], "far": ["xxxxxxxxxx"]},
    "s01_apikey_ct": {"near": ["sk_7Qm2Xc9Lp4R!"], "far": ["xxxxxxxxxxxxxxx"]},
    "s03_user_dummy_hash": {"near": ["m.chen", "wrong-password"], "far": ["z.chen", "wrong-password"]},
}

ENTRY = '''import importlib, json
def handler(event, context):
    body = json.loads(event.get("body") or "{}")
    mod = importlib.import_module("bench." + body["target"])
    out = mod.entry(*body["args"])
    return {"statusCode": 200, "headers": {"content-type": "application/json"},
            "body": json.dumps(out, sort_keys=True)}
'''


def package(target):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("lambda_entry.py", ENTRY)
        for name in ("__init__.py", "_common.py", target + ".py"):
            z.write(os.path.join(ROOT, "bench", name), "bench/" + name)
    return buf.getvalue()


def ensure_role(iam):
    trust = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow",
             "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    try:
        arn = iam.create_role(RoleName=ROLE, AssumeRolePolicyDocument=json.dumps(trust),
                              Description="SideKick timing experiment (temporary)")["Role"]["Arn"]
        iam.attach_role_policy(RoleName=ROLE, PolicyArn="arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole")
        print("created role; waiting 15 s for IAM to propagate")
        time.sleep(15)
    except ClientError as e:
        if e.response["Error"]["Code"] != "EntityAlreadyExists":
            raise
        arn = iam.get_role(RoleName=ROLE)["Role"]["Arn"]
    return arn


def deploy(lam, target, role_arn):
    name = PREFIX + target.replace("_", "-")
    for attempt in range(6):
        try:
            lam.create_function(FunctionName=name, Runtime="python3.12", Role=role_arn,
                                Handler="lambda_entry.handler", Code={"ZipFile": package(target)},
                                MemorySize=1024, Timeout=10, Architectures=["x86_64"],
                                Description="SideKick timing experiment (temporary)")
            break
        except ClientError as e:
            if "role" in str(e).lower() and attempt < 5:  # role not yet assumable
                time.sleep(5)
                continue
            raise
    lam.get_waiter("function_active_v2").wait(FunctionName=name)
    url = lam.create_function_url_config(FunctionName=name, AuthType="NONE")["FunctionUrl"]
    lam.add_permission(FunctionName=name, StatementId="public-url", Action="lambda:InvokeFunctionUrl",
                       Principal="*", FunctionUrlAuthType="NONE")
    lam.add_permission(FunctionName=name, StatementId="public-url-invoke", Action="lambda:InvokeFunction",
                       Principal="*", InvokedViaFunctionUrl=True)
    return name, url


def teardown(lam, iam):
    names = [f["FunctionName"] for p in lam.get_paginator("list_functions").paginate()
             for f in p["Functions"] if f["FunctionName"].startswith(PREFIX)]
    for n in names:
        try:
            lam.delete_function_url_config(FunctionName=n)
        except ClientError:
            pass
        lam.delete_function(FunctionName=n)
        print("deleted", n)
    try:
        iam.detach_role_policy(RoleName=ROLE, PolicyArn="arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole")
        iam.delete_role(RoleName=ROLE)
        print("deleted role", ROLE)
    except ClientError as e:
        if e.response["Error"]["Code"] != "NoSuchEntity":
            raise


def measure(url, target, case, n, warmup, writer, rng):
    s = requests.Session()
    payload = {c: json.dumps({"target": target, "args": a}) for c, a in case.items()}
    expected = None
    for i in range(warmup):
        for c in case:
            r = s.post(url, data=payload[c], timeout=10)
            if expected is None:
                expected = r.text
    order = ["near"] * n + ["far"] * n
    rng.shuffle(order)
    bad = 0
    for i, c in enumerate(order):
        t0 = time.perf_counter_ns()
        r = s.post(url, data=payload[c], timeout=10)
        t1 = time.perf_counter_ns()
        same = r.text == expected
        bad += (not same) or r.status_code != 200
        writer.writerow([target, c, i, t1 - t0, r.status_code, int(same),
                         r.headers.get("x-amzn-requestid", "")])
        if (i + 1) % 1000 == 0:
            print(f"  {target}: {i + 1}/{len(order)}", flush=True)
    return bad


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--region", default="ap-southeast-2")
    ap.add_argument("--samples", type=int, default=3000, help="requests per class per handler")
    ap.add_argument("--warmup", type=int, default=100)
    ap.add_argument("--teardown-only", action="store_true")
    a = ap.parse_args()
    sess = boto3.Session(region_name=a.region)
    lam, iam = sess.client("lambda"), sess.client("iam")
    if a.teardown_only:
        teardown(lam, iam)
        return
    out = os.path.join(ROOT, "results-aws")
    os.makedirs(out, exist_ok=True)
    meta = {"region": a.region, "samples": a.samples, "warmup": a.warmup, "runtime": "python3.12",
            "memory_mb": 1024, "client": platform.platform(), "client_host": socket.gethostname(),
            "start": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "account": sess.client("sts").get_caller_identity()["Account"][-4:]}
    rng = random.Random(2026)
    try:
        role = ensure_role(iam)
        urls = {t: deploy(lam, t, role)[1] for t in CASES}
        print("deployed:", json.dumps(urls, indent=1))
        meta["errors"] = {}
        with open(os.path.join(out, "raw.csv"), "w", newline="") as f:
            w = csv.writer(f)
            w.writerow(["target", "class", "index", "latency_ns", "status", "same_response", "request_id"])
            for t in rng.sample(list(CASES), len(CASES)):
                print("measuring", t, flush=True)
                meta["errors"][t] = measure(urls[t], t, CASES[t], a.samples, a.warmup, w, rng)
                f.flush()
    finally:
        meta["end"] = time.strftime("%Y-%m-%dT%H:%M:%S%z")
        json.dump(meta, open(os.path.join(out, "meta.json"), "w"), indent=1)
        print("tearing down AWS resources...")
        teardown(lam, iam)
    print("done ->", out)


if __name__ == "__main__":
    sys.exit(main())
