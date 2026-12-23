"""Turn and fail count when no job opens, and when a job is cut off.

The AI call is replaced. No live job, no key, no network.
"""

import importlib.util
import json
import os
import shutil
import socketserver
import sys
import tempfile
import threading
import time
import urllib.request
from http.server import HTTPServer

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)
folder = tempfile.mkdtemp(prefix="og-l6b-")
os.environ["DATA_DIR"] = folder
os.environ.pop("LIGHTCHAIN_PRIVATE_KEY", None)

spec = importlib.util.spec_from_file_location(
    "orcaguard_l6b_turns", os.path.join(ROOT, "orcaguard-server.py"))
mod = importlib.util.module_from_spec(spec)
sys.modules["orcaguard_l6b_turns"] = mod
spec.loader.exec_module(mod)

mod.get_aivm_client = lambda: object()
kind = {"name": "nojob"}


def run_inference(prompt):
    if kind["name"] == "nojob":
        raise RuntimeError("no worker is running gemma4:26b at the moment")
    raise RuntimeError("AI check failed")


mod.run_inference = run_inference


class Server(socketserver.ThreadingMixIn, HTTPServer):
    daemon_threads = True


httpd = Server(("127.0.0.1", 0), mod.Handler)
port = httpd.server_address[1]
threading.Thread(target=httpd.serve_forever, daemon=True).start()


def counts():
    path = os.path.join(folder, "free-limit.json")
    with open(path, encoding="utf-8") as fh:
        rec = json.load(fh)
    used = fails = 0
    for person in rec["visitors"].values():
        used += int(person.get("used") or 0)
        fails += int(person.get("fails") or 0)
    return int(rec["app"]), used, fails


def ask(question):
    raw = json.dumps({"question": question}).encode()
    req = urllib.request.Request(
        "http://127.0.0.1:%d/api/ask" % port,
        data=raw,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=10) as res:
        body = json.loads(res.read().decode())
    job_id = body["jobId"]
    deadline = time.time() + 10
    while time.time() < deadline:
        req = urllib.request.Request(
            "http://127.0.0.1:%d/api/job?id=%s" % (port, job_id))
        with urllib.request.urlopen(req, timeout=10) as res:
            job = json.loads(res.read().decode())
        if job.get("status") in ("done", "error"):
            return job
        time.sleep(0.02)
    raise SystemExit("job did not finish")


try:
    job = ask("is this address a scam")
    if job.get("status") != "error":
        raise SystemExit("nojob status %s" % job.get("status"))
    got = counts()
    if got != (0, 0, 0):
        raise SystemExit("nojob counts %s" % (got,))
    kind["name"] = "cut"
    job = ask("is this site a scam")
    if job.get("status") != "error" or job.get("error") != "AI check failed.":
        raise SystemExit("cut %s %s" % (job.get("status"), job.get("error")))
    got = counts()
    if got != (1, 0, 1):
        raise SystemExit("cut counts %s" % (got,))
    if os.path.isdir(os.path.join(ROOT, ".data")):
        raise SystemExit(".data was created")
    print("L6B TURNS nojob 0,0,0 cut 1,0,1")
finally:
    httpd.shutdown()
    shutil.rmtree(folder, ignore_errors=True)
    os.environ.pop("DATA_DIR", None)
