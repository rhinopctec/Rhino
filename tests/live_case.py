"""Works the sample incident on a running Rhino with a real model. Usage: python live_case.py https://localhost:8447
Reads RHINO_PASSWORD from the environment. Certificate checks are off, so use it against your own test server only."""
import json
import os
import ssl
import sys
import time
import urllib.request
from pathlib import Path

BASE, COOKIE = sys.argv[1].rstrip("/"), ""
CTX = ssl._create_unverified_context()


def call(method, path, body=None, raw=None, **headers):
    global COOKIE
    data = raw if raw is not None else json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(BASE + path, data, {"X-Rhino": "1", "X-Analyst": "Live%20test", "Cookie": COOKIE, **{k.replace("_", "-"): v for k, v in headers.items()}}, method=method)
    with urllib.request.urlopen(req, timeout=60, context=CTX) as r:
        if r.headers.get("Set-Cookie"):
            COOKIE = r.headers["Set-Cookie"].split(";")[0]
        return r.read()


def work(cid):
    shown = 0
    while True:
        s = json.loads(call("GET", f"/api/cases/{cid}"))
        for line in s["job"]["progress"][shown:]:
            print("  ", line["time"][11:19], line["text"], flush=True)
        shown = len(s["job"]["progress"])
        if s["job"]["status"] not in ("queued", "running"):
            return s
        time.sleep(3)


call("POST", "/api/login", {"password": os.environ["RHINO_PASSWORD"]})
print("Model:", call("GET", "/api/brain").decode())
asked = []
for q in ("My phone keeps asking me to approve a sign-in and I am not signing in anywhere. It started this morning. Should I just press yes?",
          "My work email stopped on my phone after I changed my password yesterday. It still works on my computer.",
          "The sound on my laptop stopped working during a video call this morning. The other people could still hear me.",
          "My second monitor went black after I moved my desk. The laptop screen still works."):  # no written answer, so the model must think
    start = time.time()
    aid = json.loads(call("POST", "/api/asks", {"question": q}))["id"]
    while (a := json.loads(call("GET", f"/api/asks/{aid}")))["job"]["status"] in ("queued", "running"):
        time.sleep(3)
    asked.append(a["answer"])
    print(f"\nASK RHINO, {time.time() - start:.0f} s: {q}\n{json.dumps(a['answer'], indent=1)}\n", flush=True)
org = json.loads(call("POST", "/api/orgs", {"name": f"Live test {time.time():.0f}", "kind": "lab", "brand": "rhinopctec"}))["id"]
cid = json.loads(call("POST", "/api/cases", {"org": org, "title": "Odd MFA prompts on the finance mailbox", "description": "Dana got MFA prompts she did not start. A supplier then called about new bank details."}))["id"]
for p in sorted((Path(__file__).parent.parent / "samples").iterdir()):
    if p.suffix in (".eml", ".csv", ".json"):
        call("POST", f"/api/cases/{cid}/evidence", raw=p.read_bytes(), X_File_Name=p.name)
start = time.time()
call("POST", f"/api/cases/{cid}/run", {"kind": "full"})
s = work(cid)
print(f"Full case: {s['job']['status']} in {time.time() - start:.0f} s")
c, r = s["case"], s["case"]["review"]
print(f"\nType {c['type']}, severity {c['severity']}\n\nSUMMARY\n{c['summary']}\n\nNARRATIVE\n{r.get('narrative')}\n\nROOT CAUSE\n{r.get('root_cause')}\n\nEXECUTIVE SUMMARY\n{r.get('executive_summary')}")
print("\nRHINO'S FINDINGS", [f["title"] for f in s["findings"] if f["source"] == "Rhino"])
call("POST", f"/api/cases/{cid}/chat", {"message": "Which address did the attacker use, and what did they change in the mailbox?"})
s2 = work(cid)
print("\nCHAT\n" + s2["messages"][-1]["content"])
out = Path("live-output")
out.mkdir(exist_ok=True)
(out / "case.zip").write_bytes(call("GET", f"/api/cases/{cid}/export"))
ok = all(asked) and asked[1].get("guide") == "mail_password" and asked[2].get("guide") == "sound" and not asked[3].get("guide") and "could be an attack" in asked[0]["opinion"] and not asked[0]["steps"] and s["job"]["status"] == "done" and c["severity"] == "Critical" and c["type"] in ("bec", "account") and len(s["documents"]) == 12 and "203.0.113.50" in s2["messages"][-1]["content"]
sys.exit(0 if ok else "The live case did not meet the checks")
