"""The web server and its API. Runs behind Caddy, which adds HTTPS."""
import json
import mimetypes
import os
import re
import shutil
import sqlite3
import sys
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from . import agent, ask, brain, connectors, db, docs, hunts, ingest, knowledge, news, playbooks, security

STATIC = Path(__file__).parent / "static"
MAX_UPLOAD = int(os.environ.get("RHINO_MAX_UPLOAD_MB", "300")) * 1024 * 1024
STATUSES = ["Open", "Contained", "Eradicated", "Recovering", "Closed"]
CSP = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; form-action 'none'; frame-ancestors 'none'; base-uri 'none'"
ROUTES = []


class Problem(Exception):
    def __init__(self, code, text):
        super().__init__(text)
        self.code = code


def route(method, pattern):
    def wrap(fn):
        ROUTES.append((method, re.compile(pattern + r"\Z"), fn))
        return fn
    return wrap


def need_case(cid):
    c = db.case(cid)
    if not c:
        raise Problem(404, "There is no such case")
    return c


def need_text(body, key, limit, required=True):
    v = body.get(key)
    v = v.strip() if isinstance(v, str) else ""
    if required and not v:
        raise Problem(400, f"Enter the {key}")
    if len(v) > limit:
        raise Problem(400, f"The {key} is too long")
    return v


def pick(body, key, allowed):
    if body.get(key) not in allowed:
        raise Problem(400, f"Choose a valid {key}")
    return body[key]


def analyst(r):
    return re.sub(r"[^\w .@'-]", "", urllib.parse.unquote(r.headers.get("X-Analyst", "")))[:60].strip() or "Analyst"


# ---- pages of data ----

@route("GET", "/api/home")
def home(r):
    if r.role != "analyst":
        return {"role": r.role, "asks": list_asks(r)}
    return {"role": r.role, "asks": list_asks(r), "cases": db.rows("""SELECT c.id,c.title,c.type,c.severity,c.status,c.created,o.name org,
                (SELECT COUNT(*) FROM findings f WHERE f.case_id=c.id AND f.status!='False positive') findings,
                (SELECT COUNT(*) FROM actions a WHERE a.case_id=c.id AND a.status!='Done' AND a.stage!='improve') todo,
                EXISTS(SELECT 1 FROM jobs j WHERE j.case_id=c.id AND j.status IN ('queued','running')) busy
                FROM cases c JOIN orgs o ON o.id=c.org_id ORDER BY c.created DESC, c.id DESC"""),
            "orgs": [public_org(o) for o in db.rows("SELECT * FROM orgs ORDER BY name")], "types": playbooks.TYPES,
            "connectors": connectors.KINDS, "docs": {k: v[0] for k, v in docs.KINDS.items()}, "statuses": STATUSES,
            "search": connectors.SEARCH, "verdicts": knowledge.VERDICTS}


@route("GET", "/api/news")
def get_news(r):
    return news.view()


@route("GET", "/api/brain")
def brain_status(r):
    return brain.status()


def public_org(o):
    return {"id": o["id"], "name": o["name"], "kind": o["kind"], "brand": o["brand"], "connected": json.loads(o["settings"])}


@route("POST", "/api/orgs")
def add_org(r):
    b = r.json()
    try:
        oid = db.run("INSERT INTO orgs(name,kind,brand) VALUES(?,?,?)", need_text(b, "name", 100), pick(b, "kind", ("client", "employer", "lab")),
                     pick(b, "brand", tuple(docs.BRANDS))).lastrowid
    except sqlite3.IntegrityError:
        raise Problem(409, "An organization with that name already exists") from None
    return {"id": oid}


@route("PUT", r"/api/orgs/(\d+)/connectors/(\w+)")
def set_connector(r, oid, kind):
    if kind not in connectors.KINDS or not db.row("SELECT 1 FROM orgs WHERE id=?", int(oid)):
        raise Problem(404, "There is no such connection")
    connectors.save(int(oid), kind, r.json())
    return {}


@route("DELETE", r"/api/orgs/(\d+)/connectors/(\w+)")
def drop_connector(r, oid, kind):
    if kind not in connectors.KINDS or not db.row("SELECT 1 FROM orgs WHERE id=?", int(oid)):
        raise Problem(404, "There is no such connection")
    connectors.remove(int(oid), kind)
    return {}


@route("POST", r"/api/orgs/(\d+)/connectors/(\w+)/test")
def test_connector(r, oid, kind):
    if kind not in connectors.SEARCH:
        raise Problem(400, "Threat intelligence is tested by checking an indicator in a case")
    query = {"defender": "DeviceInfo | take 1", "sentinel": "Heartbeat | take 1"}.get(kind, "*")
    n = len(connectors.search(int(oid), kind, query, 7))
    return {"text": f"Connected. The test search returned {n} result{'s' if n != 1 else ''}."}


@route("POST", "/api/cases")
def add_case(r):
    b = r.json()
    if not isinstance(b.get("org"), int) or not db.row("SELECT 1 FROM orgs WHERE id=?", b["org"]):
        raise Problem(400, "Choose an organization")
    kind = pick(b, "type", tuple(playbooks.TYPES)) if b.get("type") else "other"
    cid = db.new_case(b["org"], need_text(b, "title", 200), need_text(b, "description", 8000, False), analyst(r))
    db.run("UPDATE cases SET type=? WHERE id=?", kind, cid)
    if kind != "other":
        agent.save_review(cid, manual=["type"])
    agent.set_playbook(cid, kind)
    return {"id": cid}


def need_ask(r, aid):
    row = db.row("SELECT * FROM asks WHERE id=?", int(aid))
    if not row or (r.role != "analyst" and row["owner"] != security.owner(r.cookie())):
        raise Problem(404, "There is no such question")
    return row


ASK = r"/api/asks/(\d{1,12})"
ASK_ONLY = re.compile(r"/api/(home|brain|asks(/\d{1,12}(/(again|chat|stop))?)?)\Z")  # all that the Ask-only sign-in may reach


def list_asks(r):
    if r.role == "analyst":
        return db.rows("SELECT id,time,analyst,substr(question,1,160) question FROM asks ORDER BY id DESC LIMIT 15")
    return db.rows("SELECT id,time,analyst,substr(question,1,160) question FROM asks WHERE owner=? ORDER BY id DESC LIMIT 15", security.owner(r.cookie()))


@route("POST", "/api/asks")
def add_ask(r):
    text, mine = need_text(r.json(), "question", 8000), security.owner(r.cookie())
    if db.row("SELECT 1 FROM asks a JOIN jobs j ON j.case_id='ASK-'||a.id WHERE a.owner=? AND j.status IN ('queued','running')", mine):
        raise Problem(400, "Rhino is still working on your last question. Wait for it, or stop it first")
    aid = db.run("INSERT INTO asks(time,analyst,owner,question) VALUES(?,?,?,?)", db.now(), analyst(r), mine, text).lastrowid
    agent.start(f"ASK-{aid}", "ask")
    return {"id": aid}


@route("GET", ASK)
def get_ask(r, aid):
    row = need_ask(r, aid)
    key = f"ASK-{row['id']}"
    job = db.row("SELECT status,progress FROM jobs WHERE case_id=? ORDER BY id DESC LIMIT 1", key)
    if job:
        job["progress"] = json.loads(job["progress"])
    return {**ask.view(row), "job": job, "messages": db.rows("SELECT role,content FROM messages WHERE case_id=? ORDER BY id", key)}


@route("POST", ASK + "/again")
def ask_again(r, aid):
    """Ask the model, also when a written guide answered first."""
    row = need_ask(r, aid)
    job = agent.start(f"ASK-{row['id']}", "ask", {"own": True})
    return {"job": job}


@route("POST", ASK + "/chat")
def ask_more(r, aid):
    return send_message(f"ASK-{need_ask(r, aid)['id']}", need_text(r.json(), "message", 4000))


@route("POST", ASK + "/stop")
def ask_stop(r, aid):
    return stop_job(f"ASK-{need_ask(r, aid)['id']}")


@route("POST", ASK + "/case")
def ask_to_case(r, aid):
    row, cid = need_ask(r, aid), str(r.json().get("case"))
    c = need_case(cid)
    if c["status"] == "Closed":
        raise Problem(400, "That case is closed. Reopen it first")
    for key, text in ((cid, "Rhino is working on that case. Try again when he is done"), (f"ASK-{row['id']}", "Rhino is still answering this question. Try again when he is done")):
        if db.row("SELECT 1 FROM jobs WHERE case_id=? AND status IN ('queued','running')", key):
            raise Problem(400, text)
    return {"id": cid, "evidence": ask.attach(c, row, analyst(r))}


@route("DELETE", ASK)
def drop_ask(r, aid):
    key = f"ASK-{need_ask(r, aid)['id']}"
    if db.row("SELECT 1 FROM jobs WHERE case_id=? AND status IN ('queued','running')", key):
        raise Problem(400, "Stop Rhino first")
    for table in ("messages", "jobs", "log"):
        db.run(f"DELETE FROM {table} WHERE case_id=?", key)
    db.run("DELETE FROM asks WHERE id=?", int(aid))
    return {}


def stop_job(key):
    j = db.row("SELECT id FROM jobs WHERE case_id=? AND status IN ('queued','running')", key)
    if j:
        agent.stop(j["id"])
    return {}


def send_message(key, text):
    # Saved first, because the worker may read it at once
    mid = db.run("INSERT INTO messages(case_id,time,role,content) VALUES(?,?,'analyst',?)", key, db.now(), text).lastrowid
    try:
        return {"job": agent.start(key, "chat")}
    except ValueError:
        db.run("DELETE FROM messages WHERE id=?", mid)
        raise


CASE = r"/api/cases/(IR-\d{4}-\d{3,})"


@route("GET", CASE)
def get_case(r, cid):
    c = need_case(cid)
    q = lambda sql: db.rows(sql, cid)
    f = q("SELECT * FROM findings WHERE case_id=?")
    f.sort(key=lambda x: (x["status"] == "False positive", -hunts.SEV[x["severity"]], x["id"]))
    job = db.row("SELECT * FROM jobs WHERE case_id=? ORDER BY id DESC LIMIT 1", cid)
    if job:
        job["progress"] = json.loads(job["progress"])
    conf = json.loads(db.row("SELECT settings FROM orgs WHERE id=?", c["org_id"])["settings"])
    return {"case": c, "findings": f, "job": job, "guide": knowledge.guide(c["type"]),
            "stop": knowledge.stop_signs(f) if c["status"] == "Open" else [], "timeline": docs.timeline(cid), "connected": sorted(conf),
            "evidence": q("SELECT * FROM evidence WHERE case_id=? ORDER BY id"),
            "iocs": q("SELECT * FROM iocs WHERE case_id=? ORDER BY flagged DESC,id LIMIT 500"),
            "hunts": q("SELECT * FROM hunts WHERE case_id=? ORDER BY hits IS NULL DESC, hits DESC, id"),
            "actions": q("SELECT * FROM actions WHERE case_id=? ORDER BY id"),
            "documents": q("SELECT * FROM documents WHERE case_id=? ORDER BY id DESC"),
            "messages": q("SELECT * FROM messages WHERE case_id=? ORDER BY id"),
            "log": q("SELECT * FROM log WHERE case_id=? ORDER BY id DESC LIMIT 100"),
            "events": db.row("SELECT COUNT(*) n FROM events WHERE case_id=?", cid)["n"]}


@route("PATCH", CASE)
def edit_case(r, cid):
    c, b = need_case(cid), r.json()
    manual = set(c["review"].get("manual", []))
    changes = []
    r2 = c["review"]
    if "verdict" in b:
        r2["verdict"] = pick(b, "verdict", tuple(knowledge.VERDICTS))
    if "verdict_reason" in b:
        r2["verdict_reason"] = need_text(b, "verdict_reason", 4000, False)
    if b.get("status", c["status"]) == "Closed" and (problem := knowledge.close_problem(r2.get("verdict"), r2.get("verdict_reason"))):
        raise Problem(400, problem)
    if "verdict" in b or "verdict_reason" in b:
        agent.save_review(cid, **{k: r2[k] for k in ("verdict", "verdict_reason") if k in b})
        changes.append(f"verdict {r2['verdict']}" if "verdict" in b else "reason for the verdict edited")
    if "status" in b:
        s = pick(b, "status", STATUSES)
        db.run("UPDATE cases SET status=?, closed=? WHERE id=?", s, db.now() if s == "Closed" else None, cid)
        changes.append(f"status {s}")
    if "severity" in b:
        db.run("UPDATE cases SET severity=? WHERE id=?", pick(b, "severity", agent.SEVERITIES), cid)
        manual.add("severity")
        changes.append(f"severity {b['severity']}")
    if "type" in b:
        db.run("UPDATE cases SET type=? WHERE id=?", pick(b, "type", tuple(playbooks.TYPES)), cid)
        manual.add("type")
        agent.set_playbook(cid, b["type"])
        changes.append(f"type {playbooks.TYPES[b['type']]}")
    if "summary" in b:
        db.run("UPDATE cases SET summary=? WHERE id=?", need_text(b, "summary", 8000, False), cid)
        changes.append("summary edited")
    texts = [k for k in ("narrative", "executive_summary", "root_cause", "impact") if k in b]
    if texts:
        agent.save_review(cid, **{k: need_text(b, k, 20000, False) for k in texts})
        changes.append(", ".join(texts).replace("_", " ") + " edited")
    if "drop_check" in b:
        agent.save_review(cid, to_check=[x for x in c["review"].get("to_check", []) if x != b["drop_check"]])
        changes.append("suspected cause settled: " + need_text(b, "drop_check", 2000)[:200])
    agent.save_review(cid, manual=sorted(manual))
    db.note(cid, analyst(r), "Case updated: " + ", ".join(changes))
    return {}


@route("POST", CASE + "/evidence")
def add_evidence(r, cid):
    need_case(cid)
    name = urllib.parse.unquote(r.headers.get("X-File-Name", ""))
    source = urllib.parse.unquote(r.headers.get("X-Source", ""))[:200].strip() or "Uploaded by the analyst"
    data = r.body(MAX_UPLOAD)
    if not name or not data:
        raise Problem(400, "The file is empty or has no name")
    return {"id": ingest.add(cid, name, data, source, analyst(r))}


@route("GET", CASE + r"/evidence/(E-\d+)")
def get_evidence(r, cid, eid):
    e = db.row("SELECT * FROM evidence WHERE case_id=? AND id=?", cid, eid)
    if not e:
        raise Problem(404, "There is no such evidence")
    db.run("INSERT INTO custody(case_id,ev_id,time,actor,action) VALUES(?,?,?,?,?)", cid, eid, db.now(), "Signed-in analyst", "Copy downloaded")
    r.send_file(db.case_dir(cid) / "evidence" / f"{eid}_{e['name']}", f"{eid}_{e['name']}")


@route("POST", CASE + "/verify")
def verify(r, cid):
    need_case(cid)
    bad = ingest.verify(cid)
    n = db.row("SELECT COUNT(*) n FROM evidence WHERE case_id=?", cid)["n"]
    text = f"These files changed or are missing: {', '.join(bad)}" if bad else f"All {n} evidence files match their original hash"
    db.note(cid, analyst(r), "Evidence check: " + text)
    return {"ok": not bad, "text": text}


@route("GET", CASE + "/events")
def find_events(r, cid):
    need_case(cid)
    a = {k: v[0] for k, v in urllib.parse.parse_qs(r.query).items()}
    if re.fullmatch(r"\s*EV\d{1,15}\s*", a.get("text", "")):
        found = db.rows("SELECT * FROM events WHERE case_id=? AND id=?", cid, int(a["text"].strip()[2:]))
        total = len(found)
    else:
        total, found = agent.search_events(cid, a, 200)
    return {"total": total, "events": [{**e, "meaning": knowledge.meaning(e["detail"])} for e in found]}


@route("PATCH", CASE + r"/findings/(F-\d+)")
def edit_finding(r, cid, fid):
    s = pick(r.json(), "status", ("New", "Confirmed", "False positive"))
    if not db.run("UPDATE findings SET status=? WHERE case_id=? AND id=?", s, cid, fid).rowcount:
        raise Problem(404, "There is no such finding")
    db.note(cid, analyst(r), f"{fid} marked {s}")
    return {}


@route("POST", CASE + "/actions")
def add_action(r, cid):
    need_case(cid)
    b = r.json()
    return {"id": db.add_numbered("actions", "A", cid, stage=pick(b, "stage", tuple(docs.STAGE)), text=need_text(b, "text", 600), owner=need_text(b, "owner", 80, False), source="Analyst")}


@route("PATCH", CASE + r"/actions/(A-\d+)")
def edit_action(r, cid, aid):
    b = r.json()
    if not db.row("SELECT 1 FROM actions WHERE case_id=? AND id=?", cid, aid):
        raise Problem(404, "There is no such action")
    if "status" in b:
        s = pick(b, "status", ("To do", "In progress", "Done", "Not needed"))
        db.run("UPDATE actions SET status=?, done_at=? WHERE case_id=? AND id=?", s, db.now() if s == "Done" else None, cid, aid)
        db.note(cid, analyst(r), f"{aid} {s}")
    if "owner" in b:
        db.run("UPDATE actions SET owner=? WHERE case_id=? AND id=?", need_text(b, "owner", 80, False), cid, aid)
    return {}


@route("POST", CASE + r"/iocs/(\d+)/check")
def check_ioc(r, cid, i):
    c = need_case(cid)
    text = connectors.lookup(c, int(i))
    db.note(cid, analyst(r), "Indicator checked: " + text[:300])
    return {"text": text}


@route("POST", CASE + "/query")
def query(r, cid):
    c, b = need_case(cid), r.json()
    ev, n = connectors.query_case(c, pick(b, "source", tuple(connectors.SEARCH)), need_text(b, "query", 8000), 30, analyst(r), "Analyst's search")
    return {"text": f"{n} results saved as {ev}" if n else "The search found nothing"}


@route("POST", CASE + "/run")
def run(r, cid):
    need_case(cid)
    return {"job": agent.start(cid, pick(r.json(), "kind", ("triage", "hunt", "investigate", "postmortem", "full")))}


@route("POST", CASE + "/stop")
def stop(r, cid):
    return stop_job(cid)


@route("POST", CASE + "/chat")
def chat(r, cid):
    need_case(cid)
    return send_message(cid, need_text(r.json(), "message", 4000))


@route("POST", CASE + "/documents")
def make_docs(r, cid):
    need_case(cid)
    b = r.json()
    kinds = list(docs.KINDS) if b.get("kind") == "all" else [pick(b, "kind", tuple(docs.KINDS))]
    final = b.get("final") is True
    names = [docs.create(cid, k, final) for k in kinds]
    db.note(cid, analyst(r), f"{'Approved' if final else 'Created'}: {', '.join(names)}"[:900])
    return {"files": names}


@route("GET", CASE + r"/documents/(\d+)")
def get_doc(r, cid, did):
    d = db.row("SELECT * FROM documents WHERE case_id=? AND id=?", cid, int(did))
    if not d:
        raise Problem(404, "There is no such document")
    r.send_file(db.case_dir(cid) / "documents" / d["file"], d["file"])


@route("GET", CASE + "/export")
def export(r, cid):
    need_case(cid)
    r.send_file(docs.bundle(cid), f"{cid} case file.zip")


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version, sys_version = "Rhino", ""
    timeout = 120

    def log_message(self, fmt, *args):  # the path can hold search words from a case, so leave out the query
        sys.stderr.write(f"{db.now()} {self.command} {self.path.split('?')[0][:200]} {args[1] if len(args) > 1 else ''}\n")

    def head(self, code, kind, length, extra=()):
        self.send_response(code)
        for k, v in (("Content-Type", kind), ("Content-Length", str(length)), ("Content-Security-Policy", CSP), ("X-Content-Type-Options", "nosniff"),
                     ("Referrer-Policy", "no-referrer"), ("Cache-Control", "no-store"), *extra):
            self.send_header(k, v)
        self.end_headers()
        self.sent = True

    def reply(self, code, obj, extra=()):
        data = json.dumps(obj, ensure_ascii=False).encode("utf-8", "replace")
        self.head(code, "application/json; charset=utf-8", len(data), extra)
        if self.command != "HEAD":
            self.wfile.write(data)

    def send_file(self, path, name):
        if not path.exists():
            raise Problem(404, "The file is missing from storage")
        quoted = urllib.parse.quote(name)
        self.head(200, "application/octet-stream", path.stat().st_size, [("Content-Disposition", f"attachment; filename*=UTF-8''{quoted}")])
        with path.open("rb") as f:
            shutil.copyfileobj(f, self.wfile)

    def body(self, limit):
        try:
            n = int(self.headers.get("Content-Length", ""))
        except ValueError:
            self.close_connection = True
            raise Problem(411, "The request has no length") from None
        if n < 0 or n > limit:
            self.close_connection = True
            raise Problem(413, f"That is larger than the {limit // 1024 // 1024 or 1} MB limit")
        self.read_body = True
        return self.rfile.read(n)

    def json(self):
        try:
            b = json.loads(self.body(1024 * 1024) or b"{}")
        except ValueError:
            raise Problem(400, "That request could not be read") from None
        if not isinstance(b, dict):
            raise Problem(400, "That request could not be read")
        return b

    def cookie(self):
        m = re.search(r"(?:^|;\s*)rhino=([\w-]+)", self.headers.get("Cookie", ""))
        return m.group(1) if m else ""

    def handle_any(self):
        self.sent = self.read_body = False
        path, _, self.query = self.path.partition("?")
        try:
            self.dispatch(urllib.parse.unquote(path))
        except Problem as e:
            self.fail(e.code, str(e))
        except (ValueError, connectors.ConnectorError) as e:
            self.fail(400, str(e))
        except (BrokenPipeError, ConnectionResetError, TimeoutError):
            self.close_connection = True
        except Exception:
            import traceback
            traceback.print_exc()
            self.fail(500, "Something went wrong inside Rhino. See docker compose logs rhino.")
        if not self.read_body and self.headers.get("Content-Length", "0") != "0":
            self.close_connection = True

    def fail(self, code, text):
        if self.sent:
            self.close_connection = True
            return
        size = self.headers.get("Content-Length", "")
        if not self.read_body and size.isdigit() and int(size) <= 65536:  # closing on unread data can lose the message
            self.rfile.read(int(size))
            self.read_body = True
        self.reply(code, {"error": text})

    def dispatch(self, path):
        method = self.command
        if method == "GET" and path == "/healthz":
            return self.reply(200, {"ok": True})
        if not path.startswith("/api/"):
            return self.static(path)
        # Browsers cannot add this header from another site, so it stops forged requests
        if method != "GET" and self.headers.get("X-Rhino") != "1":
            raise Problem(403, "This request did not come from Rhino's own page")
        secure = "" if os.environ.get("RHINO_INSECURE_COOKIE") == "1" else "; Secure"
        if method == "POST" and path == "/api/login":
            address = self.headers.get("X-Real-IP") or self.client_address[0]
            try:
                token = security.login(str(self.json().get("password", "")), address)
            except PermissionError as e:
                raise Problem(429, str(e)) from None
            if not token:
                raise Problem(401, "Wrong password")
            return self.reply(200, {}, [("Set-Cookie", f"rhino={token}; Path=/; HttpOnly; SameSite=Strict; Max-Age={security.SESSION_HOURS * 3600}{secure}")])
        self.role = security.role(self.cookie())
        if not self.role:
            raise Problem(401, "Please sign in")
        if method == "POST" and path == "/api/logout":
            security.logout(self.cookie())
            return self.reply(200, {}, [("Set-Cookie", f"rhino=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0{secure}")])
        if self.role != "analyst" and not ASK_ONLY.match(path):
            raise Problem(403, "This sign-in can only ask Rhino questions")
        for m, pattern, fn in ROUTES:
            hit = m == method and pattern.match(path)
            if hit:
                out = fn(self, *hit.groups())
                return None if self.sent else self.reply(200, out if out is not None else {})
        raise Problem(404, "Not found")

    def static(self, path):
        name = "index.html" if path == "/" else path.lstrip("/")
        if self.command != "GET" or not re.fullmatch(r"[\w-]+\.(html|js|css|png|jpg)", name) or not (STATIC / name).is_file():
            raise Problem(404, "Not found")
        data = (STATIC / name).read_bytes()
        kind = {"js": "text/javascript", "html": "text/html", "css": "text/css"}.get(name.rsplit(".", 1)[1])
        self.head(200, f"{kind}; charset=utf-8" if kind else mimetypes.guess_type(name)[0], len(data))
        self.wfile.write(data)

    do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = handle_any


def main():
    try:
        security.check_config()
    except RuntimeError as e:
        sys.exit(str(e))
    db.init()
    agent.run_workers()
    news.start()
    address = (os.environ.get("RHINO_BIND", "0.0.0.0"), int(os.environ.get("RHINO_PORT", "8080")))
    server = ThreadingHTTPServer(address, Handler)
    server.daemon_threads = True
    print(f"Rhino is ready on port {address[1]}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
