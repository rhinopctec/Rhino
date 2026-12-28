"""Turns evidence files into searchable events and indicators.

Originals are stored untouched and hashed. Everything parsed from them is attacker-influenced data."""
import csv
import email
import email.policy
import hashlib
import io
import ipaddress
import json
import re
import zipfile
from datetime import datetime, timezone
from email.utils import parseaddr, parsedate_to_datetime

from . import db

MAX_EVENTS = 200_000
MAX_ZIP_FILES = 500
MAX_ZIP_BYTES = 1_000_000_000
RAW_LIMIT = 8000

FIELDS = {  # normalised column names, best match first
    "time": ["timegenerated", "timestamp", "createddatetime", "createddateutc", "createddate", "creationtime", "creationdate", "eventtime", "timecreated",
             "systemtime", "timeutc", "dateutc", "datetime", "utctime", "time", "date", "lastwritetime", "created"],
    "user": ["userprincipalname", "userid", "userids", "accountupn", "targetusername", "accountname", "subjectusername",
             "username", "initiatedbyuseruserprincipalname", "user", "account", "owner", "sourceuser", "recipientaddress"],
    "ip": ["clientip", "clientipaddress", "ipaddress", "sourceip", "sourceipaddress", "srcip", "remoteip", "remoteaddress",
           "callingipaddress", "callerip", "ip", "senderipv4", "datasrcip"],
    "host": ["devicename", "computername", "computer", "hostname", "host", "agentname", "devicedetaildisplayname",
             "workstationname", "machine"],
    "action": ["operation", "operationname", "actiontype", "activitydisplayname", "ruledescription", "eventname", "eventid", "action",
               "activity", "event", "name"],
}
IP4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?!\d|\.\d)")
URL = re.compile(r"https?://[^\s\"'<>\\)\]}]{4,500}", re.I)
SHA256 = re.compile(r"\b[a-fA-F0-9]{64}\b")
EMAIL = re.compile(r"\b[\w.+-]+@[\w-]+(?:\.[\w-]+)+\b")


def norm(name):
    return re.sub(r"[^a-z0-9]", "", str(name).lower())


def parse_time(value):
    """ISO UTC string or None. Times without a zone are taken as UTC."""
    if value in (None, ""):
        return None
    s = str(value).strip()
    m = re.fullmatch(r"/Date\((-?\d+)\)/", s)
    try:
        if m or re.fullmatch(r"\d{13}", s):
            return datetime.fromtimestamp(int(m.group(1) if m else s) / 1000, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        if re.fullmatch(r"\d{10}(\.\d+)?", s):
            return datetime.fromtimestamp(float(s), timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (ValueError, OverflowError, OSError):
        return None
    iso = re.sub(r"(\.\d{6})\d+", r"\1", re.sub(r"Z?\s*UTC$", "Z", s))
    d = None
    try:
        d = datetime.fromisoformat(iso)
    except ValueError:
        for f in ("%m/%d/%Y %I:%M:%S %p", "%m/%d/%Y, %I:%M:%S %p", "%m/%d/%Y %H:%M:%S", "%m/%d/%Y %H:%M", "%d/%b/%Y:%H:%M:%S %z", "%Y/%m/%d %H:%M:%S"):
            try:
                d = datetime.strptime(s, f)
                break
            except ValueError:
                pass
    if d is None:
        return None
    if d.tzinfo is None:
        d = d.replace(tzinfo=timezone.utc)
    try:
        return d.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (ValueError, OverflowError):
        return None


def clean_ip(value):
    s = str(value or "").strip()
    m = re.fullmatch(r"\[?([0-9a-fA-F:.]+?)\]?(?::\d+)?", s) if s.count(":") <= 1 or s.startswith("[") else None
    s = m.group(1) if m else s
    try:
        ip = ipaddress.ip_address(s)
        return str(getattr(ip, "ipv4_mapped", None) or ip)
    except ValueError:
        return ""


SAMPLE_NETS = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]  # reserved for examples


def is_public(ip):
    try:
        a = ipaddress.ip_address(ip)
        return a.is_global or any(a in n for n in SAMPLE_NETS)
    except ValueError:
        return False


def flatten(obj, prefix="", depth=0):
    out = {}
    if depth > 8:
        return {prefix: str(obj)[:500]}
    if isinstance(obj, dict):
        for k, v in obj.items():
            # Office 365 audit log keeps the useful part in a JSON string
            if isinstance(v, str) and norm(k) in ("auditdata", "rawdata") and v[:1] == "{":
                try:
                    v = json.loads(v)
                except ValueError:
                    pass
            out.update(flatten(v, f"{prefix}.{k}" if prefix else str(k), depth + 1))
    elif isinstance(obj, list):
        if all(not isinstance(x, (dict, list)) for x in obj):
            out[prefix] = ", ".join(map(str, obj))
        elif all(isinstance(x, dict) and "Name" in x and "Value" in x for x in obj):
            for x in obj:
                out[f"{prefix}.{x['Name']}"] = str(x["Value"])
        else:
            for i, x in enumerate(obj):
                out.update(flatten(x, f"{prefix}.{i}", depth + 1))
    elif obj is not None:
        out[prefix] = obj if isinstance(obj, (int, float)) else str(obj)
    return out


def to_event(record):
    flat = {k: v for k, v in flatten(record).items() if str(v).strip() not in ("", "-")}
    by_name = {}
    for k, v in flat.items():
        by_name.setdefault(norm(k), v)
        by_name.setdefault(norm(k.rsplit(".", 1)[-1]), v)
    got = {}
    for field, names in FIELDS.items():
        for n in names:
            v = by_name.get(n)
            if v is None:
                continue
            v = parse_time(v) if field == "time" else clean_ip(v) if field == "ip" else str(v)[:300]
            if v:
                got[field] = v
                break
    if by_name.get("eventid") and got.get("action") != str(by_name["eventid"]):
        got["action"] = f"{by_name['eventid']} {got.get('action', '')}".strip()
    skip = {norm(n) for n in FIELDS["time"]}
    detail = "; ".join(f"{k.rsplit('.', 1)[-1]}={v}" for k, v in flat.items() if norm(k.rsplit(".", 1)[-1]) not in skip)
    raw = json.dumps(record, default=str, ensure_ascii=False)
    if len(raw) > RAW_LIMIT:
        raw = raw[:RAW_LIMIT] + " [cut, see the original file]"
    return {**got, "detail": detail[:3000], "raw": raw}


def text_event(line):
    time = None
    m = re.match(r"\W{0,2}(\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d(?:[.,]\d+)?(?:Z|[+-]\d\d:?\d\d)?)", line)
    if m:
        time = parse_time(m.group(1).replace(",", "."))
    if not time and (m := re.search(r"\[(\d{2}/\w{3}/\d{4}:\d\d:\d\d:\d\d [+-]\d{4})\]", line)):
        time = parse_time(m.group(1))
    host = action = ""
    if m := re.match(r"(\w{3}\s+\d+ \d\d:\d\d:\d\d) (\S+) ([\w./-]+)", line):  # syslog has no year
        host, action = m.group(2), m.group(3)
        today = datetime.now(timezone.utc)
        try:
            d = datetime.strptime(f"{today.year} {m.group(1)}", "%Y %b %d %H:%M:%S").replace(tzinfo=timezone.utc)
            if (d - today).days > 1:
                d = d.replace(year=today.year - 1)
            time = d.strftime("%Y-%m-%dT%H:%M:%SZ")
        except ValueError:
            pass
    user = ""
    if m := re.search(r"\b(?:for (?:invalid user )?|user[= ]+)([\w.@\\-]+)", line, re.I):
        user = m.group(1)
    ip = next((x for x in IP4.findall(line) if clean_ip(x)), "")
    return {"time": time, "host": host, "user": user, "ip": ip, "action": action, "detail": line[:3000], "raw": line[:RAW_LIMIT]}


def records_from_json(text):
    try:
        data = json.loads(text)
    except ValueError:
        out = []
        for n, line in enumerate(text.splitlines(), 1):
            if line.strip():
                try:
                    out.append(json.loads(line))
                except ValueError:
                    raise ValueError(f"Not valid JSON (line {n})") from None
        return out
    if isinstance(data, dict):
        hits = data.get("hits")
        if isinstance(hits, dict) and isinstance(hits.get("hits"), list):
            return [h.get("_source", h) for h in hits["hits"]]
        for k in ("value", "results", "records", "Records", "Results", "events", "data"):
            if isinstance(data.get(k), list):
                return data[k]
        return [data]
    return data if isinstance(data, list) else [data]


def decode(data):
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return data.decode("utf-16", "replace")
    return data.decode("utf-8-sig", "replace")


def host_of(url):
    m = re.match(r"https?://(?:[^/@]*@)?\[?([^/:?#\]]+)", url, re.I)
    return m.group(1).lower().rstrip(".") if m else ""


class Parsed:
    def __init__(self):
        self.events, self.iocs, self.findings, self.notes = [], {}, [], []
        self.dropped = 0

    def event(self, e):
        if len(self.events) < MAX_EVENTS:
            self.events.append(e)
        else:
            self.dropped += 1

    def ioc(self, kind, value, context, flagged=False):
        value = str(value).strip()[:500]
        if kind == "ip":
            value = clean_ip(value)
            if not is_public(value):
                return
        if not value:
            return
        if kind in ("domain", "sha256", "email"):
            value = value.lower()
        old = self.iocs.get((kind, value))
        self.iocs[(kind, value)] = (old[0] if old else str(context)[:300], bool(flagged or (old and old[1])))


def parse_triage(data, p):
    host = str((data.get("host") or {}).get("name") or (data.get("host") or {}).get("hostname") or
               (data.get("host") or {}).get("computerName") or "")
    for t in data.get("timeline") or []:
        p.event({"time": parse_time(t.get("time")), "host": t.get("host") or host, "action": t.get("source"),
                 "ip": next((x for x in IP4.findall(str(t.get("event"))) if clean_ip(x)), ""),
                 "detail": str(t.get("event"))[:3000], "raw": json.dumps(t)[:RAW_LIMIT]})
        host = host or t.get("host") or ""
    for f in data.get("findings") or []:
        if not f.get("allowlisted"):
            p.findings.append({"severity": f.get("severity", "Info"), "title": str(f.get("title"))[:300],
                               "detail": f"{f.get('detail') or ''} Evidence: {f.get('evidence') or 'none recorded'}. Host: {host or 'not recorded'}."[:3000],
                               "mitre": str(f.get("mitre") or "")})
    kinds = {"ip": "ip", "ipv4": "ip", "domain": "domain", "url": "url", "sha256": "sha256", "hash": "sha256", "email": "email"}
    for i in data.get("iocs") or []:
        kind = kinds.get(norm(i.get("type")), "other")
        p.ioc(kind, i.get("value", ""), i.get("context", ""), True)
    risk = data.get("risk") or {}
    p.notes.append(f"IR Command Suite triage of {host or 'a host'}, risk {risk.get('score', '?')}/100 {risk.get('level', '')}".strip())


def parse_eml(data, p):
    m = email.message_from_bytes(data, policy=email.policy.default)

    def h(name):
        try:
            return str(m.get(name) or "")
        except Exception:  # broken headers are common in malicious mail
            return ""
    sender, reply = parseaddr(h("From"))[1].lower(), parseaddr(h("Reply-To"))[1].lower()
    try:
        d = parsedate_to_datetime(h("Date"))
        when = parse_time(d.isoformat())
    except (ValueError, TypeError):
        when = None
    received = [str(x) for x in m.get_all("Received", [])]
    origin = next((ip for r in reversed(received) for ip in IP4.findall(r) if is_public(clean_ip(ip))), "")
    auth = " ".join(str(x) for x in m.get_all("Authentication-Results", []))
    results = {k: (re.search(rf"\b{k}=(\w+)", auth, re.I) or [None, "not recorded"])[1].lower() for k in ("spf", "dkim", "dmarc")}
    body, files = "", []
    for part in m.walk():
        if part.is_multipart():
            continue
        payload = part.get_payload(decode=True) or b""
        name = part.get_filename()
        if name or part.get_content_disposition() == "attachment":
            digest = hashlib.sha256(payload).hexdigest()
            files.append((name or "unnamed", digest, len(payload)))
            p.ioc("sha256", digest, f"Email attachment {name}", True)
        elif part.get_content_maintype() == "text":
            body += decode(payload) + "\n"
    urls = list(dict.fromkeys(URL.findall(body.replace("&amp;", "&"))))
    detail = (f"Email from={h('From')}; to={h('To')}; subject={h('Subject')}; reply-to={reply or 'none'}; origin ip={origin or 'unknown'}; "
              f"spf={results['spf']}; dkim={results['dkim']}; dmarc={results['dmarc']}; links={len(urls)}; "
              f"attachments={', '.join(f[0] for f in files) or 'none'}")
    p.event({"time": when, "user": parseaddr(h("To"))[1], "ip": clean_ip(origin), "action": "Email", "detail": detail[:3000],
             "raw": (json.dumps({"headers": [f"{k}: {v}" for k, v in m.raw_items()][:60], "links": urls[:50], "body": body[:3000]}, default=str))[:RAW_LIMIT]})
    failed = [k for k, v in results.items() if v in ("fail", "softfail", "permerror")]
    if failed:
        p.findings.append({"severity": "High", "title": f"Email failed sender checks ({', '.join(failed).upper()})", "mitre": "T1566",
                           "detail": f"Message '{h('Subject')}' claims to be from {sender}. SPF {results['spf']}, DKIM {results['dkim']}, DMARC {results['dmarc']}."})
    if reply and reply.rsplit("@", 1)[-1] != sender.rsplit("@", 1)[-1]:
        p.findings.append({"severity": "Medium", "title": "Replies go to a different domain than the sender", "mitre": "T1566",
                           "detail": f"From {sender}, but Reply-To is {reply}."})
    risky = [f[0] for f in files if re.search(r"\.(exe|scr|js|jse|vbs|vbe|hta|lnk|iso|img|bat|cmd|ps1|docm|xlsm|html?|one|jar|msi)$", f[0], re.I)]
    if risky:
        p.findings.append({"severity": "High", "title": "Email carries a risky attachment type", "mitre": "T1566.001", "detail": ", ".join(risky)[:1000]})
    bad = bool(failed or risky)
    if sender:
        p.ioc("email", sender, "Email sender", bad)
    if reply:
        p.ioc("email", reply, "Email reply-to", bad)
    p.ioc("ip", origin, "Email origin server", bad)
    for u in urls[:200]:
        p.ioc("url", u, "Link in email", bad)
        dom = host_of(u)
        if dom and not clean_ip(dom):
            p.ioc("domain", dom, "Link in email", bad)


def parse_evtx(path, p):
    try:
        from evtx import PyEvtxParser
    except ImportError:
        p.notes.append("EVTX reading is not installed here")
        return
    broken = 0
    try:
        for r in PyEvtxParser(str(path)).records_json():
            if isinstance(r, Exception):
                broken += 1
                continue
            ev = json.loads(r["data"]).get("Event", {})
            system = ev.get("System") or {}
            eid = system.get("EventID")
            eid = eid.get("#text") if isinstance(eid, dict) else eid
            data = ev.get("EventData") or ev.get("UserData") or {}
            if isinstance(data, dict):  # drop XML namespace noise
                data = {k: {a: b for a, b in v.items() if a != "#attributes"} if isinstance(v, dict) else v for k, v in data.items() if k != "#attributes"}
            rec = {"EventID": eid, "Computer": system.get("Computer"), "Channel": system.get("Channel"),
                   "TimeCreated": str(r["timestamp"]), "EventData": data}
            p.event(to_event(rec))
    except RuntimeError as e:
        p.notes.append(f"The event log could not be fully read: {str(e)[:200]}")
    if broken:
        p.notes.append(f"{broken} damaged event records skipped")


def parse_bytes(name, data, p, path=None, depth=0):
    """Returns the evidence kind."""
    low = name.lower()
    if data[:8] == b"ElfFile\x00":
        if path is None:
            import tempfile
            with tempfile.NamedTemporaryFile(suffix=".evtx", delete=False) as t:
                t.write(data)
            try:
                parse_evtx(t.name, p)
            finally:
                import os
                os.unlink(t.name)
        else:
            parse_evtx(path, p)
        return "Windows event log"
    if data[:4] == b"PK\x03\x04" and low.endswith(".zip"):
        if depth:
            p.notes.append(f"Nested archive not opened: {name}")
            return "Archive"
        try:
            z = zipfile.ZipFile(io.BytesIO(data))
            total = opened = 0
            for info in z.infolist():
                if info.is_dir():
                    continue
                total += info.file_size
                if opened >= MAX_ZIP_FILES or total > MAX_ZIP_BYTES:
                    p.notes.append("Archive is too large, so only part of it was read")
                    break
                opened += 1
                if re.search(r"\.(json|ndjson|jsonl|csv|eml|evtx|log|txt)$", info.filename, re.I) and not re.search(r"(manifest|custody)", info.filename, re.I):
                    try:
                        parse_bytes(info.filename, z.read(info), p, depth=1)
                    except (ValueError, csv.Error) as e:
                        p.notes.append(f"{info.filename}: {e}")
        except (zipfile.BadZipFile, RuntimeError, NotImplementedError) as e:
            p.notes.append(f"Archive not read: {str(e)[:200]}")
        return "Archive"
    if low.endswith((".eml", ".msg.eml")):
        parse_eml(data, p)
        return "Email"
    if low.endswith((".json", ".ndjson", ".jsonl")):
        recs = records_from_json(decode(data))
        if len(recs) == 1 and isinstance(recs[0], dict) and str(recs[0].get("schema", "")).startswith("ircs-triage/"):
            parse_triage(recs[0], p)
            return "IR Command Suite triage"
        for r in recs:
            p.event(to_event(r if isinstance(r, dict) else {"value": r}))
        return "JSON log"
    if low.endswith((".csv", ".tsv")):
        text = decode(data)
        if text.startswith("#TYPE"):
            text = text.split("\n", 1)[-1]
        csv.field_size_limit(10_000_000)
        try:
            dialect = csv.Sniffer().sniff(text[:8000], delimiters=",;\t|")
        except csv.Error:
            dialect = csv.excel
        for r in csv.DictReader(io.StringIO(text), dialect=dialect):
            r.pop(None, None)
            p.event(to_event(r))
        return "CSV log"
    if low.endswith((".log", ".txt", ".syslog")) or "." not in low:
        if b"\x00" not in data[:4000] or data[:2] in (b"\xff\xfe", b"\xfe\xff"):
            for line in decode(data).splitlines():
                if line.strip():
                    p.event(text_event(line))
            return "Text log"
    p.notes.append("Stored and hashed. Rhino cannot read this file type")
    return "Other file"


def add(case_id, name, data, source, actor):
    """Store, hash and parse one evidence file. Returns the evidence id."""
    name = re.sub(r"[^\w .()@+-]", "_", name.replace("\\", "/").rsplit("/", 1)[-1])[-150:].strip(" .") or "evidence"
    digest = hashlib.sha256(data).hexdigest()
    same = db.row("SELECT id FROM evidence WHERE case_id=? AND sha256=?", case_id, digest)
    if same:
        raise ValueError(f"This exact file is already in the case as {same['id']}")
    ev = db.add_numbered("evidence", "E", case_id, name=name, sha256=digest, size=len(data), kind="Reading", source=source,
                         added=db.now(), added_by=actor)
    path = db.case_dir(case_id) / "evidence" / f"{ev}_{name}"
    path.write_bytes(data)
    path.chmod(0o440)
    p = Parsed()
    try:
        kind = parse_bytes(name, data, p, path)
    except (ValueError, csv.Error, RecursionError) as e:
        kind = "Unreadable"
        p.notes.append(f"Stored, but could not be read: {str(e)[:200]}")
    if p.dropped:
        p.notes.append(f"Only the first {MAX_EVENTS:,} events were loaded, {p.dropped:,} were left out")
    undated = sum(1 for e in p.events if not e.get("time"))
    if undated:
        p.notes.append(f"{undated:,} events have no readable time")
    db.many("INSERT INTO events(case_id,ev_id,time,host,user,ip,action,detail,raw) VALUES(?,?,?,?,?,?,?,?,?)",
            [(case_id, ev, e.get("time"), e.get("host") or "", e.get("user") or "", e.get("ip") or "",
              str(e.get("action") or "")[:300], e.get("detail") or "", e.get("raw") or "") for e in p.events])
    for (kind_, value), (context, flagged) in p.iocs.items():
        add_ioc(case_id, kind_, value, f"{context} ({ev})", flagged)
    first = kind == "Email" and db.row("SELECT id FROM events WHERE case_id=? AND ev_id=?", case_id, ev)
    for f in p.findings:
        db.add_numbered("findings", "F", case_id, key=f"{ev}:{f['title']}", refs=f"{ev} EV{first['id']}" if first else ev, source="Evidence", created=db.now(), **f)
    db.run("UPDATE evidence SET kind=?, parsed=?, note=? WHERE case_id=? AND id=?", kind, len(p.events), ". ".join(p.notes), case_id, ev)
    db.run("INSERT INTO custody(case_id,ev_id,time,actor,action) VALUES(?,?,?,?,?)", case_id, ev, db.now(), actor,
           f"Received from {source}, SHA-256 recorded, stored read-only")
    db.note(case_id, actor, f"Added evidence {ev}: {name}")
    return ev


def add_ioc(case_id, kind, value, context, flagged=False):
    db.run("INSERT INTO iocs(case_id,type,value,context,flagged) VALUES(?,?,?,?,?) "
           "ON CONFLICT(case_id,type,value) DO UPDATE SET flagged=MAX(flagged,excluded.flagged)",
           case_id, kind, value, context, int(flagged))


def verify(case_id):
    """Re-hash every stored original. Returns a list of ids that no longer match."""
    bad = []
    for e in db.rows("SELECT * FROM evidence WHERE case_id=?", case_id):
        path = db.case_dir(case_id) / "evidence" / f"{e['id']}_{e['name']}"
        if not path.exists() or hashlib.sha256(path.read_bytes()).hexdigest() != e["sha256"]:
            bad.append(e["id"])
    return bad
