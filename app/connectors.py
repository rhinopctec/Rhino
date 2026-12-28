"""Read-only links to outside systems. Settings belong to one organization, so a case can only reach its own."""
import base64
import hashlib
import json
import re
import ssl
import urllib.error
import urllib.parse
import urllib.request

from . import db, ingest, security

KINDS = {
    "defender": dict(label="Microsoft Defender advanced hunting", fields=["tenant", "client_id"], secrets=["client_secret"]),
    "sentinel": dict(label="Microsoft Sentinel (Log Analytics)", fields=["tenant", "client_id", "workspace_id"], secrets=["client_secret"]),
    "wazuh": dict(label="Wazuh indexer", fields=["url", "username", "index", "ca_cert"], secrets=["password"]),
    "elastic": dict(label="Elasticsearch", fields=["url", "index", "ca_cert"], secrets=["api_key"]),
    "virustotal": dict(label="VirusTotal", fields=[], secrets=["api_key"]),
    "abuseipdb": dict(label="AbuseIPDB", fields=[], secrets=["api_key"]),
}
SEARCH = {"defender": "KQL", "sentinel": "KQL", "wazuh": "Lucene", "elastic": "Lucene"}
GUID = re.compile(r"[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}")
MAX_REPLY = 60_000_000


class ConnectorError(Exception):
    pass


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a):  # a redirect could carry credentials to another host
        return None


def http(url, headers=None, body=None, form=None, ca=None, timeout=90):
    data = json.dumps(body).encode() if body is not None else urllib.parse.urlencode(form).encode() if form else None
    h = {"User-Agent": "rhino", "Accept": "application/json", **(headers or {})}
    if body is not None:
        h["Content-Type"] = "application/json"
    try:
        ctx = ssl.create_default_context(cadata=ca) if ca else ssl.create_default_context()
        opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx), NoRedirect)
        with opener.open(urllib.request.Request(url, data=data, headers=h), timeout=timeout) as r:
            raw = r.read(MAX_REPLY + 1)
    except urllib.error.HTTPError as e:
        text = e.read(2000).decode("utf-8", "replace")
        if e.code == 404:
            raise ConnectorError("404 not found") from None
        raise ConnectorError(f"The service answered {e.code}: {text[:400]}") from None
    except (OSError, ValueError) as e:
        raise ConnectorError(f"Could not reach the service: {getattr(e, 'reason', e)}") from None
    if len(raw) > MAX_REPLY:
        raise ConnectorError("The answer was too large. Narrow the query.")
    try:
        return json.loads(raw)
    except ValueError:
        raise ConnectorError("The service did not answer with JSON") from None


def _load(org_id):
    o = db.row("SELECT settings,secrets FROM orgs WHERE id=?", org_id)
    return json.loads(o["settings"]), security.unseal(o["secrets"])


def _store(org_id, conf, keys):
    db.run("UPDATE orgs SET settings=?, secrets=? WHERE id=?", json.dumps(conf), security.seal(keys), org_id)


def settings(org_id):
    """Everything for one organization, keys included. Never send this to the browser or the model."""
    conf, keys = _load(org_id)
    return {k: {**conf[k], **keys.get(k, {})} for k in KINDS if k in conf}


def save(org_id, kind, values):
    spec = KINDS[kind]
    conf, keys = _load(org_id)
    clean = {f: str(values.get(f) or "").strip() for f in spec["fields"]}
    for f in ("tenant", "client_id", "workspace_id"):
        if f in clean and not GUID.fullmatch(clean[f]):
            raise ValueError(f"{f.replace('_', ' ')} must be an ID like 00000000-0000-0000-0000-000000000000")
    if "url" in clean and not re.fullmatch(r"https://[\w.-]+(:\d+)?/?", clean["url"]):
        raise ValueError("The address must look like https://name:9200")
    if "index" in clean and not re.fullmatch(r"[\w.*,-]+", clean["index"]):
        raise ValueError("Enter an index pattern such as wazuh-alerts-*")
    # A saved key is never reused for a different address
    moved = any(conf.get(kind, {}).get(f, "") != clean[f] for f in ("url", "tenant", "client_id", "username") if f in clean)
    new = {}
    for f in spec["secrets"]:
        new[f] = str(values.get(f) or "").strip() or ("" if moved else keys.get(kind, {}).get(f, ""))
        if not new[f]:
            raise ValueError(f"Enter the {f.replace('_', ' ')}")
    conf[kind], keys[kind] = clean, new
    _store(org_id, conf, keys)


def remove(org_id, kind):
    conf, keys = _load(org_id)
    conf.pop(kind, None)
    keys.pop(kind, None)
    _store(org_id, conf, keys)


def _token(c, scope):
    r = http(f"https://login.microsoftonline.com/{c['tenant']}/oauth2/v2.0/token",
             form={"client_id": c["client_id"], "client_secret": c["client_secret"], "scope": scope, "grant_type": "client_credentials"})
    return {"Authorization": "Bearer " + r["access_token"]}


def search(org_id, kind, query, days=30):
    """Run one read-only query. Returns a list of records."""
    c = settings(org_id).get(kind)
    if not c or kind not in SEARCH:
        raise ConnectorError(f"{kind} is not connected for this organization")
    query = query.strip()
    if not query or len(query) > 8000:
        raise ConnectorError("The query is empty or too long")
    days = max(1, min(int(days), 90))
    if kind == "defender":  # Defender keeps 30 days
        r = http("https://graph.microsoft.com/v1.0/security/runHuntingQuery", _token(c, "https://graph.microsoft.com/.default"),
                 {"Query": query, "Timespan": f"P{min(days, 30)}D"}, timeout=200)
        return r.get("results", [])
    if kind == "sentinel":
        r = http(f"https://api.loganalytics.azure.com/v1/workspaces/{c['workspace_id']}/query",
                 _token(c, "https://api.loganalytics.io/.default"), {"query": query, "timespan": f"P{days}D"}, timeout=200)
        out = []
        for t in r.get("tables", []):
            cols = [x["name"] for x in t["columns"]]
            out += [dict(zip(cols, x)) for x in t["rows"]]
        return out
    if kind == "elastic":
        auth = "ApiKey " + c["api_key"]
    else:
        auth = "Basic " + base64.b64encode(f"{c['username']}:{c['password']}".encode()).decode()
    r = http(f"{c['url'].rstrip('/')}/{c['index']}/_search", {"Authorization": auth}, ca=c.get("ca_cert") or None, body={
        "size": 200, "sort": [{"@timestamp": {"order": "desc", "unmapped_type": "date"}}],
        "query": {"bool": {"must": [{"query_string": {"query": query, "lenient": True}}],
                           "filter": [{"range": {"@timestamp": {"gte": f"now-{days}d"}}}]}}})
    return [h.get("_source", {}) for h in r.get("hits", {}).get("hits", [])]


def query_case(case, kind, query, days, actor, name="Query", idea=""):
    """Run a query for a case, keep the answer as hashed evidence and record the hunt. Returns (evidence id or '', hits)."""
    def record(hits, outcome, refs=""):
        db.run("INSERT INTO hunts(case_id,time,name,hypothesis,place,query,hits,outcome,refs) VALUES(?,?,?,?,?,?,?,?,?)",
               case["id"], db.now(), name, idea, KINDS.get(kind, {}).get("label", kind), query, hits, outcome[:600], refs)
    try:
        found = search(case["org_id"], kind, query, days)
    except ConnectorError as e:
        record(None, f"Failed: {e}")
        raise
    ev = ""
    if found:
        # No timestamp inside, so the same answer twice is recognised as the same evidence
        payload = json.dumps({"source": kind, "query": query, "days": days, "value": found}, default=str, indent=1).encode()
        old = db.row("SELECT id FROM evidence WHERE case_id=? AND sha256=?", case["id"], hashlib.sha256(payload).hexdigest())
        ev = old["id"] if old else ingest.add(case["id"], f"{kind}-{db.now().replace(':', '')}.json", payload, KINDS[kind]["label"], actor)
    record(len(found), f"Saved as {ev}" if ev else "Nothing found", ev)
    return ev, len(found)


def lookup(case, ioc_id):
    """Check one indicator that is already on the case list. Only the indicator itself is sent."""
    i = db.row("SELECT * FROM iocs WHERE id=? AND case_id=?", ioc_id, case["id"])
    if not i:
        raise ConnectorError("That indicator is not in this case")
    conf = settings(case["org_id"])
    notes, bad, known = [], 0, False
    if "virustotal" in conf and i["type"] in ("ip", "domain", "sha256", "url"):
        if i["type"] == "url":  # this looks up an existing report, it does not submit the link
            ref = "urls/" + base64.urlsafe_b64encode(i["value"].encode()).decode().rstrip("=")
        else:
            ref = {"ip": "ip_addresses/", "domain": "domains/", "sha256": "files/"}[i["type"]] + urllib.parse.quote(i["value"], safe="")
        try:
            a = http("https://www.virustotal.com/api/v3/" + ref, {"x-apikey": conf["virustotal"]["api_key"]}, timeout=30)["data"]["attributes"]
            s = a.get("last_analysis_stats", {})
            mal, sus = s.get("malicious", 0), s.get("suspicious", 0)
            notes.append(f"VirusTotal: {mal} malicious, {sus} suspicious of {sum(s.values())} engines")
            bad, known = max(bad, 2 if mal >= 3 else 1 if mal or sus else 0), True
        except ConnectorError as e:
            notes.append("VirusTotal: never seen" if str(e).startswith("404") else f"VirusTotal: {e}")
    if "abuseipdb" in conf and i["type"] == "ip":
        try:
            d = http("https://api.abuseipdb.com/api/v2/check?" + urllib.parse.urlencode({"ipAddress": i["value"], "maxAgeInDays": 90}),
                     {"Key": conf["abuseipdb"]["api_key"]}, timeout=30)["data"]
            score = d.get("abuseConfidenceScore", 0)
            notes.append(f"AbuseIPDB: {score}% confidence, {d.get('totalReports', 0)} reports, "
                         f"{d.get('countryCode') or 'unknown country'}, {d.get('isp') or 'unknown provider'}")
            bad, known = max(bad, 2 if score >= 50 else 1 if score >= 10 else 0), True
        except ConnectorError as e:
            notes.append(f"AbuseIPDB: {e}")
    if not notes:
        raise ConnectorError("No threat intelligence service is connected for this kind of indicator")
    verdict = ["No reports", "Suspicious", "Malicious"][bad] if known else "Unknown"
    db.run("UPDATE iocs SET verdict=?, intel=? WHERE id=?", verdict, ". ".join(notes)[:800], ioc_id)
    return f"{i['value']}: {verdict}. " + ". ".join(notes)
