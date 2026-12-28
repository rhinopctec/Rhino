"""Threat news for the dashboard, from BleepingComputer's public news feed. Headlines, their own short summaries and links only, never the articles."""
import html
import os
import re
import threading
import time
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
from datetime import timezone
from email.utils import parsedate_to_datetime

from . import connectors, db

SOURCE, SITE = "BleepingComputer", "https://www.bleepingcomputer.com/"
FEED = SITE + "feed/"
EVERY, RETRY, KEEP, LIMIT = 3600, 900, 200, 2_000_000
# Labels come from words in the headline and summary, so they are a guide and not a judgment
TAGS = [
    ("Under attack", r"zero-?day|in the wild|actively|exploiting|exploited|exploits? .{0,30}(attack|public)|under attack"),
    ("Ransomware", r"ransomware|extortion"),
    ("Data breach", r"breach|data leak|leaked|stolen data|data theft"),
    ("Vulnerability", r"vulnerabilit|flaw|\bbugs?\b|cve-\d|patch|security update"),
    ("Phishing and scams", r"phish|scam|social engineering|credential"),
    ("Malware", r"malware|backdoor|trojan|infostealer|botnet|spyware|malicious"),
]
state = {"checked": "", "error": ""}
_seen = {}  # what the site told us about its last version, so an unchanged feed is not sent again


class NewsError(Exception):
    pass


def enabled():
    return os.environ.get("RHINO_NEWS", "on").strip().lower() not in ("off", "no", "false", "0")


def clean(text, limit):
    text = re.sub(r"<[^>]*>", " ", html.unescape(text or ""))
    return re.sub(r"\s+", " ", text).replace("[...]", "").strip()[:limit]


def parse(raw):
    if b"<!DOCTYPE" in raw or b"<!ENTITY" in raw:  # a news feed needs neither, and both can be used to attack the reader
        raise NewsError("The feed has parts that Rhino does not accept")
    try:
        items = ET.fromstring(raw).iter("item")
    except ET.ParseError:
        raise NewsError("The feed could not be read") from None
    out = []
    for i in items:
        title, link = clean(i.findtext("title"), 300), (i.findtext("link") or "").strip()
        topics = [clean(c.text, 40) for c in i.iter("category")]
        author = i.findtext("{http://purl.org/dc/elements/1.1/}creator") or ""
        if not title or not re.fullmatch(re.escape(SITE) + r"[\w/.%-]{1,400}", link) or "Security" not in topics or "sponsor" in author.lower():
            continue
        try:
            when = parsedate_to_datetime(i.findtext("pubDate") or "").astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        except (ValueError, TypeError, OverflowError):
            continue
        out.append((link, title, clean(i.findtext("description"), 500), when))
    return out


def fetch():
    """The feed, or None when it has not changed."""
    req = urllib.request.Request(FEED, headers={"User-Agent": "rhino", "Accept": "application/rss+xml, application/xml, text/xml", **_seen})
    try:
        with urllib.request.build_opener(connectors.NoRedirect).open(req, timeout=30) as r:
            raw = r.read(LIMIT + 1)
            changed = r.headers.get("Last-Modified")
    except urllib.error.HTTPError as e:
        if e.code == 304:
            return None
        raise NewsError(f"The site answered {e.code}") from None
    except (OSError, ValueError):
        raise NewsError("Rhino could not reach the site") from None
    if len(raw) > LIMIT:
        raise NewsError("The feed was too large")
    _seen.clear()
    if changed:
        _seen["If-Modified-Since"] = changed
    return raw


def update():
    try:
        raw = fetch()
        if raw is not None:
            items = parse(raw)
            if not items:
                raise NewsError("The feed had no security news")
            db.many("INSERT INTO news(link,title,summary,published) VALUES(?,?,?,?) ON CONFLICT(link) DO UPDATE SET title=excluded.title, summary=excluded.summary", items)
            db.run("DELETE FROM news WHERE id NOT IN (SELECT id FROM news ORDER BY published DESC LIMIT ?)", KEEP)
        state.update(checked=db.now(), error="")
        return True
    except NewsError as e:
        _seen.clear()
        state["error"] = str(e)
        return False


def watch():
    while True:
        try:
            ok = update()
        except Exception as e:  # news must never stop the case system
            state["error"], ok = f"Unexpected problem: {type(e).__name__}", False
        time.sleep(EVERY if ok else RETRY)


def start():
    if enabled():
        threading.Thread(target=watch, daemon=True, name="rhino-news").start()


def tags(item):
    text = item["title"] + " " + item["summary"]
    return [name for name, pattern in TAGS if re.search(pattern, text, re.I)]


def latest(limit=60):
    items = db.rows("SELECT link,title,summary,published FROM news ORDER BY published DESC LIMIT ?", limit)
    return [{**i, "tags": tags(i)} for i in items]


def view():
    if not enabled():
        return {"on": False}
    return {"on": True, "source": SOURCE, "site": SITE, "items": latest(), "topics": [t for t, _ in TAGS], **state}


def search(words):
    """For Rhino, when an analyst asks. Every word must appear."""
    want = re.findall(r"[\w.-]{2,}", str(words).lower())[:6]
    hits = [i for i in latest(KEEP) if all(w in (i["title"] + " " + i["summary"]).lower() for w in want)][:6] if want else latest(6)
    if not hits:
        return "No stored news matches. The list covers only recent headlines, so this proves nothing."
    return "News is background, not evidence about this case. Name the source and link when you use it.\n" + "\n".join(f"{i['published'][:10]} {i['title']}. {i['summary']} ({SOURCE}, {i['link']})" for i in hits)
