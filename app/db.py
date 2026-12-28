"""SQLite storage. One connection per thread, one file in the data volume."""
import json
import os
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path

DATA = Path(os.environ.get("RHINO_DATA", "data"))
_local = threading.local()
_write = threading.RLock()

SCHEMA = """
CREATE TABLE IF NOT EXISTS orgs(
  id INTEGER PRIMARY KEY, name TEXT UNIQUE NOT NULL, kind TEXT NOT NULL DEFAULT 'client',
  brand TEXT NOT NULL DEFAULT 'rhinopctec', settings TEXT NOT NULL DEFAULT '{}', secrets TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS cases(
  id TEXT PRIMARY KEY, org_id INTEGER NOT NULL REFERENCES orgs(id), title TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '', type TEXT NOT NULL DEFAULT 'other', severity TEXT NOT NULL DEFAULT 'Unrated',
  status TEXT NOT NULL DEFAULT 'Open', summary TEXT NOT NULL DEFAULT '', analyst TEXT NOT NULL DEFAULT '',
  review TEXT NOT NULL DEFAULT '{}', created TEXT NOT NULL, closed TEXT);
CREATE TABLE IF NOT EXISTS evidence(
  case_id TEXT NOT NULL, id TEXT NOT NULL, name TEXT NOT NULL, sha256 TEXT NOT NULL, size INTEGER NOT NULL,
  kind TEXT NOT NULL, source TEXT NOT NULL, added TEXT NOT NULL, added_by TEXT NOT NULL,
  parsed INTEGER NOT NULL DEFAULT 0, note TEXT NOT NULL DEFAULT '', PRIMARY KEY(case_id,id));
CREATE TABLE IF NOT EXISTS events(
  id INTEGER PRIMARY KEY, case_id TEXT NOT NULL, ev_id TEXT NOT NULL, time TEXT, host TEXT, user TEXT, ip TEXT,
  action TEXT, detail TEXT, raw TEXT);
CREATE INDEX IF NOT EXISTS events_case ON events(case_id,time);
CREATE TABLE IF NOT EXISTS findings(
  case_id TEXT NOT NULL, id TEXT NOT NULL, key TEXT, severity TEXT NOT NULL, title TEXT NOT NULL, detail TEXT NOT NULL,
  mitre TEXT NOT NULL DEFAULT '', source TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'New', refs TEXT NOT NULL DEFAULT '',
  created TEXT NOT NULL, PRIMARY KEY(case_id,id));
CREATE TABLE IF NOT EXISTS iocs(
  id INTEGER PRIMARY KEY, case_id TEXT NOT NULL, type TEXT NOT NULL, value TEXT NOT NULL, context TEXT NOT NULL DEFAULT '',
  verdict TEXT NOT NULL DEFAULT 'Unchecked', intel TEXT NOT NULL DEFAULT '', flagged INTEGER NOT NULL DEFAULT 0,
  UNIQUE(case_id,type,value));
CREATE TABLE IF NOT EXISTS timeline(
  id INTEGER PRIMARY KEY, case_id TEXT NOT NULL, time TEXT NOT NULL, event TEXT NOT NULL, refs TEXT NOT NULL DEFAULT '',
  source TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS hunts(
  id INTEGER PRIMARY KEY, case_id TEXT NOT NULL, time TEXT NOT NULL, name TEXT NOT NULL, hypothesis TEXT NOT NULL,
  place TEXT NOT NULL, query TEXT NOT NULL, hits INTEGER, outcome TEXT NOT NULL, refs TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS actions(
  case_id TEXT NOT NULL, id TEXT NOT NULL, stage TEXT NOT NULL, text TEXT NOT NULL, why TEXT NOT NULL DEFAULT '',
  owner TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'To do', source TEXT NOT NULL, done_at TEXT,
  PRIMARY KEY(case_id,id));
CREATE TABLE IF NOT EXISTS custody(
  id INTEGER PRIMARY KEY, case_id TEXT NOT NULL, ev_id TEXT NOT NULL, time TEXT NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS log(id INTEGER PRIMARY KEY, case_id TEXT, time TEXT NOT NULL, actor TEXT NOT NULL, text TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS messages(id INTEGER PRIMARY KEY, case_id TEXT NOT NULL, time TEXT NOT NULL, role TEXT NOT NULL, content TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS documents(
  id INTEGER PRIMARY KEY, case_id TEXT NOT NULL, kind TEXT NOT NULL, title TEXT NOT NULL, file TEXT NOT NULL,
  version INTEGER NOT NULL, final INTEGER NOT NULL, sha256 TEXT NOT NULL, created TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS asks(
  id INTEGER PRIMARY KEY, time TEXT NOT NULL, analyst TEXT NOT NULL, owner TEXT NOT NULL DEFAULT '', question TEXT NOT NULL,
  answer TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS news(
  id INTEGER PRIMARY KEY, link TEXT UNIQUE NOT NULL, title TEXT NOT NULL, summary TEXT NOT NULL, published TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS jobs(
  id INTEGER PRIMARY KEY, case_id TEXT NOT NULL, kind TEXT NOT NULL, args TEXT NOT NULL DEFAULT '{}',
  status TEXT NOT NULL DEFAULT 'queued', progress TEXT NOT NULL DEFAULT '[]', created TEXT NOT NULL, finished TEXT);
"""


def now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def conn():
    c = getattr(_local, "c", None)
    if c is None or _local.path != str(DATA):
        DATA.mkdir(parents=True, exist_ok=True)
        c = sqlite3.connect(DATA / "rhino.db", timeout=30, isolation_level=None)
        c.row_factory = sqlite3.Row
        c.execute("PRAGMA journal_mode=WAL")
        c.execute("PRAGMA foreign_keys=ON")
        _local.c, _local.path = c, str(DATA)
    return c


def init():
    with _write:
        conn().executescript(SCHEMA)
        # A restart ends whatever was running
        conn().execute("UPDATE jobs SET status='failed', finished=? WHERE status IN ('queued','running')", (now(),))


def rows(sql, *args):
    return [dict(r) for r in conn().execute(sql, args)]


def row(sql, *args):
    r = conn().execute(sql, args).fetchone()
    return dict(r) if r else None


def run(sql, *args):
    with _write:
        return conn().execute(sql, args)


def many(sql, items):
    with _write:
        c = conn()
        c.execute("BEGIN")
        try:
            c.executemany(sql, items)
            c.execute("COMMIT")
        except BaseException:
            c.execute("ROLLBACK")
            raise


def add_numbered(table, prefix, case_id, **cols):
    """Insert a row with the next id for this case, such as F-004."""
    with _write:
        last = conn().execute(f"SELECT MAX(CAST(SUBSTR(id,3) AS INTEGER)) FROM {table} WHERE case_id=?", (case_id,)).fetchone()[0]
        new = f"{prefix}-{(last or 0) + 1:03d}"
        cols = {"case_id": case_id, "id": new, **cols}
        conn().execute(f"INSERT INTO {table}({','.join(cols)}) VALUES({','.join('?' * len(cols))})", tuple(cols.values()))
        return new


def new_case(org_id, title, description, analyst):
    with _write:
        year = now()[:4]
        n = conn().execute("SELECT MAX(CAST(SUBSTR(id,9) AS INTEGER)) FROM cases WHERE id LIKE ?", (f"IR-{year}-%",)).fetchone()[0]
        cid = f"IR-{year}-{(n or 0) + 1:03d}"
        run("INSERT INTO cases(id,org_id,title,description,analyst,created) VALUES(?,?,?,?,?,?)",
            cid, org_id, title, description, analyst, now())
        note(cid, analyst, "Case opened")
        return cid


def case(cid):
    c = row("SELECT c.*, o.name org, o.kind org_kind, o.brand FROM cases c JOIN orgs o ON o.id=c.org_id WHERE c.id=?", cid)
    if c:
        c["review"] = json.loads(c["review"])
    return c


def note(cid, actor, text):
    run("INSERT INTO log(case_id,time,actor,text) VALUES(?,?,?,?)", cid, now(), actor, text)


def case_dir(cid):
    d = DATA / "cases" / cid
    (d / "evidence").mkdir(parents=True, exist_ok=True)
    (d / "documents").mkdir(parents=True, exist_ok=True)
    return d
