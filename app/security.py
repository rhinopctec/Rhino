"""Sign-in, sessions and encryption of saved connector keys."""
import base64
import hashlib
import hmac
import json
import os
import secrets
import threading
import time

from cryptography.fernet import Fernet, InvalidToken

SESSION_HOURS = 12
_sessions = {}
_fails = {}
_lock = threading.Lock()


def _fernet():
    secret = os.environ.get("RHINO_SECRET", "")
    if len(secret) < 32:
        raise RuntimeError("RHINO_SECRET is missing or too short. Run ./setup.sh.")
    return Fernet(base64.urlsafe_b64encode(hashlib.sha256(b"rhino-connectors:" + secret.encode()).digest()))


def seal(values):
    return _fernet().encrypt(json.dumps(values).encode()).decode()


def unseal(text):
    if not text:
        return {}
    try:
        return json.loads(_fernet().decrypt(text.encode()))
    except InvalidToken:
        raise RuntimeError("Saved connector keys cannot be read. RHINO_SECRET in .env has changed.") from None


def check_config():
    _fernet()
    if len(os.environ.get("RHINO_PASSWORD", "")) < 12:
        raise RuntimeError("RHINO_PASSWORD is missing or shorter than 12 characters. Run ./setup.sh.")
    helper = os.environ.get("RHINO_ASK_PASSWORD", "")
    if helper and (len(helper) < 12 or helper == os.environ["RHINO_PASSWORD"]):
        raise RuntimeError("RHINO_ASK_PASSWORD must have at least 12 characters and differ from RHINO_PASSWORD. Leave it blank to turn it off.")


def login(password, address):
    """Returns a session token, None for a wrong password, or raises PermissionError when locked out."""
    t = time.time()
    with _lock:
        recent = [x for x in _fails.get(address, []) if t - x < 900]
        _fails[address] = recent
        if len(recent) >= 8:
            raise PermissionError("Too many wrong passwords. Try again in 15 minutes.")
        same = lambda good: bool(good) and hmac.compare_digest(hashlib.sha256(password.encode()).digest(), hashlib.sha256(good.encode()).digest())
        role = "analyst" if same(os.environ["RHINO_PASSWORD"]) else "ask" if same(os.environ.get("RHINO_ASK_PASSWORD", "")) else None
        if not role:
            recent.append(t)
            return None
        _fails.pop(address, None)
        for k in [k for k, (exp, _) in _sessions.items() if exp < t]:
            del _sessions[k]
        token = secrets.token_urlsafe(32)
        _sessions[token] = (t + SESSION_HOURS * 3600, role)
        return token


def role(token):
    """'analyst' sees everything, 'ask' may only ask questions and see their own. None when not signed in."""
    with _lock:
        until, who = _sessions.get(token, (0, None))
        return who if until > time.time() else None


def owner(token):
    return hashlib.sha256(token.encode()).hexdigest()[:32]


def logout(token):
    with _lock:
        _sessions.pop(token, None)
