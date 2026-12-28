"""Talks to the local model through Ollama."""
import json
import os
import urllib.error
import urllib.request

URL = os.environ.get("OLLAMA_URL", "http://ollama:11434").rstrip("/")
MODEL = os.environ.get("RHINO_MODEL", "qwen3.5:9b")
CTX = int(os.environ.get("RHINO_CONTEXT", "16384"))
TIMEOUT = int(os.environ.get("RHINO_MODEL_TIMEOUT", "1800"))
THINK = os.environ.get("RHINO_THINK", "false").lower() == "true"


class BrainError(Exception):
    pass


class Stopped(Exception):
    pass


def _open(path, body=None, timeout=TIMEOUT):
    req = urllib.request.Request(URL + path, data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Content-Type": "application/json"})
    # Never send case data through a proxy taken from the environment
    return urllib.request.build_opener(urllib.request.ProxyHandler({})).open(req, timeout=timeout)


def status():
    try:
        with _open("/api/tags", timeout=4) as r:
            names = [m.get("name", "") for m in json.load(r).get("models", [])]
    except (OSError, ValueError):
        return {"ok": False, "model": MODEL, "text": "The model server is not reachable"}
    ok = MODEL in names or f"{MODEL}:latest" in names
    return {"ok": ok, "model": MODEL, "text": "Ready" if ok else f"The model {MODEL} is not downloaded yet"}


def chat(messages, tools=None, schema=None, stopped=lambda: False, limit=3000):
    """One model reply. Returns {'content', 'tool_calls'}."""
    body = {"model": MODEL, "messages": messages, "stream": True, "think": THINK, "keep_alive": "30m",
            "options": {"num_ctx": CTX, "num_predict": limit, "temperature": 0.2}}
    if tools:
        body["tools"] = tools
    if schema:
        body["format"] = schema
    for attempt in range(2):
        try:
            return _read(body, stopped)
        except urllib.error.HTTPError as e:
            text = e.read(1000).decode("utf-8", "replace")
            if attempt == 0 and "think" in text.lower() and "think" in body:
                del body["think"]
                continue
            raise BrainError(f"The model server answered {e.code}: {text[:300]}") from None
        except (OSError, ValueError) as e:
            raise BrainError(f"The model is not available: {getattr(e, 'reason', e)}") from None


def _read(body, stopped):
    content, calls, done = [], [], None
    with _open("/api/chat", body) as r:
        for line in r:
            if stopped():  # closing the connection makes Ollama stop too
                raise Stopped()
            if not line.strip():
                continue
            part = json.loads(line)
            if part.get("error"):
                raise BrainError(f"The model failed: {str(part['error'])[:300]}")
            m = part.get("message") or {}
            content.append(m.get("content") or "")
            calls += m.get("tool_calls") or []
            if part.get("done"):
                done = part
    if done is None:
        raise BrainError("The model stopped before it finished its answer")
    return {"content": "".join(content).strip(), "tool_calls": calls, "cut": done.get("done_reason") == "length"}


def ask_json(messages, schema, stopped=lambda: False, limit=3000):
    """A reply that fits the schema's top-level fields, tried twice."""
    for _ in range(2):
        r = chat(messages, schema=schema, stopped=stopped, limit=limit)
        try:
            data = json.loads(r["content"])
        except ValueError:
            continue
        if isinstance(data, dict) and all(k in data for k in schema["required"]):
            return data
    raise BrainError("The model did not give a usable answer. A larger model may help.")
