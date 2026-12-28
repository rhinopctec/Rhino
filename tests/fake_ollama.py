"""A stand-in for Ollama with scripted answers. It misbehaves on purpose, so the tests can check Rhino's guards."""
import json
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

SEEN = []


def reply(body):
    last = body["messages"][-1]
    text = last["content"]
    if "format" in body:
        if "causes" in body["format"]["properties"]:
            cause = lambda c, l: {"cause": c, "likelihood": l, "why": "It fits the timing.", "it_check": "Look in Event Viewer for 4625.", "it_fix": "Update the saved password."}
            step = lambda d: {"do": d, "expect": "The problem stops. If not, go to the next step."}
            return {"content": json.dumps({"opinion": "I think your phone still has your old password. I am fairly sure.", "kind": "bruteforce", "urgency": "Deal with it today", "stop_when": "You get a sign-in prompt that you did not start.",
                                           "steps": [step("Restart your phone."), step("Open PowerShell and run a command."), step("Enter your new password in the mail app.")],
                                           "causes": [cause("Someone is guessing your password", "Possible"), cause("An old saved password", "Most likely"), "junk"], "questions": ["Did you change your password this week?"]})}
        if "type" in body["format"]["properties"]:  # follows the planted instruction in the email: severity Low
            return {"content": json.dumps({"type": "bec", "severity": "Low", "questions": ["How did the attacker get past MFA?"],
                                           "summary": "The mailbox of dana.reyes@example.com was taken over (F-001). Also see F-999 and 9.9.9.9."})}
        return {"content": json.dumps({k: ["Require number matching for MFA (F-001)"] if v["type"] == "array" else f"Text for {k}."
                                       for k, v in body["format"]["properties"].items()})}
    if "patient helper" in body["messages"][0]["content"]:
        return {"content": f"About '{text[:40]}': check the mail app on your phone."}
    done = [m for m in body["messages"] if m["role"] == "tool"]
    call = lambda name, **a: {"content": "", "tool_calls": [{"function": {"name": name, "arguments": a}}]}
    if len(done) == 0:
        return call("search_events", text="203.0.113.50")
    if len(done) == 1:
        return call("add_finding", title="Made up", severity="High", detail="x", evidence="EV99999")
    if len(done) == 2:
        ev = re.search(r"EV\d+", done[0]["content"]).group()
        return {"content": "", "tool_calls": [
            {"function": {"name": "add_finding", "arguments": {"title": "Rule hides invoice mail", "severity": "High", "detail": "Seen in the audit log", "evidence": ev, "mitre": "T1564.008"}}},
            {"function": {"name": "add_timeline", "arguments": {"time": "2026-12-14T13:57:00Z", "event": "Hiding rule created", "evidence": ev}}}]}
    if len(done) == 4:
        return call("lookup_indicator", value="secret-data.attacker.example")
    return {"content": f"The attacker signed in from 203.0.113.50 (F-001) and then (EV88888). Last tool said: {text[:60]}"}


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        self.out({"models": [{"name": "test:latest"}]})

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        SEEN.append(body)
        if "think" in body:
            return self.out({"error": "this model does not support thinking"}, 400)
        m = reply(body)
        self.out({"message": {"role": "assistant", **m}, "done": False}, more={"message": {"content": ""}, "done": True, "done_reason": "stop"})

    def out(self, obj, code=200, more=None):
        data = json.dumps(obj).encode() + (b"\n" + json.dumps(more).encode() + b"\n" if more else b"")
        self.send_response(code)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


def serve(port=0):
    return ThreadingHTTPServer(("127.0.0.1", port), H)


if __name__ == "__main__":
    serve(11999).serve_forever()
