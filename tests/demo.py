"""Local demo with the sample incident and scripted model answers. Data is thrown away. Only for trying the interface."""
import os
import sys
import tempfile
import threading
from pathlib import Path

sys.path[:0] = [str(Path(__file__).parent), str(Path(__file__).parent.parent)]
import fake_ollama

fake = fake_ollama.serve()
threading.Thread(target=fake.serve_forever, daemon=True).start()
os.environ.update(RHINO_DATA=tempfile.mkdtemp(prefix="rhino-demo-"), RHINO_SECRET="demo-only-" * 5, RHINO_PASSWORD="demo-password-only", RHINO_ASK_PASSWORD="demo-ask-only", RHINO_MODEL="test",
                  OLLAMA_URL=f"http://127.0.0.1:{fake.server_port}", RHINO_INSECURE_COOKIE="1", RHINO_BIND="127.0.0.1", RHINO_PORT=os.environ.get("PORT", "8099"))
from app import db, ingest, server

db.init()
org = db.run("INSERT INTO orgs(name) VALUES('Example Client')").lastrowid
cid = db.new_case(org, "Odd MFA prompts on the finance mailbox", "Dana in finance got several MFA prompts she did not start, then a supplier called about new bank details.", "Demo Analyst")
for p in sorted((Path(__file__).parent.parent / "samples").iterdir()):
    if p.suffix in (".eml", ".csv", ".json"):
        ingest.add(cid, p.name, p.read_bytes(), "Sample files", "Demo Analyst")
server.main()
