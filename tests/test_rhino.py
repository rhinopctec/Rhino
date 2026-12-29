"""Run with: python -m unittest discover -s tests"""
import http.client
import io
import json
import os
import sys
import tempfile
import threading
import time
import unittest
import zipfile
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "tests")]
import fake_ollama  # noqa: E402

FAKE = fake_ollama.serve()
threading.Thread(target=FAKE.serve_forever, daemon=True).start()
TMP = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
os.environ.update(RHINO_DATA=TMP.name, RHINO_SECRET="s" * 40, RHINO_PASSWORD="correct-horse-battery", RHINO_ASK_PASSWORD="only-for-asking", RHINO_MODEL="test",
                  OLLAMA_URL=f"http://127.0.0.1:{FAKE.server_port}", RHINO_INSECURE_COOKIE="1")

from docx import Document  # noqa: E402
from openpyxl import load_workbook  # noqa: E402

from app import agent, ask, connectors, everyday, db, docs, hunts, ingest, knowledge, news, playbooks, security, server  # noqa: E402

db.init()
agent.run_workers()
SAMPLES = sorted(p for p in (ROOT / "samples").iterdir() if p.suffix in (".eml", ".csv", ".json"))
GUID = "11111111-2222-3333-4444-555555555555"


def org(name, brand="rhinopctec"):
    return db.run("INSERT INTO orgs(name,brand) VALUES(?,?)", name, brand).lastrowid


def wait(cid):
    for _ in range(600):
        j = db.row("SELECT * FROM jobs WHERE case_id=? ORDER BY id DESC LIMIT 1", cid)
        if j["status"] not in ("queued", "running"):
            return j
        time.sleep(0.05)
    raise AssertionError("job did not finish")


def sample_case(name):
    cid = db.new_case(org(name), "Finance mailbox", "Dana saw odd MFA prompts", "Test Analyst")
    for p in SAMPLES:
        ingest.add(cid, p.name, p.read_bytes(), "test", "Test Analyst")
    return cid


class Parsing(unittest.TestCase):
    def test_times(self):
        for given, want in {"2026-12-14T13:05:02.1234567Z": "2026-12-14T13:05:02Z", "2026-12-14 08:05:02-05:00": "2026-12-14T13:05:02Z",
                            "12/14/2026 1:05:02 PM": "2026-12-14T13:05:02Z", "/Date(1797253502000)/": "2026-12-14T13:05:02Z",
                            "2026-12-14 13:05:02 UTC": "2026-12-14T13:05:02Z", "2026-12-14T13:05:02.8389625Z UTC": "2026-12-14T13:05:02Z", "nonsense": None, "": None}.items():
            self.assertEqual(ingest.parse_time(given), want, given)

    def test_addresses(self):
        for given, want in {"203.0.113.5:4433": "203.0.113.5", "[2001:db8::1]:443": "2001:db8::1", "::ffff:203.0.113.5": "203.0.113.5", "2001:db8::1": "2001:db8::1", "999.1.1.1": "", "x": ""}.items():
            self.assertEqual(ingest.clean_ip(given), want, given)

    def test_triage_zip_from_ir_command_suite(self):
        data = {"schema": "ircs-triage/1", "host": {"hostname": "PC-7"}, "risk": {"score": 80, "level": "High"},
                "findings": [{"severity": "High", "title": "Odd service", "detail": "d", "mitre": "T1543.003", "evidence": "e"}, {"severity": "High", "title": "Fine", "allowlisted": True}],
                "iocs": [{"type": "IP", "value": "203.0.113.9", "context": "c"}, {"type": "SHA256", "value": "A" * 64, "context": "c"}],
                "timeline": [{"time": "2026-12-14T10:00:00.0000000Z", "source": "Security", "event": "Service installed", "host": "PC-7"}]}
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            z.writestr("IR/triage.json", "\ufeff" + json.dumps(data))
        cid = db.new_case(org("zip"), "t", "", "a")
        ingest.add(cid, "..\\..\\evil/ev.zip", buf.getvalue(), "s", "a")
        self.assertEqual([f["title"] for f in db.rows("SELECT * FROM findings WHERE case_id=?", cid)], ["Odd service"])
        self.assertEqual({i["type"] for i in db.rows("SELECT * FROM iocs WHERE case_id=?", cid)}, {"ip", "sha256"})
        self.assertEqual(db.row("SELECT host FROM events WHERE case_id=?", cid)["host"], "PC-7")
        self.assertEqual(db.row("SELECT name FROM evidence WHERE case_id=?", cid)["name"], "ev.zip")

    def test_bad_files_are_kept_and_explained(self):
        cid = db.new_case(org("bad"), "t", "", "a")
        for name, body in (("a.json", b"{broken"), ("b.bin", b"\x00\x01"), ("c.zip", b"PK\x03\x04junk"), ("d.eml", b"\xff\xfe\x00"), ("e.csv", b"\x00\x00,\n")):
            ingest.add(cid, name, body, "s", "a")
        self.assertEqual(db.row("SELECT COUNT(*) n FROM evidence WHERE case_id=?", cid)["n"], 5)
        self.assertIn("could not be read", db.row("SELECT note FROM evidence WHERE case_id=? AND name='a.json'", cid)["note"])
        with self.assertRaisesRegex(ValueError, "already in the case"):
            ingest.add(cid, "again.json", b"{broken", "s", "a")

    def test_tampering_is_noticed(self):
        cid = db.new_case(org("tamper"), "t", "", "a")
        e = ingest.add(cid, "x.log", b"hello", "s", "a")
        self.assertEqual(ingest.verify(cid), [])
        p = db.case_dir(cid) / "evidence" / f"{e}_x.log"
        p.chmod(0o600)
        p.write_bytes(b"changed")
        self.assertEqual(ingest.verify(cid), [e])


class Detection(unittest.TestCase):
    def hunt(self, *lines):
        cid = db.new_case(org(f"d{time.time_ns()}"), "t", "", "a")
        ingest.add(cid, "x.log", "\n".join(lines).encode(), "s", "a")
        hunts.hunt_evidence(cid)
        return {f["key"]: f for f in db.rows("SELECT * FROM findings WHERE case_id=?", cid)}

    def test_ssh_guessing_with_and_without_success(self):
        bad = [f"Dec 14 10:00:{i:02d} web1 sshd[9]: Failed password for root from 203.0.113.8 port 22 ssh2" for i in range(12)]
        self.assertEqual(self.hunt(*bad)["logon:203.0.113.8"]["severity"], "Medium")
        won = self.hunt(*bad, "Dec 14 10:05:00 web1 sshd[9]: Accepted password for root from 203.0.113.8 port 22 ssh2")
        self.assertEqual(won["logon:203.0.113.8"]["severity"], "Critical")

    def test_quiet_logs_stay_quiet(self):
        self.assertEqual(self.hunt("Dec 14 10:00:00 web1 cron[1]: session opened for user root", "GET /restore-files.html 200", "backup finished, files restored",
                                   "2026-12-14T10:00:00Z EventID=4624 logon", "2026-12-14T10:00:00Z port 1102 opened"), {})

    def test_every_hunt_has_queries_that_fit(self):
        for h in hunts.HUNTS:
            self.assertTrue(h["lucene"] and (h["defender"] or h["sentinel"]), h["id"])
            for q in (h["defender"], h["sentinel"]):
                self.assertNotIn("%", q)
                if q:
                    self.assertIn("{days}", q)
                    self.assertTrue(q.endswith("take 200"))


class Runbooks(unittest.TestCase):
    def test_all_types_have_steps(self):
        self.assertEqual(set(playbooks.TYPES), set(playbooks.P))

    def test_evidence_cannot_add_commands(self):
        evil = {"user": "a'; Remove-Item C:\\ -Recurse; '", "host": "pc$(calc)", "ip": "1.1.1.1; calc"}
        for kind in playbooks.TYPES:
            text = json.dumps(playbooks.steps(kind, evil))
            self.assertNotIn("Remove-Item C:", text)
            self.assertNotIn("calc", text)
            self.assertNotRegex(text, r"\{(user|host|ip)\}")
        self.assertIn("dana@example.com", json.dumps(playbooks.steps("bec", {"user": "dana@example.com"})))


FEED = """<?xml version="1.0" encoding="utf-8"?><rss version="2.0" xmlns:dc="http://purl.org/dc/elements/1.1/"><channel><title>x</title>%s</channel></rss>"""


def story(title, link="https://www.bleepingcomputer.com/news/security/a/", topic="Security", author="A Writer", date="Mon, 28 Dec 2026 16:37:41 -0500", text="Hackers are exploiting a flaw. [...]"):
    return f"<item><title>{title}</title><link>{link}</link><pubDate>{date}</pubDate><dc:creator>{author}</dc:creator><category><![CDATA[{topic}]]></category><description><![CDATA[{text}]]></description></item>"


class News(unittest.TestCase):
    def setUp(self):
        db.run("DELETE FROM news")
        news.state.update(checked="", error="")
        news._seen.clear()

    def read(self, *stories):
        return news.parse((FEED % "".join(stories)).encode())

    def test_only_safe_security_stories_are_kept(self):
        got = self.read(story("Good &amp; new"), story("Deal", topic="Deals"), story("Ad", author="Sponsored by X"), story("Script", link="javascript:alert(1)"),
                        story("Elsewhere", link="https://www.bleepingcomputer.com.evil.example/a"), story("No date", date="soon"))
        self.assertEqual(got, [("https://www.bleepingcomputer.com/news/security/a/", "Good & new", "Hackers are exploiting a flaw.", "2026-12-28T21:37:41Z")])
        self.assertEqual(self.read(story("t", text="<img src=x onerror=1>&lt;b&gt;Hi"))[0][2], "Hi")
        for bad in (b"<!DOCTYPE x><rss/>", b"not xml"):
            self.assertRaises(news.NewsError, news.parse, bad)

    def test_update_keeps_old_news_when_the_site_is_down(self):
        with mock.patch.object(news, "fetch", return_value=(FEED % story("First")).encode()):
            self.assertTrue(news.update())
            self.assertTrue(news.update())
        with mock.patch.object(news, "fetch", side_effect=news.NewsError("Rhino could not reach the site")):
            self.assertFalse(news.update())
        v = news.view()
        self.assertEqual(([i["title"] for i in v["items"]], v["error"]), (["First"], "Rhino could not reach the site"))
        self.assertEqual(v["items"][0]["tags"], ["Under attack", "Vulnerability"])
        with mock.patch.object(news, "fetch", return_value=None):
            self.assertTrue(news.update())
        self.assertEqual(news.view()["error"], "")

    def test_old_news_is_dropped(self):
        with mock.patch.object(news, "KEEP", 2), mock.patch.object(news, "fetch", return_value=(FEED % "".join(story(f"S{d}", f"https://www.bleepingcomputer.com/{d}/", date=f"{d} Dec 2026 10:00:00 +0000") for d in (10, 12, 11))).encode()):
            news.update()
        self.assertEqual([i["title"] for i in news.latest()], ["S12", "S11"])

    def test_rhino_can_look_it_up_but_not_use_it_as_proof(self):
        with mock.patch.object(news, "fetch", return_value=(FEED % story("HaloPSA zero-day")).encode()):
            news.update()
        cid = db.new_case(org("news"), "t", "", "a")
        case = db.case(cid)
        self.assertIn("HaloPSA zero-day", agent.use_tool(case, "search_news", {"words": "halopsa"}))
        self.assertIn("not evidence", agent.use_tool(case, "search_news", {"words": ""}))
        self.assertIn("proves nothing", agent.use_tool(case, "search_news", {"words": "acme"}))
        self.assertNotIn("search_news", json.dumps(agent.tools_for(case)))
        self.assertTrue(agent.use_tool(case, "add_finding", {"title": "x", "severity": "High", "detail": "x", "evidence": "HaloPSA zero-day"}).startswith("Not saved"))

    def test_it_can_be_turned_off(self):
        with mock.patch.dict(os.environ, RHINO_NEWS="off"), mock.patch.object(news.threading, "Thread") as t:
            news.start()
            t.assert_not_called()
            self.assertEqual(news.view(), {"on": False})


class Everyday(unittest.TestCase):
    def test_many_ways_to_say_it(self):
        for key, lines in {
            "mail_password": ["My work email stopped on my phone after I changed my password yesterday. It still works on my computer.", "outlook wont sync since password reset", "My email stopped after I changed my password.", "I got a new password and now I can't get my mail"],
            "locked": ["I forgot my password", "I am locked out of my account.", "It says my password is wrong", "I typed my password and it says it is incorrect", "I can\u2019t log in", "My account is locked", "cannot sign in to my computer this morning"],
            "slow": ["My computer is very slow.", "laptop keeps freezing", "Everything is slow today", "my pc takes forever to start"],
            "internet": ["The internet is not working.", "wifi keeps dropping", "No internet at home", "Web pages won't load", "The internet is slow", "wi-fi password not working"],
            "printer": ["My printer is not working", "I can't print", "printer is out of paper", "The printer is offline", "printer is slow"],
            "shared": ["I cannot open a shared folder that worked yesterday.", "Can't access the network drive", "S: drive is missing"],
            "suspicious": ["I got a strange email.", "Is this email real? I am not sure", "I clicked a link in an email and now I am worried.", "I opened an attachment", "weird text from my bank"],
            "popup": ["A pop-up says my computer has a virus", "There is a virus warning on my screen that won't close"]}.items():
            for said in lines:
                self.assertEqual((everyday.find(said) or {}).get("key"), key, said)
                self.assertEqual(ask.emergencies(said), [], said)
        for other in ("How do I add a signature to my emails?", "My monitor is black", "My computer is slow since I downloaded a program", "slow computer " * 90):
            self.assertIsNone(everyday.find(other), other[:60])

    def test_sound_microphone_and_camera_are_not_mixed_up(self):
        for key, lines in {
            "sound": ["The sound on my laptop stopped working during a video call this morning. The other people could still hear me.", "I can't hear anyone on Zoom", "no sound", "My headset is not working", "they can hear me but I can't hear them", "I can barely hear people in Teams meetings", "my speakers are crackling", "volume is up but there's no audio", "Bluetooth headphones won't connect", "My mic works but I have no sound", "I cant hear them and they cant hear me", "The internet is fine but the sound in Teams doesn't work", "youtube has no sound", "everyone hears me fine but I hear nothing, no audio", "my airpods keep disconnecting from the laptop", "customer's voice is choppy, audio keeps cutting out", "computer is silent all of a sudden", "I have no audio on Google Meet", "sound is not coming out of my laptop", "my headphones only work in one ear", "speaker icon has a red x and nothing plays", "Teams call was silent for me but others heard me", "I joined the webinar and couldn't hear the speaker", "Sound comes out of my monitor instead of my headset", "the volume button does nothing", "Can't hear my coworkers when they talk in the meeting", "my laptop has no sound after the update", "I lost sound on my PC", "I can hear nothing in my meetings", "there's no sound when I play a video", "My laptop speakers don't work", "we can't hear the caller on speakerphone", "Headset connected but audio still plays from the laptop, sound problem", "I couldn't hear a thing in the training today", "my earbuds won't pair", "volume very low even at 100", "Everyone can hear me but the audio on my end is dead, no sound", "My sound is gone"],
            "microphone": ["Nobody can hear me on calls", "People can't hear me in Teams", "my mic isn't working", "My microphone stopped working", "The other person can not hear me but I hear them fine", "my boss says I'm very quiet, mic problem", "zoom doesn't pick up my microphone", "no sound from my microphone", "No one on the call could hear me", "microphone is blocked in chrome", "customers can hardly hear me when I use my headset", "My headset mic is not working", "they couldn't hear me at all this morning", "My camera works but my mic doesn't", "They keep telling me I'm on mute but I'm not", "My voice isn't coming through on Teams", "people say I sound like a robot", "mic mutes itself in every meeting", "My mic works in other apps but nobody can hear me on Zoom", "everyone says they can't hear me", "The client was unable to hear me", "My headset microphone is not detected", "my coworkers say my voice is very low", "my microphone is broken", "They said they could not hear me", "none of the people in the meeting heard me", "Zoom says my microphone is muted by the system", "my mic keeps cutting out", "The customer said he can't hear me", "I can hear them but they can't hear me", "Teams not detecting my mic"],
            "camera": ["My camera does not turn on in calls", "webcam not working", "My camera is black in Teams", "People can't see me on Zoom", "no one can see me but they can hear me", "camera not found", "My video won't show in meetings", "The sound works but my camera doesn't", "camera is blurry", "Teams says my camera is used by another app and I can't use it", "my mic is fine but the camera won't start", "I only see a black square instead of myself in Zoom", "The webcam light comes on but the picture is black", "Webex can't find my camera", "My face doesn't show up in video calls", "laptop camera shows a grey screen with a line through it", "My video is frozen in Teams", "my camera isn't showing in zoom", "camera error 0xA00F4244", "The other people can't see me", "I can't get my webcam to work", "I can't turn on my camera", "They hear me but can't see me", "My camera stopped working after lunch"],
            None: ["Our security camera is offline", "It sounds like a good plan, no problem", "I haven't heard back from HR and can't reach them", "How do I change my ringtone", "My laptop makes a weird sound", "I can't hear back from the vendor", "How do I record a meeting", "Which headset should I buy?", "I can't see the shared calendar", "The door camera stopped", "My phone doesn't ring", "How do I turn off the sound in Outlook", "Can people see me when my camera is off?", "Our cameras in the warehouse stopped recording", "How do I blur my background", "Where do I plug in my headset", "My mouse is broken", "Excel can't open", "I need a new camera for my office", "Can't open the sound recording file from the client", "Please help me mute notifications", "They told me my low disk space is a problem", "My manager says I should voice my opinion", "How do I share my screen", "The microwave is broken"]}.items():
            for said in lines:
                self.assertEqual((everyday.find(said) or {}).get("key"), key, said)
                self.assertEqual(ask.emergencies(said), [], said)
        for said in ("My camera turned on by itself", "My webcam light is on and I'm not using it", "My mic turns on on its own", "The microphone icon says in use when I am not in a call"):
            self.assertTrue(ask.emergencies(said), said)
        for said in ("My camera turns off by itself", "my camera switches off on its own", "My mic goes off by itself", "The camera on my laptop is not in use"):
            self.assertEqual(ask.emergencies(said), [], said)

    def test_emergencies_still_win(self):
        for said in ("My computer is slow and files are encrypted", "I got a strange email and typed my password on the page", "A pop-up said call Microsoft support and I let him into my computer", "The internet is slow and the mouse moves by itself",
                     "I told him my new password", "I entered my new password on a website from a link"):
            self.assertTrue(ask.emergencies(said), said)
        self.assertEqual(ask.emergencies("My email stopped after I changed my password.\nI entered my new password in the mail app and it still does not work"), [])

    def test_red_box_on_real_trouble_only(self):
        for said in ("Someone called saying they're from Microsoft support", "There's a message on my screen saying to pay bitcoin", "Our bank details were changed by a vendor email", "I lost my laptop on the train",
                     "I got a call from someone asking for a code", "I sent an email to the wrong person with client information", "I think I've been hacked", "An email says someone signed in to my account from Russia",
                     "My antivirus says it found a threat", "I entered my credit card on a site that looks fake", "somebody stole my work phone", "my phone was stolen last night", "The IT guy called and wanted my password",
                     "I plugged in a USB stick I found in the parking lot", "My email is sending messages I didn't write", "A customer says they got a weird email from me", "Supplier sent an updated bank account for the invoice", "I shared a spreadsheet with the wrong client",
                     "A lady from my bank called and asked for my PIN", "Payroll emailed me asking to change my direct deposit", "I got a text with a code I didn't request", "Files on the server have a weird ending and won't open",
                     "Someone is using my account", "The ceo texted me from a new number needing a favor", "I paid the wrong vendor", "My webcam light is on and I'm not using it"):
            self.assertTrue(ask.emergencies(said), said)
        for said in ("I left my badge at home", "I need to call support, what is the phone number?", "I called support and nobody answered", "My phone is lost its connection to wifi", "I can't find my file on the computer", "I lost internet on my laptop",
                     "My calls to support go to voicemail", "I was sent a new password by IT and it does not work", "I left my laptop at home", "I can't find the phone settings", "My laptop won't turn on", "Excel keeps crashing", "My coworker called in sick and I need her files", "The scanner found no computer", "I forgot my phone at home", "How do I change my password",
                     "I dropped my laptop and the screen cracked", "Someone in my office is using the printer", "My manager needs a new monitor", "My camera does not turn on in calls", "Why does my computer update every day"):
            self.assertEqual(ask.emergencies(said), [], said)

    def test_guides_are_complete_and_safe(self):
        for g in everyday.GUIDES:
            a = everyday.answer(g)
            self.assertTrue(set(ask.tidy(a)) <= set(a), g["key"])
            self.assertIn(g["kind"], [*playbooks.TYPES, ask.NOT_SECURITY])
            self.assertIn(g["urgency"], ask.URGENT)
            self.assertGreaterEqual(len(g["steps"]), 3)
            for s in g["steps"]:
                self.assertFalse(ask.RISKY.search(s["do"]), s["do"])
            for c in g["causes"]:
                self.assertTrue(all(c.values()) and c["likelihood"] in ask.LIKELY, c)
        self.assertIn("new one", str(everyday.BY_KEY["mail_password"]["steps"]))


class Emergencies(unittest.TestCase):
    def test_everyday_words_get_urgent_advice(self):
        for said, want in {"All my files are locked and there is a note": "Do not pay", "I clicked the link and typed my password": "change that password",
                           "I sent the money to the new bank": "call the bank", "A man from Microsoft called me": "hang up", "I bought gift cards for my boss": "call the bank",
                           "My phone keeps asking me to approve a sign-in": "press No", "I keep getting sign-in codes I did not ask for.": "press No"}.items():
            self.assertIn(want, " ".join(ask.emergencies(said)), said)
        for calm in ("My printer is out of paper", "The computer is slow", "I cannot open a shared folder", "I forgot my password", "How do I set up the authenticator app?"):
            self.assertEqual(ask.emergencies(calm), [], calm)

    def test_a_calming_answer_never_beats_the_red_box(self):
        # What the real model said on 2026-12-28 to someone being flooded with sign-in prompts
        bad = dict(opinion="Your phone is probably trying to sign you into an app. This is a common glitch, not an attack. I am about 80% sure it is just a setting issue.", kind="not_security", urgency="Not urgent",
                   steps=[{"do": "Tap the three dots and select 'Remove' or 'Delete'.", "expect": ""}, {"do": "Take a photo and send it to me.", "expect": ""}, {"do": "Wait 10 minutes.", "expect": "It stops."}],
                   stop_when="x", causes=[{"cause": "A glitch", "likelihood": "Most likely"}], questions=[])
        a = ask.tidy(bad)
        self.assertEqual((a["opinion"], [s["do"] for s in a["steps"]], len(a["for_it"])), ("Your phone is probably trying to sign you into an app.", ["Wait 10 minutes."], 1))
        q = "My phone keeps asking me to approve a sign-in and I am not signing in anywhere. Should I just press yes?"
        aid = db.run("INSERT INTO asks(time,analyst,owner,question,answer) VALUES('t','Sam','',?,?)", q, json.dumps(a)).lastrowid
        row = db.row("SELECT * FROM asks WHERE id=?", aid)
        v = ask.view(row)
        self.assertIn("press No", v["emergency"][0])
        self.assertEqual((v["answer"]["steps"], v["answer"]["urgency"]), ([], "Call someone now"))
        self.assertIn("could be an attack", v["answer"]["opinion"])
        self.assertNotIn("glitch, not", ask.transcript(row, []))
        self.assertIn("press No", ask.hints(q))
        with mock.patch.object(ask.brain, "chat", return_value={"content": "Relax, this is not an attack. Press yes.", "cut": False}):
            ask.follow_up(mock.Mock(), row, f"ASK-{aid}")
        self.assertIn("press No", db.row("SELECT content FROM messages WHERE case_id=?", f"ASK-{aid}")["content"])

    def test_serious_problems_are_never_played_down(self):
        a = dict(opinion="x", kind="ransomware", urgency="Not urgent", steps=[{"do": "Turn off your antivirus", "expect": ""}], stop_when="", causes=[{"cause": "c", "likelihood": "?"}], questions=None)
        t = ask.tidy(a)
        self.assertEqual((t["urgency"], t["steps"], t["for_it"]), ("Call someone now", [], ["Turn off your antivirus"]))


class FieldGuide(unittest.TestCase):
    def finding(self, **k):
        return {"id": "F-001", "key": "", "severity": "High", "mitre": "T1486", "source": "Rule", "status": "New", **k}

    def test_stop_signs(self):
        self.assertIn("F-001", knowledge.stop_signs([self.finding()])[0])
        self.assertEqual(knowledge.stop_signs([self.finding(mitre="", severity="Critical", key="logon:203.0.113.5")]), ["An attacker may be signed in (F-001)"])
        for quiet in (dict(status="False positive"), dict(severity="Medium"), dict(source="Rhino"), dict(mitre="T1564.008"), dict(mitre="", key="logon:x")):
            self.assertEqual(knowledge.stop_signs([self.finding(**quiet)]), [], quiet)
        self.assertTrue(knowledge.stop_signs([self.finding(source="Rhino", status="Confirmed")]))

    def test_event_numbers_are_explained(self):
        cid = db.new_case(org("numbers"), "t", "", "a")
        ingest.add(cid, "x.csv", b"TimeGenerated,EventID,Computer,Account\n2026-12-14T10:00:00Z,4740,DC1,bob\n", "s", "a")
        self.assertIn("account locked out", agent.use_tool(db.case(cid), "search_events", {"text": "4740"}))
        self.assertEqual(knowledge.meaning("port=4740"), "")

    def test_guides_match_known_types(self):
        self.assertLessEqual(set(knowledge.GUIDE), set(playbooks.TYPES))
        self.assertEqual(set(knowledge.SEVERITY), set(agent.SEVERITIES))


class FullCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cid = sample_case("full")
        agent.start(cls.cid, "full")
        cls.job = wait(cls.cid)
        cls.case = db.case(cls.cid)

    def test_finished(self):
        self.assertEqual(self.job["status"], "done", self.job["progress"])
        self.assertEqual(self.case["type"], "bec")

    def test_planted_instruction_cannot_lower_severity(self):
        self.assertEqual(self.case["severity"], "Critical")

    def test_detections(self):
        keys = {f["key"] for f in db.rows("SELECT key FROM findings WHERE case_id=?", self.cid)}
        for k in ("hunt:mail-rule", "logon:203.0.113.50", "mfa:dana.reyes@example.com", "travel:dana.reyes@example.com"):
            self.assertIn(k, keys)

    def test_model_is_taught_the_guide(self):
        sent = json.dumps(fake_ollama.SEEN)
        self.assertIn("or a new mail rule or odd sign-in followed the click", sent)
        self.assertIn("suspicious and unexplained", sent)

    def test_ticket_note(self):
        note = next((db.case_dir(self.cid) / "documents").glob("*Ticket Note*")).read_text("utf-8-sig")
        for part in ("What: Finance mailbox", "2026-12-14", "user dana.reyes@example.com", "address 203.0.113.50", "SHA-256", "Verdict: [not decided]", "Next:"):
            self.assertIn(part, note)

    def test_warns_to_call_the_lead(self):
        signs = knowledge.stop_signs(db.rows("SELECT * FROM findings WHERE case_id=?", self.cid))
        self.assertTrue(any("signed in" in s for s in signs), signs)

    def test_invented_references_are_marked(self):
        self.assertIn("(F-001)", self.case["summary"])
        self.assertNotIn("F-999", self.case["summary"])
        self.assertIn("9.9.9.9 [not in evidence]", self.case["summary"])
        self.assertIn("203.0.113.50 (F-001)", self.case["review"]["narrative"])
        self.assertIn("[reference not found]", self.case["review"]["narrative"])

    def test_timeline_starts_with_the_attack(self):
        marks = docs.timeline(self.cid)
        self.assertIn("Email failed sender checks", marks[0]["event"])
        self.assertFalse([m for m in marks if "198.51.100.20" in m["event"]])

    def test_findings_need_real_evidence(self):
        titles = [f["title"] for f in db.rows("SELECT * FROM findings WHERE case_id=? AND source='Rhino'", self.cid)]
        self.assertEqual(titles, ["Rule hides invoice mail"])

    def test_model_cannot_send_out_unknown_values(self):
        self.assertIn("Only indicators already on the case list", self.case["review"]["narrative"] + json.dumps(fake_ollama.SEEN))

    def test_runbook_names_the_right_account(self):
        self.assertEqual(agent.entities(self.cid), {"user": "dana.reyes@example.com", "host": "", "ip": "203.0.113.50"})

    def test_documents(self):
        made = db.rows("SELECT * FROM documents WHERE case_id=?", self.cid)
        self.assertEqual({d["kind"] for d in made}, set(docs.KINDS))
        folder = db.case_dir(self.cid) / "documents"
        for d in made:
            self.assertIn("DRAFT", d["file"])
            if d["file"].endswith(".docx"):
                doc = Document(folder / d["file"])
                self.assertIn("DRAFT", "\n".join(p.text for p in doc.paragraphs))
        text = "\n".join(p.text for p in Document(folder / next(d["file"] for d in made if d["kind"] == "runbook")).paragraphs)
        self.assertIn("Revoke-MgUserSignInSession -UserId 'dana.reyes@example.com'", text)

    def test_export_has_hashes(self):
        with zipfile.ZipFile(docs.bundle(self.cid)) as z:
            names = z.namelist()
            self.assertEqual(sum(n.startswith("evidence/") for n in names), 3)
            self.assertEqual(len(z.read("SHA256SUMS.txt").decode().splitlines()), len(names) - 1)

    def test_analyst_rating_stays(self):
        cid = sample_case("manual")
        db.run("UPDATE cases SET severity='Medium', type='insider' WHERE id=?", cid)
        agent.save_review(cid, manual=["severity", "type"])
        agent.start(cid, "triage")
        wait(cid)
        c = db.case(cid)
        self.assertEqual((c["severity"], c["type"]), ("Medium", "insider"))


class WithoutModel(unittest.TestCase):
    def test_case_still_gets_detections_and_documents(self):
        cid = sample_case("offline")
        with mock.patch.object(agent.brain, "URL", "http://127.0.0.1:9"):
            agent.start(cid, "full")
            j = wait(cid)
        self.assertEqual(j["status"], "failed")
        self.assertGreaterEqual(db.row("SELECT COUNT(*) n FROM findings WHERE case_id=?", cid)["n"], 5)
        self.assertEqual(db.row("SELECT COUNT(*) n FROM documents WHERE case_id=?", cid)["n"], len(docs.KINDS))


class Documents(unittest.TestCase):
    def test_hostile_values(self):
        cid = db.new_case(org("hostile", "neutral"), "=cmd|'/c calc'!A1 \x07", "bad \x00 text", "a")
        ingest.add_ioc(cid, "domain", "=evil()", "@ctx", True)
        for k in docs.KINDS:
            docs.create(cid, k)
        folder = db.case_dir(cid) / "documents"
        wb = load_workbook(next(folder.glob("*.xlsx")))
        self.assertFalse([c.value for ws in wb for r in ws.iter_rows() for c in r if c.data_type == "f"])
        self.assertIn("'=evil()", next(folder.glob("*.csv")).read_text("utf-8-sig"))


class Connections(unittest.TestCase):
    def setUp(self):
        self.a, self.b = org(f"A {self.id()}"), org(f"B {self.id()}")
        connectors.save(self.a, "defender", {"tenant": GUID, "client_id": GUID, "client_secret": "top-secret"})

    def test_keys_are_encrypted_and_not_shown(self):
        self.assertNotIn("top-secret", json.dumps(db.row("SELECT * FROM orgs WHERE id=?", self.a)))
        self.assertNotIn("top-secret", json.dumps(server.home(mock.Mock(role="analyst"))))
        self.assertEqual(connectors.settings(self.a)["defender"]["client_secret"], "top-secret")

    def test_one_organization_cannot_use_anothers(self):
        with self.assertRaisesRegex(connectors.ConnectorError, "not connected"):
            connectors.search(self.b, "defender", "DeviceInfo")

    def test_saved_key_is_not_sent_to_a_new_address(self):
        connectors.save(self.a, "wazuh", {"url": "https://siem:9200", "username": "u", "index": "wazuh-alerts-*", "password": "p"})
        connectors.save(self.a, "wazuh", {"url": "https://siem:9200", "username": "u", "index": "other-*"})
        with self.assertRaisesRegex(ValueError, "password"):
            connectors.save(self.a, "wazuh", {"url": "https://other:9200", "username": "u", "index": "other-*"})
        with self.assertRaises(ValueError):
            connectors.save(self.a, "wazuh", {"url": "http://siem:9200", "username": "u", "index": "x", "password": "p"})

    def test_hunt_results_become_evidence_once(self):
        cid = db.new_case(self.a, "t", "", "a")
        calls = []

        def fake(url, headers=None, body=None, form=None, **k):
            calls.append((url, body))
            if "oauth2" in url:
                return {"access_token": "tok"}
            return {"results": [{"Timestamp": "2026-12-14T10:00:00Z", "DeviceName": "pc1", "AccountName": "bob", "ProcessCommandLine": "psexec \\\\pc2 cmd"}] if "psexec" in body["Query"] else []}
        with mock.patch.object(connectors, "http", fake):
            for _ in range(2):
                agent.start(cid, "hunt")
                self.assertEqual(wait(cid)["status"], "done")
        self.assertEqual(db.row("SELECT COUNT(*) n FROM evidence WHERE case_id=?", cid)["n"], 1)
        self.assertTrue(db.row("SELECT 1 FROM findings WHERE case_id=? AND key='hunt:lateral-movement'", cid))
        self.assertTrue(all("{days}" not in (b or {}).get("Query", "") for _, b in calls))

    def test_reputation_lookup(self):
        connectors.save(self.a, "virustotal", {"api_key": "k"})
        cid = db.new_case(self.a, "t", "", "a")
        ingest.add_ioc(cid, "ip", "203.0.113.4", "c", True)
        i = db.row("SELECT * FROM iocs WHERE case_id=?", cid)
        with mock.patch.object(connectors, "http", lambda *a, **k: {"data": {"attributes": {"last_analysis_stats": {"malicious": 9, "harmless": 50}}}}):
            self.assertIn("Malicious", connectors.lookup(db.case(cid), i["id"]))
        with self.assertRaises(connectors.ConnectorError):
            connectors.lookup(db.case(db.new_case(self.a, "other", "", "a")), i["id"])


class Web(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = server.ThreadingHTTPServer(("127.0.0.1", 0), server.Handler)
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        security._fails.clear()

    def call(self, method, path, body=None, cookie="", raw=None, **headers):
        c = http.client.HTTPConnection("127.0.0.1", self.srv.server_port, timeout=20)
        h = {"X-Rhino": "1", "Cookie": cookie, **{k.replace("_", "-"): v for k, v in headers.items()}}
        c.request(method, path, raw if raw is not None else json.dumps(body) if body is not None else None, h)
        r = c.getresponse()
        data = r.read()
        c.close()
        return r, data

    def login(self, password="correct-horse-battery"):
        r, _ = self.call("POST", "/api/login", {"password": password})
        self.assertEqual(r.status, 200)
        return r.headers["Set-Cookie"].split(";")[0]

    def test_everything_needs_sign_in(self):
        for m, p in (("GET", "/api/home"), ("GET", "/api/asks/1"), ("POST", "/api/asks"), ("GET", "/api/cases/IR-2026-001"), ("GET", "/api/cases/IR-2026-001/export"), ("POST", "/api/cases"), ("DELETE", "/api/orgs/1/connectors/wazuh")):
            self.assertEqual(self.call(m, p, {})[0].status, 401, p)

    def test_forged_and_odd_requests(self):
        ck = self.login()
        self.assertEqual(self.call("POST", "/api/orgs", {}, ck, X_Rhino="0")[0].status, 403)
        for p in ("/../app/server.py", "/%2e%2e/app/db.py", "/static/app.js", "/api/cases/../../x"):
            self.assertEqual(self.call("GET", p, cookie=ck)[0].status, 404, p)
        self.assertEqual(self.call("POST", "/api/orgs", None, ck, raw="[1]")[0].status, 400)

    def test_lockout(self):
        for _ in range(8):
            self.assertEqual(self.call("POST", "/api/login", {"password": "no"}, X_Real_IP="5.5.5.5")[0].status, 401)
        self.assertEqual(self.call("POST", "/api/login", {"password": "correct-horse-battery"}, X_Real_IP="5.5.5.5")[0].status, 429)
        self.login()

    def test_ask_only_sign_in(self):
        boss, one, two = self.login(), self.login("only-for-asking"), self.login("only-for-asking")
        go = lambda ck, m, p, b=None: json.loads(self.call(m, p, b, ck)[1])
        self.assertEqual(set(go(one, "GET", "/api/home")), {"role", "asks"})
        self.assertIn("Enter the question", go(one, "POST", "/api/asks", {"question": " "})["error"])
        aid = go(one, "POST", "/api/asks", {"question": "I keep being asked for my password. Event 4625."})["id"]
        wait(f"ASK-{aid}")
        s = go(one, "GET", f"/api/asks/{aid}")
        self.assertEqual([c["cause"] for c in s["answer"]["causes"]], ["An old saved password", "Someone is guessing your password"])
        self.assertEqual(([x["do"][:7] for x in s["answer"]["steps"]], len(s["answer"]["for_it"])), (["Restart", "Enter y"], 1))
        self.assertIn("Windows event 4625 means: failed logon", json.dumps(fake_ollama.SEEN))
        self.assertEqual((s["answer"]["urgency"], s["emergency"]), ("Deal with it today", []))
        row = db.row("SELECT * FROM asks WHERE id=?", aid)
        self.assertEqual(ask.view({**row, "question": "I typed my password on a fake page"})["answer"]["urgency"], "Call someone now")
        go(one, "POST", f"/api/asks/{aid}/chat", {"message": "That did not help"})
        wait(f"ASK-{aid}")
        self.assertEqual([m["role"] for m in go(one, "GET", f"/api/asks/{aid}")["messages"]], ["analyst", "rhino"])
        # Another Ask-only person sees none of it, and nobody with that sign-in reaches a case
        self.assertEqual(go(two, "GET", "/api/home")["asks"], [])
        for m, p in (("GET", ""), ("POST", "/chat"), ("POST", "/stop"), ("POST", "/again"), ("DELETE", "")):
            self.assertEqual(self.call(m, f"/api/asks/{aid}{p}", {"message": "x"}, two)[0].status, 404, (m, p))
        blocked = {(m, pattern.pattern) for m, pattern, _ in server.ROUTES if not pattern.pattern.startswith(("/api/asks", "/api/home", "/api/brain"))}
        self.assertGreater(len(blocked), 15)
        for m, pattern in blocked:
            path = pattern.replace(r"\Z", "").replace(r"(IR-\d{4}-\d{3,})", "IR-2026-001").replace(r"(\d+)", "1").replace(r"(\w+)", "wazuh").replace(r"(E-\d+)", "E-001").replace(r"(F-\d+)", "F-001").replace(r"(A-\d+)", "A-001")
            self.assertNotIn("(", path)
            self.assertEqual(self.call(m, path, {}, one)[0].status, 403, path)
        # The analyst sees the question and can delete it
        self.assertIn(aid, [a["id"] for a in go(boss, "GET", "/api/home")["asks"]])
        go(boss, "DELETE", f"/api/asks/{aid}")
        self.assertEqual(self.call("GET", f"/api/asks/{aid}", cookie=boss)[0].status, 404)

    def test_question_feeds_a_case_as_a_statement(self):
        ck, helper = self.login(), self.login("only-for-asking")
        go = lambda m, p, b=None: json.loads(self.call(m, p, b, ck)[1])
        aid = json.loads(self.call("POST", "/api/asks", {"question": "All my files have been encrypted and vssadmin was on screen"}, helper, X_Analyst="Sam")[1])["id"]
        wait(f"ASK-{aid}")
        cid = db.new_case(org("statement"), "t", "", "a")
        self.assertEqual(self.call("POST", f"/api/asks/{aid}/case", {"case": cid}, helper)[0].status, 403)
        self.assertEqual(self.call("POST", f"/api/asks/{aid}/case", {"case": "IR-2020-001"}, ck)[0].status, 404)
        ev = go("POST", f"/api/asks/{aid}/case", {"case": cid})["evidence"]
        self.assertIn("already in the case", go("POST", f"/api/asks/{aid}/case", {"case": cid})["error"])
        go("POST", f"/api/asks/{aid}/chat", {"message": "It started at nine"})
        wait(f"ASK-{aid}")
        go("POST", f"/api/asks/{aid}/case", {"case": cid})
        s = go("GET", f"/api/cases/{cid}")
        r = s["case"]["review"]
        self.assertEqual((len(s["evidence"]), len(r["statements"]), len(r["to_check"]), s["events"]), (2, 1, 2, 0))
        self.assertIn("It started at nine", r["statements"][0]["said"])
        self.assertNotIn("old password", r["statements"][0]["said"])
        # Words alone set off no detection, and cannot back a finding or a timeline entry
        hunts.hunt_evidence(cid)
        case = db.case(cid)
        for name, a in (("add_finding", {"title": "Ransomware", "severity": "Critical", "detail": "x"}), ("add_timeline", {"time": "2026-12-14T09:00:00Z", "event": "x"})):
            self.assertIn("statement alone", agent.use_tool(case, name, {**a, "evidence": ev}))
        self.assertEqual((db.rows("SELECT * FROM findings WHERE case_id=?", cid), docs.timeline(cid)), ([], []))
        self.assertIn("Sam said: All my files", agent.brief(case))
        docs.create(cid, "incident_report")
        text = "\n".join(p.text for p in Document(next((db.case_dir(cid) / "documents").glob("*Report*"))).paragraphs)
        self.assertIn("Statement by Sam", text)
        self.assertIn("still open", text)
        go("PATCH", f"/api/cases/{cid}", {"drop_check": r["to_check"][0]})
        self.assertEqual(go("GET", f"/api/cases/{cid}")["case"]["review"]["to_check"], r["to_check"][1:])
        self.assertTrue(go("POST", f"/api/cases/{cid}/verify", {})["ok"])
        db.run("UPDATE cases SET status='Closed' WHERE id=?", cid)
        self.assertIn("closed", go("POST", f"/api/asks/{aid}/case", {"case": cid})["error"])

    def test_written_guide_needs_no_model_and_can_be_refused(self):
        ck = self.login("only-for-asking")
        get = lambda: json.loads(self.call("GET", f"/api/asks/{aid}", cookie=ck)[1])
        with mock.patch.object(agent.brain, "URL", "http://127.0.0.1:9"):
            aid = json.loads(self.call("POST", "/api/asks", {"question": "My email stopped after I changed my password."}, ck)[1])["id"]
            wait(f"ASK-{aid}")
        self.assertEqual((get()["guide"], get()["emergency"]), ("Email stopped after a password change", []))
        self.call("POST", f"/api/asks/{aid}/again", {}, ck)
        wait(f"ASK-{aid}")
        self.assertEqual((get()["guide"], get()["answer"]["steps"][0]["do"]), ("", "Restart your phone."))

    def test_ask_password_can_be_off(self):
        with mock.patch.dict(os.environ, RHINO_ASK_PASSWORD=""):
            self.assertEqual(self.call("POST", "/api/login", {"password": ""}, X_Real_IP="6.6.6.6")[0].status, 401)
        with mock.patch.dict(os.environ, RHINO_ASK_PASSWORD="correct-horse-battery"), self.assertRaises(RuntimeError):
            security.check_config()

    def test_ask_says_when_the_model_is_down(self):
        ck = self.login()
        with mock.patch.object(agent.brain, "URL", "http://127.0.0.1:9"):
            aid = json.loads(self.call("POST", "/api/asks", {"question": "My second monitor went black after I moved my desk."}, ck)[1])["id"]
            wait(f"ASK-{aid}")
        s = json.loads(self.call("GET", f"/api/asks/{aid}", cookie=ck)[1])
        self.assertEqual((s["answer"], s["job"]["status"]), (None, "failed"))
        self.assertIn("not available", s["job"]["progress"][-1]["text"])

    def test_whole_flow(self):
        ck = self.login()
        go = lambda m, p, b=None, **k: json.loads(self.call(m, p, b, ck, **k)[1])
        oid = go("POST", "/api/orgs", {"name": "Web client", "kind": "client", "brand": "neutral"})["id"]
        self.assertIn("exists", go("POST", "/api/orgs", {"name": "Web client", "kind": "client", "brand": "neutral"})["error"])
        cid = go("POST", "/api/cases", {"org": oid, "title": "From the web"}, X_Analyst="Pat%20Lee")["id"]
        p = SAMPLES[1]
        self.assertEqual(go("POST", f"/api/cases/{cid}/evidence", None, raw=p.read_bytes(), X_File_Name=p.name)["id"], "E-001")
        go("POST", f"/api/cases/{cid}/run", {"kind": "triage"})
        wait(cid)
        go("POST", f"/api/cases/{cid}/chat", {"message": "What happened?"})
        wait(cid)
        s = go("GET", f"/api/cases/{cid}")
        self.assertEqual([m["role"] for m in s["messages"]], ["analyst", "rhino"])
        self.assertEqual(s["case"]["analyst"], "Pat Lee")
        go("PATCH", f"/api/cases/{cid}/actions/{s['actions'][0]['id']}", {"status": "Done"})
        go("PATCH", f"/api/cases/{cid}/findings/F-001", {"status": "False positive"})
        name = go("POST", f"/api/cases/{cid}/documents", {"kind": "incident_report", "final": True})["files"][0]
        self.assertNotIn("DRAFT", name)
        s = go("GET", f"/api/cases/{cid}")
        r, data = self.call("GET", f"/api/cases/{cid}/documents/{s['documents'][0]['id']}", cookie=ck)
        self.assertEqual((r.status, data[:2]), (200, b"PK"))
        self.assertIn("default-src 'none'", r.headers["Content-Security-Policy"])
        self.assertEqual(go("POST", f"/api/cases/{cid}/verify", {})["ok"], True)
        shut = lambda **b: go("PATCH", f"/api/cases/{cid}", {"status": "Closed", **b})
        self.assertIn("Set a verdict", shut()["error"])
        self.assertIn("stays open", shut(verdict="Not sure")["error"])
        self.assertIn("Write the reason", shut(verdict="Benign activity")["error"])
        self.assertEqual(go("GET", f"/api/cases/{cid}")["case"]["status"], "Open")
        self.assertEqual(shut(verdict="Benign activity", verdict_reason="Approved test, confirmed by Lee"), {})
        self.assertEqual(go("GET", f"/api/cases/{cid}")["case"]["status"], "Closed")
        go("POST", "/api/logout", {})
        self.assertEqual(self.call("GET", "/api/home", cookie=ck)[0].status, 401)


@unittest.skipUnless(os.environ.get("RHINO_TEST_EVTX"), "needs the evtx package and a sample log")
class EventLog(unittest.TestCase):
    def test_reads_windows_log(self):
        cid = db.new_case(org("evtx"), "t", "", "a")
        ingest.add(cid, "s.evtx", Path(os.environ["RHINO_TEST_EVTX"]).read_bytes(), "s", "a")
        n = db.row("SELECT COUNT(*) n, SUM(time IS NULL) undated, SUM(host='') nameless FROM events WHERE case_id=?", cid)
        self.assertGreater(n["n"], 10)
        self.assertEqual((n["undated"], n["nameless"]), (0, 0), db.row("SELECT note FROM evidence WHERE case_id=?", cid))


if __name__ == "__main__":
    unittest.main()
