"""Writes the case documents from the case record. Nothing here calls the model."""
import csv
import hashlib
import io
import json
import re
import zipfile
from pathlib import Path

from docx import Document
from docx.enum.section import WD_ORIENT
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Inches, Pt, RGBColor
from openpyxl import Workbook
from openpyxl.styles import Alignment, Font, PatternFill
from openpyxl.utils import get_column_letter

from . import db, hunts, knowledge, playbooks

STATIC = Path(__file__).parent / "static"
KINDS = {
    "incident_report": ("Incident Report", "docx"), "executive_brief": ("Executive Brief", "docx"),
    "runbook": ("Response Runbook", "docx"), "hunt_report": ("Threat Hunt Report", "docx"),
    "post_mortem": ("Post Mortem", "docx"), "custody": ("Evidence and Chain of Custody", "docx"),
    "communications": ("Communication Drafts", "docx"), "notification": ("Notification Worksheet", "docx"),
    "handover": ("Shift Handover", "docx"), "ticket": ("Ticket Note", "txt"), "workbook": ("Case Workbook", "xlsx"), "indicators": ("Indicator List", "csv")}
BRANDS = {"rhinopctec": dict(accent="E86A00", logo="logo-doc.png", name="RhinoPCTec"), "neutral": dict(accent="1F4E79", logo=None, name="")}
MISSING = "Not written yet. Run the matching Rhino step, or fill this in."
BAD_XML = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\ufffe\uffff\ud800-\udfff]")


def clean(v):
    return BAD_XML.sub("", str(v if v is not None else ""))


def defang(kind, value):
    if kind in ("ip", "domain", "url", "email"):
        value = re.sub(r"^http", "hxxp", value, flags=re.I).replace(".", "[.]").replace("@", "[@]")
    return value


class Doc:
    def __init__(self, case, title, final, wide=False):
        self.case, self.brand = case, BRANDS.get(case["brand"], BRANDS["neutral"])
        self.d = d = Document()
        self.accent = RGBColor.from_string(self.brand["accent"])
        s = d.sections[0]
        s.page_width, s.page_height = Inches(8.5), Inches(11)
        if wide:
            s.orientation = WD_ORIENT.LANDSCAPE
            s.page_width, s.page_height = Inches(11), Inches(8.5)
        s.left_margin = s.right_margin = Inches(0.9)
        s.top_margin = s.bottom_margin = Inches(0.8)
        self.width = (s.page_width - s.left_margin - s.right_margin) / 914400
        n = d.styles["Normal"]
        n.font.name, n.font.size = "Calibri", Pt(10.5)
        n.paragraph_format.space_after = Pt(6)
        for level, size in ((1, 15), (2, 12)):
            st = d.styles[f"Heading {level}"]
            st.font.name, st.font.size, st.font.bold = "Calibri", Pt(size), True
            st.font.color.rgb = self.accent if level == 1 else RGBColor(0x26, 0x26, 0x2B)
            st.element.rPr.rFonts.set(qn("w:asciiTheme"), "")
            for a in ("asciiTheme", "hAnsiTheme", "eastAsiaTheme", "cstheme"):
                st.element.rPr.rFonts.attrib.pop(qn(f"w:{a}"), None)
            st.paragraph_format.space_before, st.paragraph_format.space_after = Pt(14), Pt(4)
        if self.brand["logo"]:
            d.add_picture(str(STATIC / self.brand["logo"]), width=Inches(2.3))
        p = d.add_paragraph()
        r = p.add_run(title)
        r.bold, r.font.size = True, Pt(24)
        p.paragraph_format.space_after = Pt(0)
        self.p(f"{case['id']}: {case['title']}", size=13)
        d.core_properties.title, d.core_properties.author = clean(f"{title} {case['id']}"), clean(case["analyst"] or "Rhino")
        self.table(["Organization", "Type", "Severity", "Status", "Lead analyst", "Prepared"],
                   [[case["org"], playbooks.TYPES[case["type"]], case["severity"], case["status"], case["analyst"] or "Not set", db.now().replace("T", " ").replace("Z", " UTC")]])
        self.p("Reviewed and approved by the lead analyst." if final else
               "DRAFT. Parts of this document were written by Rhino, an AI assistant. Check it against the evidence before you share it.", bold=not final, color=None if final else self.accent)
        f = s.footer.paragraphs[0]
        f.alignment = WD_ALIGN_PARAGRAPH.CENTER
        run = f.add_run(clean(f"{case['id']} {title}{'' if final else ' DRAFT'}. Confidential. Page "))
        run.font.size = Pt(8)
        run = f.add_run()
        run.font.size = Pt(8)
        for kind, text in (("begin", None), (None, "PAGE"), ("end", None)):
            el = OxmlElement("w:fldChar" if kind else "w:instrText")
            if kind:
                el.set(qn("w:fldCharType"), kind)
            else:
                el.text = text
            run._r.append(el)

    def h(self, text, level=1):
        self.d.add_heading(clean(text), level)

    def p(self, text, bold=False, size=None, color=None, style=None, mono=False):
        p = self.d.add_paragraph(style=style)
        r = p.add_run(clean(text))
        r.bold = bold
        if size:
            r.font.size = Pt(size)
        if color is not None:
            r.font.color.rgb = color
        if mono:
            r.font.name, r.font.size = "Consolas", Pt(9)
        return p

    def text(self, value):
        """Model text, which may use light markdown."""
        for line in str(value or MISSING).splitlines():
            line = re.sub(r"\*\*|__|`", "", line).strip()
            if re.match(r"#+ ", line):
                self.h(line.lstrip("# "), 2)
            elif m := re.match(r"(?:[-*•]|\d+[.)])\s+(.*)", line):
                self.p(m.group(1), style="List Bullet")
            elif line:
                self.p(line)

    def bullets(self, items, empty=MISSING):
        for i in items or []:
            self.p(i, style="List Bullet")
        if not items:
            self.p(empty)

    def table(self, head, body, widths=None, empty="None recorded."):
        if not body:
            self.p(empty)
            return
        t = self.d.add_table(rows=1, cols=len(head))
        t.style, t.autofit = "Table Grid", False
        widths = widths or [1] * len(head)
        widths = [Inches(self.width * w / sum(widths)) for w in widths]
        for i, w in enumerate(widths):
            t.columns[i].width = w

        def cell(c, text, w, header=False):
            c.width = w
            p = c.paragraphs[0]
            p.paragraph_format.space_after = Pt(1)
            r = p.add_run(clean(text))
            r.font.size = Pt(9)
            if header:
                r.bold, r.font.color.rgb = True, RGBColor(255, 255, 255)
                p.paragraph_format.keep_with_next = True
                shade = OxmlElement("w:shd")
                for k, v in (("val", "clear"), ("color", "auto"), ("fill", "26262B")):
                    shade.set(qn(f"w:{k}"), v)
                c._tc.get_or_add_tcPr().append(shade)
        for i, x in enumerate(head):
            cell(t.rows[0].cells[i], x, widths[i], True)
        rep = OxmlElement("w:tblHeader")
        rep.set(qn("w:val"), "true")
        t.rows[0]._tr.get_or_add_trPr().append(rep)
        for row in body:
            r = t.add_row()
            keep = OxmlElement("w:cantSplit")
            r._tr.get_or_add_trPr().append(keep)
            for i, x in enumerate(row):
                cell(r.cells[i], x, widths[i])
        self.d.add_paragraph().paragraph_format.space_after = Pt(4)

    def save(self, path):
        self.d.save(path)


def when(s):
    return (s or "Unknown").replace("T", " ").replace("Z", "")


def facts(cid):
    q = lambda sql: db.rows(sql, cid)
    fs = q("SELECT * FROM findings WHERE case_id=? AND status!='False positive'")
    fs.sort(key=lambda f: (-hunts.SEV[f["severity"]], f["id"]))
    return dict(
        findings=fs, evidence=q("SELECT * FROM evidence WHERE case_id=? ORDER BY id"), hunts=q("SELECT * FROM hunts WHERE case_id=? ORDER BY id"),
        iocs=q("SELECT * FROM iocs WHERE case_id=? AND (flagged=1 OR verdict IN ('Malicious','Suspicious')) ORDER BY type,value"),
        all_iocs=q("SELECT * FROM iocs WHERE case_id=? ORDER BY flagged DESC,type,value"),
        actions=q("SELECT * FROM actions WHERE case_id=? ORDER BY id"), custody=q("SELECT * FROM custody WHERE case_id=? ORDER BY id"),
        log=q("SELECT * FROM log WHERE case_id=? ORDER BY id"), timeline=timeline(cid))


def timeline(cid):
    """Moments saved by Rhino or the analyst, plus the first event behind each finding."""
    out = [dict(time=m["time"], event=m["event"], refs=m["refs"], source=m["source"]) for m in db.rows("SELECT * FROM timeline WHERE case_id=?", cid)]
    for f in db.rows("SELECT * FROM findings WHERE case_id=? AND status!='False positive' AND source!='Rhino'", cid):
        ids = [int(x[2:]) for x in f["refs"].split() if x.startswith("EV")]
        if ids:
            # A two-country finding starts with the person's normal sign-in, so the later event is the suspicious one
            order = "DESC" if (f["key"] or "").startswith("travel:") else "ASC"
            e = db.row(f"SELECT * FROM events WHERE case_id=? AND time IS NOT NULL AND id IN ({','.join('?' * len(ids))}) ORDER BY time {order} LIMIT 1", cid, *ids)
            if e:
                who = ", ".join(x for x in (e["user"], e["host"], e["ip"]) if x)
                out.append(dict(time=e["time"], event=f"{f['title']}{' (' + who + ')' if who else ''}", refs=f"EV{e['id']} {f['id']}", source="Detection"))
    return sorted(out, key=lambda x: x["time"])


STAGE = {"contain": "Contain", "eradicate": "Eradicate", "recover": "Recover", "improve": "Improve"}


def action_table(d, items):
    d.table(["ID", "Stage", "Action", "Owner", "Status"], [[a["id"], STAGE[a["stage"]], a["text"], a["owner"] or "Assign", a["status"] + (f" {when(a['done_at'])}" if a["done_at"] else "")] for a in items], [1, 1.3, 6, 1.8, 1.8])


def ioc_table(d, items):
    d.table(["Type", "Indicator (made safe to share)", "Verdict", "Context and reputation"],
            [[i["type"], defang(i["type"], i["value"]), i["verdict"], " ".join(x for x in (i["context"], i["intel"]) if x)] for i in items], [1, 4, 1.3, 4])


def verdict(r):
    return ". ".join(x.rstrip(". ") for x in (r.get("verdict") or "Not decided yet", r.get("verdict_reason") or "") if x) + "."


def incident_report(d, c, f, r):
    d.h("Summary")
    d.text(c["summary"])
    d.h("Verdict")
    d.text(verdict(r))
    d.h("What was reported")
    d.text(c["description"] or "No description was entered.")
    for s in r.get("statements", []):
        d.p(f"Statement by {s['who']} ({s['evidence']}). Not verified:", bold=True)
        d.text(s["said"])
    d.h("What happened")
    d.text(r.get("narrative"))
    d.h("Timeline (UTC)")
    d.table(["Time", "Event", "Evidence"], [[when(x["time"]), x["event"], x["refs"]] for x in f["timeline"]], [2, 6, 2])
    d.h("Findings")
    d.table(["ID", "Severity", "Finding", "ATT&CK", "Status", "Evidence"],
            [[x["id"], x["severity"], f"{x['title']}\n{x['detail'][:900]}", x["mitre"], x["status"], x["refs"]] for x in f["findings"]], [0.9, 1, 5, 1.4, 1.2, 1.5])
    d.h("Impact")
    d.text(r.get("impact"))
    d.h("Root cause")
    d.text(r.get("root_cause"))
    d.h("Indicators of compromise")
    ioc_table(d, f["iocs"])
    d.h("Response actions")
    action_table(d, f["actions"])
    d.h("Not yet known")
    d.bullets(r.get("open_questions") or r.get("questions"))
    if r.get("to_check"):
        d.p("Suspected causes that are still open:")
        d.bullets(r["to_check"])
    d.h("Evidence")
    d.table(["ID", "File", "SHA-256"], [[e["id"], e["name"], e["sha256"]] for e in f["evidence"]], [1, 3, 5])


def executive_brief(d, c, f, r):
    d.h("In short")
    d.text(r.get("executive_summary") or c["summary"])
    d.h("Impact")
    d.text(r.get("impact"))
    done = [a for a in f["actions"] if a["status"] == "Done"]
    d.h("Done so far")
    d.bullets([a["text"] for a in done][:10], "No steps have been marked as done.")
    d.h("Next steps")
    d.bullets([a["text"] for a in f["actions"] if a["status"] != "Done" and a["stage"] != "improve"][:6], "No open response steps.")
    d.h("Decisions needed from leadership")
    d.table(["Decision", "Owner", "Due"], [["", "", ""], ["", "", ""]], [6, 2, 1.5])


def runbook(d, c, f, r):
    from . import agent
    who = agent.entities(c["id"])
    d.h("How to use this runbook")
    d.p("Work from top to bottom. Record the time and your initials for each step. Rhino filled in names from the evidence, so confirm each one before you run a command. "
        "Rhino has not carried out any of these steps.")
    code = playbooks.TOOLKIT.get(c["type"])
    if code:
        d.p(f"Matching playbook in the NIST IR Toolkit: {code}.")
    d.h("Who and what")
    d.table(["Item", "Taken from evidence", "Confirmed by"], [["Account", who["user"] or "Not known", ""], ["Device", who["host"] or "Not known", ""], ["Attacker address", who["ip"] or "Not known", ""]], [2, 5, 2])
    n = 0
    for stage, items in playbooks.steps(c["type"], who).items():
        d.h(STAGE[stage])
        for s in items:
            n += 1
            d.h(f"☐ {n}. {s['text']}", 2)
            if s["cmd"]:
                for line in s["cmd"].splitlines():
                    d.p(line, mono=True).paragraph_format.space_after = Pt(1)
            if s["check"]:
                d.p(f"Done when: {s['check']}")
            if s["undo"]:
                d.p(f"To undo: {s['undo']}")
            d.p(f"Owner: {s['owner']}     Time: ____________     Initials: ______")
    extra = [a for a in f["actions"] if a["source"] in ("Rhino", "Analyst") and a["stage"] != "improve"]
    if extra:
        d.h("Extra steps for this case")
        d.table(["ID", "Stage", "Step", "Why"], [[a["id"], STAGE[a["stage"]], a["text"], a["why"]] for a in extra], [1, 1.3, 5, 4])
    d.h("Before you close the case")
    d.bullets(["The verdict and its reason are recorded, and the rule that raised the alert is tuned if it needs it.", "Every containment and eradication step is done or has a written reason.", "A new hunt finds no sign of the attacker.",
               "Evidence hashes are verified.", "Legal has reviewed the notification worksheet.", "The post mortem has owners and due dates."])


def hunt_report(d, c, f, r):
    hits = [h for h in f["hunts"] if h["hits"]]
    failed = [h for h in f["hunts"] if h["hits"] is None]
    d.h("Result")
    d.p(f"{len(f['hunts'])} hunts were run. {len(hits)} found something and {len(failed)} could not be completed.")
    d.p("A hunt that finds nothing only covers the data that was searched. It does not prove that nothing happened.")
    d.h("Hunts with results")
    d.table(["Hunt", "Where", "Hits", "Outcome", "Evidence"], [[h["name"], h["place"], h["hits"], h["outcome"], h["refs"]] for h in hits], [3, 2, 0.8, 2, 3])
    d.h("Hunts that failed")
    d.table(["Hunt", "Where", "Reason"], [[h["name"], h["place"], h["outcome"]] for h in failed], [3, 2, 5])
    d.h("Hunts with no results")
    d.table(["Hunt", "Idea tested", "Where"], [[h["name"], h["hypothesis"], h["place"]] for h in f["hunts"] if h["hits"] == 0], [3, 5, 2])
    live = [h for h in f["hunts"] if h["place"] != "Case evidence"]
    if live:
        d.h("Queries used")
        for h in live:
            d.h(f"{h['name']}, {h['place']}, {when(h['time'])}", 2)
            d.p(h["query"], mono=True)


def post_mortem(d, c, f, r):
    d.p("This review is blameless. It looks at systems and process, not at people.")
    for title, key in (("Summary", "executive_summary"), ("Impact", "impact"), ("Root cause", "root_cause")):
        d.h(title)
        d.text(r.get(key))
    d.h("Contributing factors")
    d.bullets(r.get("contributing"))
    d.h("Timeline (UTC)")
    d.table(["Time", "Event", "Evidence"], [[when(x["time"]), x["event"], x["refs"]] for x in f["timeline"]], [2, 6, 2])
    d.h("Response times")
    first = f["timeline"][0]["time"] if f["timeline"] else None
    done = sorted(a["done_at"] for a in f["actions"] if a["done_at"] and a["stage"] == "contain")
    d.table(["Milestone", "Time (UTC)"], [["First suspicious activity on the timeline", when(first)], ["Case opened", when(c["created"])],
                                          ["First containment step done", when(done[0]) if done else "Not recorded"], ["Case closed", when(c["closed"]) if c["closed"] else "Still open"]], [3, 3])
    d.h("What went well")
    d.bullets(r.get("went_well"), "Nothing recorded yet. Add this in the review meeting.")
    d.h("What needs work")
    d.bullets(r.get("needs_work"))
    d.h("Improvements")
    d.table(["ID", "Change", "Owner", "Due", "Status"], [[a["id"], a["text"], a["owner"], "", a["status"]] for a in f["actions"] if a["stage"] == "improve"], [1, 5.5, 1.6, 1.2, 1.2])
    d.h("Open questions")
    d.bullets(r.get("open_questions"), "None recorded.")
    d.h("Sign-off")
    d.table(["Name", "Role", "Date"], [["", "", ""], ["", "", ""]])


def custody(d, c, f, r):
    d.h("Evidence register")
    d.table(["ID", "File", "Type", "Size (bytes)", "Source", "Received (UTC)", "By"], [[e["id"], e["name"], e["kind"], f"{e['size']:,}", e["source"], when(e["added"]), e["added_by"]] for e in f["evidence"]], [0.9, 3, 1.8, 1.3, 2, 1.8, 1.4])
    d.h("SHA-256 hashes")
    d.table(["ID", "SHA-256"], [[e["id"], e["sha256"]] for e in f["evidence"]], [1, 8])
    d.h("Custody log")
    d.table(["Time (UTC)", "Evidence", "Person", "Action"], [[when(x["time"]), x["ev_id"], x["actor"], x["action"]] for x in f["custody"]], [2, 1, 2, 5])
    d.h("Notes on the evidence")
    d.table(["ID", "Note"], [[e["id"], e["note"]] for e in f["evidence"] if e["note"]], [1, 8])
    d.h("Transfers")
    d.table(["Date and time", "Evidence", "Released by (sign)", "Received by (sign)", "Reason"], [[""] * 5 for _ in range(4)])


def communications(d, c, f, r):
    kind = playbooks.TYPES[c["type"]].lower()
    d.p("These are drafts with blanks in square brackets. Have legal approve anything that leaves the organization. Use a channel the attacker cannot read.")
    done = [a["text"] for a in f["actions"] if a["status"] == "Done"]
    d.h("Leadership update")
    d.p(f"Subject: {c['id']} status, {c['severity']} severity")
    d.text(r.get("executive_summary") or c["summary"])
    d.p("Done so far: " + (" ".join(done[:5]) or "[no steps are marked done in the case]"))
    d.p("Next update: [time]. Contact: " + (c["analyst"] or "[name]") + ", [phone].")
    d.h("Notice to staff")
    d.p("Subject: Security notice, action may be needed")
    d.p(f"We are looking into a security issue ({kind}). Please do the following:")
    d.bullets(["Do not delete suspicious messages or files. Report them to [help desk contact].", "Do not approve a sign-in prompt that you did not start.",
               "Check any request to change payment or bank details by phone, using a number you already have.", "Send questions to [contact]. Please do not discuss this outside the organization."])
    d.h("Message to an affected person")
    d.p("Subject: Your account may be affected")
    d.p("Hello [name], we saw activity that may involve your [account or device]. We need to speak with you by phone at [number]. Please do not reply to suspicious messages. You are not in trouble, and quick answers help us protect you.")
    d.h("Notice to a client or partner")
    d.p("Subject: Information about a security incident")
    d.p(f"Hello [name], on [date] we found a security incident that involves [systems]. We have confirmed: [facts approved by legal]. We are still checking: [open points]. We recommend that you [action]. We will write again by [date]. Contact: [name and phone]. Reference: {c['id']}.")
    d.h("Resolution notice")
    d.p(f"The incident {c['id']} is resolved as of [date]. Cause: [approved text]. What we changed: [approved text]. Thank you for your patience.")


def notification(d, c, f, r):
    d.p("This worksheet collects facts for legal and privacy. It is not legal advice, and Rhino does not decide if a notice is required. Some laws and contracts set short deadlines, so bring legal in early. "
        "IR-GD-05 in the NIST IR Toolkit lists rules to ask about.")
    d.h("Facts from the case")
    first = f["timeline"][0]["time"] if f["timeline"] else None
    d.table(["Question", "From the case record", "Confirmed by"], [
        ["When did it start?", f"First known activity: {when(first)} UTC" if first else "Not known", ""], ["When was it found?", f"Case opened {when(c['created'])} UTC. [Enter the discovery time]", ""],
        ["What kind of incident?", playbooks.TYPES[c["type"]], ""], ["Signs that data was taken?", "; ".join(f"{x['id']} {x['title']}" for x in f["findings"] if x["mitre"].startswith(("T1567", "T1048", "T1041", "T1114"))) or "No finding shows this. That does not rule it out.", ""],
        ["What is the known impact?", r.get("impact") or MISSING, ""]], [2.5, 5, 1.6])
    d.h("To be filled in")
    d.table(["Question", "Answer", "Source"], [[q, "", ""] for q in (
        "Whose data is involved: customers, staff, others?", "How many people, and in which states or countries?", "What data: names, ID numbers, health, payment, passwords?",
        "Was the data encrypted, and was the key safe?", "Which contracts require notice, and how fast?", "Has the cyber insurer been told? When?", "Has law enforcement been contacted? Reference number?")], [4, 4, 1.5])
    d.h("Decisions")
    d.table(["Who may need notice", "Required?", "Deadline", "Decided by", "Sent on"], [[x, "", "", "", ""] for x in ("Affected people", "Regulator or attorney general", "Clients or partners", "Insurer", "Bank or card brands", "Law enforcement")], [3, 1.3, 1.5, 1.7, 1.5])


def handover(d, c, f, r):
    signs = knowledge.stop_signs(f["findings"]) if c["status"] == "Open" else []
    if signs:
        d.h("Call the incident lead now if any of this is still happening")
        d.bullets(signs)
    d.h("Where it stands")
    d.p("Verdict: " + verdict(r))
    d.text(c["summary"])
    d.h("Findings to know about")
    d.table(["ID", "Severity", "Finding", "Status"], [[x["id"], x["severity"], x["title"], x["status"]] for x in f["findings"][:12]], [1, 1.2, 6, 1.5])
    d.h("In progress")
    d.table(["ID", "Action", "Owner"], [[a["id"], a["text"], a["owner"]] for a in f["actions"] if a["status"] == "In progress"], [1, 6, 2])
    d.h("Next")
    d.table(["ID", "Stage", "Action", "Owner"], [[a["id"], STAGE[a["stage"]], a["text"], a["owner"]] for a in f["actions"] if a["status"] == "To do" and a["stage"] != "improve"][:12], [1, 1.3, 6, 2])
    d.h("Open questions")
    d.bullets(r.get("open_questions") or r.get("questions"), "None recorded.")
    d.h("Latest activity")
    d.table(["Time (UTC)", "Who", "What"], [[when(x["time"]), x["actor"], x["text"]] for x in f["log"][-15:]], [2, 1.5, 6])


def workbook(path, c, f):
    wb = Workbook()
    wb.remove(wb.active)

    def sheet(name, head, body, widths):
        ws = wb.create_sheet(name)
        for r, line in enumerate([head] + body, 1):
            for i, v in enumerate(line, 1):
                cell = ws.cell(r, i)
                if isinstance(v, int):
                    cell.value = v
                else:  # always text, so a value from evidence can never run as a formula
                    cell.value = clean(v)[:32000]
                    cell.data_type = "s"
                cell.alignment = Alignment(wrap_text=True, vertical="top")
        for i, w in enumerate(widths, 1):
            ws.column_dimensions[get_column_letter(i)].width = w
            ws.cell(1, i).font = Font(bold=True, color="FFFFFF")
            ws.cell(1, i).fill = PatternFill("solid", fgColor="26262B")
        ws.freeze_panes = "A2"
        ws.auto_filter.ref = ws.dimensions
    sheet("Case", ["Field", "Value"], [[k, v] for k, v in (("Case", c["id"]), ("Title", c["title"]), ("Organization", c["org"]), ("Type", playbooks.TYPES[c["type"]]), ("Severity", c["severity"]), ("Status", c["status"]), ("Verdict", verdict(c["review"])), ("Analyst", c["analyst"]), ("Opened (UTC)", when(c["created"])), ("Summary", c["summary"]))], [18, 100])
    sheet("Timeline", ["Time (UTC)", "Event", "Evidence", "Source"], [[when(x["time"]), x["event"], x["refs"], x["source"]] for x in f["timeline"]], [20, 90, 24, 14])
    sheet("Findings", ["ID", "Severity", "Title", "Detail", "ATT&CK", "Status", "Source", "Evidence"], [[x[k] for k in ("id", "severity", "title", "detail", "mitre", "status", "source", "refs")] for x in f["findings"]], [9, 11, 40, 80, 12, 14, 11, 24])
    sheet("Indicators", ["Type", "Value", "Verdict", "Reputation", "Context"], [[x["type"], defang(x["type"], x["value"]), x["verdict"], x["intel"], x["context"]] for x in f["all_iocs"][:5000]], [12, 60, 13, 60, 40])
    sheet("Actions", ["ID", "Stage", "Action", "Why", "Owner", "Status", "Done (UTC)"], [[x["id"], STAGE[x["stage"]], x["text"], x["why"], x["owner"], x["status"], when(x["done_at"]) if x["done_at"] else ""] for x in f["actions"]], [9, 12, 70, 50, 18, 12, 20])
    sheet("Hunts", ["Time (UTC)", "Hunt", "Where", "Hits", "Outcome", "Query"], [[when(x["time"]), x["name"], x["place"], x["hits"] if x["hits"] is not None else "Failed", x["outcome"], x["query"]] for x in f["hunts"]], [20, 40, 28, 8, 30, 90])
    sheet("Evidence", ["ID", "File", "Type", "Events", "SHA-256", "Source", "Received (UTC)", "Note"], [[x["id"], x["name"], x["kind"], x["parsed"], x["sha256"], x["source"], when(x["added"]), x["note"]] for x in f["evidence"]], [9, 36, 22, 9, 68, 26, 20, 60])
    ids = sorted({int(x[2:]) for row in f["findings"] + f["timeline"] for x in row["refs"].split() if x.startswith("EV")})
    cited = [e for i in ids for e in db.rows("SELECT * FROM events WHERE case_id=? AND id=?", c["id"], i)]
    sheet("Cited events", ["ID", "Time (UTC)", "Evidence", "Device", "User", "Address", "Action", "Detail"], [[f"EV{e['id']}", when(e["time"]), e["ev_id"], e["host"], e["user"], e["ip"], e["action"], e["detail"]] for e in cited], [9, 20, 10, 20, 30, 18, 28, 100])
    sheet("Activity log", ["Time (UTC)", "Who", "What"], [[when(x["time"]), x["actor"], x["text"]] for x in f["log"]], [20, 18, 100])
    wb.save(path)


def indicators(path, c, f):
    """Plain values for blocking tools, so only confirmed or flagged ones are included."""
    with open(path, "w", newline="", encoding="utf-8-sig") as fh:
        w = csv.writer(fh)
        w.writerow(["type", "value", "verdict", "context", "case"])
        for i in f["iocs"]:
            row = [i["type"], i["value"], i["verdict"], i["context"], c["id"]]
            w.writerow(["'" + x if x[:1] in "=+-@\t\r" else x for x in map(clean, row)])


def ticket(path, c, f, final):
    """A short note to paste into a ticket."""
    from . import agent
    who, times, r = agent.entities(c["id"]), [x["time"] for x in f["timeline"]], c["review"]
    one = lambda v: " ".join(clean(v).split())
    done = [a for a in f["actions"] if a["status"] == "Done"]
    todo = [a for a in f["actions"] if a["status"] in ("To do", "In progress") and a["stage"] != "improve"]
    lines = [f"{c['id']}{'' if final else ' DRAFT, check before you paste'}", f"What: {c['title']} ({playbooks.TYPES[c['type']]}, {c['severity']})"]
    lines += [f"  {x['id']} {x['severity']}: {x['title']}" for x in f["findings"][:5]]
    lines += [f"When: first seen {when(times[0])} UTC, last key event {when(times[-1])} UTC" if times else "When: [first and last seen, in UTC]",
              f"Who and where: user {who['user'] or '[not known]'}, device {who['host'] or '[not known]'}, address {who['ip'] or '[not known]'}", "Evidence:"]
    lines += [f"  {e['id']} {e['name']}, SHA-256 {e['sha256']}" for e in f["evidence"]] or ["  [none]"]
    lines += [f"Verdict: {r.get('verdict') or '[not decided]'}", f"Why: {r.get('verdict_reason') or '[the facts that prove it]'}", "Done:"]
    lines += [f"  {when(a['done_at'])} UTC {a['text']} Approved by: [name]" for a in done] or ["  [nothing is marked as done]"]
    lines += ["Next:"] + ([f"  {a['text']} Owner: {a['owner'] or '[assign]'}" for a in todo[:8]] or ["  [no open steps]"])
    if len(todo) > 8:
        lines.append(f"  and {len(todo) - 8} more open steps in the case")
    path.write_text("".join((x[:2] if x[:2] == "  " else "") + one(x) + "\r\n" for x in lines), "utf-8-sig", newline="")


def create(cid, kind, final=False):
    title, ext = KINDS[kind]
    c, f = db.case(cid), facts(cid)
    version = (db.row("SELECT MAX(version) v FROM documents WHERE case_id=? AND kind=?", cid, kind)["v"] or 0) + 1
    name = f"{cid} {title} v{version}{'' if final else ' DRAFT'}.{ext}"
    path = db.case_dir(cid) / "documents" / name
    if kind == "workbook":
        workbook(path, c, f)
    elif kind == "indicators":
        indicators(path, c, f)
    elif kind == "ticket":
        ticket(path, c, f, final)
    else:
        d = Doc(c, title, final, wide=kind == "custody")
        globals()[kind](d, c, f, c["review"])
        d.save(path)
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    db.run("INSERT INTO documents(case_id,kind,title,file,version,final,sha256,created) VALUES(?,?,?,?,?,?,?,?)", cid, kind, title, name, version, int(final), digest, db.now())
    return name


def bundle(cid):
    """The newest version of every document, the evidence originals, the case record and a hash list, in one zip file on disk."""
    folder = db.case_dir(cid)
    newest = db.rows("SELECT file, MAX(version) FROM documents WHERE case_id=? GROUP BY kind", cid)
    files = [(f"documents/{n['file']}", folder / "documents" / n["file"]) for n in newest]
    files += [(f"evidence/{e['id']}_{e['name']}", folder / "evidence" / f"{e['id']}_{e['name']}") for e in db.rows("SELECT * FROM evidence WHERE case_id=? ORDER BY id", cid)]
    record = {t: db.rows(f"SELECT * FROM {t} WHERE case_id=?", cid) for t in ("evidence", "findings", "iocs", "timeline", "hunts", "actions", "custody", "log", "messages", "documents")}
    record["case"] = db.case(cid)
    out = folder / "export.zip"
    lines = io.StringIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        for name, path in files:
            if path.exists():
                z.write(path, name)
                lines.write(f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {name}\n")
        body = json.dumps(record, indent=1, ensure_ascii=False).encode("utf-8", "replace")
        z.writestr("case-record.json", body)
        lines.write(f"{hashlib.sha256(body).hexdigest()}  case-record.json\n")
        z.writestr("SHA256SUMS.txt", lines.getvalue())
    return out
