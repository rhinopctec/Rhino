"""What Rhino learned from the SOC alert cheat sheet. Plain rules, so they work without the model."""
import re

VERDICTS = {"True positive": "A real threat.",
            "Benign activity": "The rule was right, but the activity was approved. Record who confirmed it.",
            "False positive": "The rule got it wrong. Say why and ask for tuning.",
            "Not sure": "Do not close it. Escalate with your notes and what is missing."}
SEVERITY = {"Critical": "active attacker, ransomware, or a core system or admin account taken",
            "High": "confirmed compromise of a device or account that is not spreading yet",
            "Medium": "suspicious and unexplained, with no proof of harm yet",
            "Low": "blocked, or a minor policy breach"}


def G(check, real, move):
    return dict(check=check, real=real, move=move)


_mail = G("Sender, reply-to, links and files. Who else got it, and who clicked?",
          "A password was entered, a file was opened, or a new mail rule or odd sign-in followed the click.",
          "Pull the email from all mailboxes, reset the password and end the sessions.")
_data = G("Destination, volume and file types. The person's role, and whether they are leaving.",
          "A large upload to a new site, archives created first, or odd hours.",
          "Block the destination and save the logs. Bring in legal, and HR if it may be an insider.")
GUIDE = {
    "phishing": _mail, "bec": _mail, "breach": _data, "insider": _data,
    "malware": G("File path, hash, signer and parent process. Was it blocked, or did it run?",
                 "Office or a browser started PowerShell, unknown outbound traffic, or a new startup entry.",
                 "Isolate the device. Save the sample and memory."),
    "account": G("Address, country, device, MFA result and VPN use. Ask the user by phone.",
                 "A new device and place, repeated MFA prompts, or a new MFA method.",
                 "End the sessions, reset the password and remove unknown MFA methods."),
    "bruteforce": G("One account or many? Which source addresses? Any success after the failures?",
                    "A success from the same source, or one password tried on many accounts.",
                    "Block the source and reset any account that got in."),
    "privileged": G("Source and target devices, the account used, and RDP, SMB, WMI or PsExec.",
                    "Admin logons between workstations, new services, or off-hours use.",
                    "Isolate both ends and disable the account."),
    "ransomware": G("How many devices and which shares? Can the attacker reach the backups?",
                    "Mass renames, deleted shadow copies, or a ransom note.",
                    "Isolate now, protect the backups and call the incident lead."),
    "web": G("Target address, response code and size. Is the application vulnerable?",
             "Success (200) replies to attack requests, a web shell, or the web server starting a shell.",
             "Block it at the web firewall, take the server out of rotation and save its logs."),
}
GENERAL = G("Who, which device, which address and which process? Was it blocked, or did it run? Is there a change ticket, scan or test that explains it?",
            "It does not fit what is normal for this user and device, and nobody can explain it.",
            "Save the evidence and escalate with what is known and what is missing.")

EVENTS = {4624: "logon", 4625: "failed logon", 4648: "logon as another user", 4672: "admin rights at logon", 4688: "process started",
          4104: "PowerShell script run", 4769: "Kerberos ticket request", 4720: "user account created", 4728: "added to a global group",
          4732: "added to a local group", 4756: "added to a universal group", 4740: "account locked out", 4698: "scheduled task created",
          4697: "service installed", 7045: "service installed", 1102: "security log cleared"}

# ATT&CK technique of a serious finding, and why it cannot wait
STOP = [(("T1486", "T1490"), "Files may be getting encrypted, or backups deleted"),
        (("T1003",), "Admin or domain passwords may be stolen"),
        (("T1567", "T1048", "T1041"), "Data may be leaving"),
        (("T1562", "T1070.001"), "Security tools or logs were switched off or cleared"),
        (("T1021",), "Someone may be moving between devices")]


def guide(kind):
    return GUIDE.get(kind, GENERAL)


def meaning(detail):
    """What a Windows event number stands for, or nothing."""
    m = re.search(r"\bevent ?id=(\d{4})\b", detail or "", re.I)
    return EVENTS.get(int(m.group(1)), "") if m else ""


def stop_signs(findings):
    """Reasons to call the incident lead now. Findings the model added count only once the analyst confirms them."""
    out = {}
    for f in findings:
        if f["status"] == "False positive" or f["severity"] not in ("High", "Critical") or (f["source"] == "Rhino" and f["status"] != "Confirmed"):
            continue
        hit = next((why for codes, why in STOP if f["mitre"].startswith(codes)), "")
        if not hit and f["severity"] == "Critical" and (f["key"] or "").startswith(("logon:", "mfa:")):
            hit = "An attacker may be signed in"
        if hit:
            out.setdefault(hit, []).append(f["id"])
    return [f"{why} ({', '.join(ids)})" for why, ids in out.items()]


def lesson(kind):
    """The part of the cheat sheet the model needs for this case."""
    g = guide(kind)
    return f"Check first: {g['check']}\nSigns it is real: {g['real']}"


def severity_rules():
    return "; ".join(f"{k} = {v}" for k, v in SEVERITY.items())


def close_problem(verdict, reason):
    """Why this case cannot be closed yet, or nothing."""
    if verdict not in VERDICTS:
        return "Set a verdict before you close the case"
    if verdict == "Not sure":
        return "A case with the verdict Not sure stays open. Escalate it with what is missing"
    if verdict != "True positive" and not (reason or "").strip():
        return "Write the reason for the verdict first: why the rule was wrong, or who approved the activity"
    return ""
