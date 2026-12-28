"""Detections and hunts. All of it runs without the AI model.

This file holds search patterns for attacker activity, so antivirus tools may take an interest in it.
Each hunt has a pattern for evidence in the case, plus matching read-only queries for connected systems."""
import re
from collections import defaultdict
from datetime import datetime

from . import db, ingest

SEV = {"Unrated": -1, "Info": 0, "Low": 1, "Medium": 2, "High": 3, "Critical": 4}


def H(id, name, sev, mitre, idea, pattern, defender="", sentinel="", lucene="", points=""):
    return dict(id=id, name=name, severity=sev, mitre=mitre, idea=idea, pattern=re.compile(pattern, re.I | re.S),
                defender=defender, sentinel=sentinel, lucene=lucene, points=points)


PROC = ("DeviceProcessEvents | where Timestamp > ago({days}d) | where %s "
        "| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName | take 200")
SEC = ("SecurityEvent | where TimeGenerated > ago({days}d) | where %s "
       "| project TimeGenerated, Computer, Account, EventID, Activity, IpAddress, CommandLine | take 200")
OFFICE = ("OfficeActivity | where TimeGenerated > ago({days}d) | where %s "
          "| project TimeGenerated, UserId, ClientIP, Operation, Parameters | take 200")
CLOUD = ("CloudAppEvents | where Timestamp > ago({days}d) | where %s "
         "| project Timestamp, AccountDisplayName, IPAddress, ActionType, RawEventData | take 200")
AUDIT = ("AuditLogs | where TimeGenerated > ago({days}d) | where %s "
         "| project TimeGenerated, OperationName, InitiatedBy, TargetResources | take 200")

HUNTS = [
    H("encoded-powershell", "Hidden or encoded PowerShell", "High", "T1059.001",
      "Attackers hide PowerShell commands with encoding or download code straight into memory.",
      r"powershell.{0,200}(-e(nc|ncodedcommand)?\s+[A-Za-z0-9+/=]{20,}|downloadstring|frombase64string|\biex\b|invoke-expression|-w(indowstyle)?\s+hidden)",
      PROC % "FileName in~ ('powershell.exe','pwsh.exe') and ProcessCommandLine has_any ('-enc','-EncodedCommand','DownloadString','FromBase64String','IEX','Invoke-Expression')",
      SEC % "EventID == 4688 and CommandLine has 'powershell' and CommandLine has_any ('-enc','DownloadString','FromBase64String','IEX')",
      'powershell AND (DownloadString OR FromBase64String OR "-enc" OR IEX)', "malware"),
    H("backup-destruction", "Backups or shadow copies deleted", "Critical", "T1490",
      "Ransomware removes recovery points shortly before it encrypts files.",
      r"vssadmin.{0,40}(delete|resize)|wmic.{0,40}shadowcopy.{0,20}delete|wbadmin.{0,20}delete|bcdedit.{0,60}(recoveryenabled.{0,5}no|ignoreallfailures)",
      PROC % "ProcessCommandLine has_any ('delete shadows','shadowcopy delete','delete catalog','recoveryenabled no')",
      SEC % "EventID == 4688 and CommandLine has_any ('delete shadows','shadowcopy delete','delete catalog','recoveryenabled')",
      '"delete shadows" OR "shadowcopy delete" OR "delete catalog" OR recoveryenabled', "ransomware"),
    H("ransom-note", "Ransom note or encrypted files", "Critical", "T1486",
      "Encryption leaves notes and renamed files behind.",
      r"(how[\w -]{0,3}to|readme|your)[\w -]{0,20}(decrypt|restore|recover)[\w -]{0,25}\.(txt|hta|html)\b|decrypt[\w -]{0,25}\.(txt|hta)\b|files (have been|are|were) encrypted|\.(lockbit|akira|blackcat|ryuk|conti)\b",
      r"DeviceFileEvents | where Timestamp > ago({days}d) | where FileName matches regex @'(?i)(decrypt|restore|recover).*(files|instructions|note).*\.(txt|hta|html)$' | project Timestamp, DeviceName, FileName, FolderPath, InitiatingProcessFileName | take 200",
      "", '"files have been encrypted" OR ransom', "ransomware"),
    H("credential-dumping", "Password theft from memory or the domain database", "Critical", "T1003",
      "Stolen hashes let an attacker move to other machines.",
      r"mimikatz|sekurlsa|lsass.{0,60}(dump|minidump|\.dmp)|procdump.{0,60}lsass|comsvcs\.dll.{0,40}minidump|ntdsutil.{0,60}ifm|reg(\.exe)?\s+save\s+hklm\\(sam|system|security)",
      PROC % "ProcessCommandLine has_any ('sekurlsa','mimikatz','comsvcs.dll','ntdsutil') or (ProcessCommandLine has 'lsass' and ProcessCommandLine has_any ('dump','-ma'))",
      SEC % "EventID == 4688 and CommandLine has_any ('sekurlsa','mimikatz','comsvcs.dll','ntdsutil','lsass')",
      'mimikatz OR sekurlsa OR "comsvcs.dll" OR ntdsutil', "privileged"),
    H("mail-rule", "Mailbox rule or forwarding that hides or copies mail", "High", "T1564.008",
      "Payment fraud usually starts with a rule that hides replies or forwards mail out.",
      r"(new-inboxrule|set-inboxrule|updateinboxrules).{0,1500}(deletemessage|movetofolder|forwardto|redirectto|forwardasattachment)|set-mailbox.{0,600}forwarding(smtp)?address|add-mailboxpermission.{0,400}fullaccess",
      CLOUD % "ActionType in ('New-InboxRule','Set-InboxRule','UpdateInboxRules','Set-Mailbox','Add-MailboxPermission')",
      OFFICE % "Operation in ('New-InboxRule','Set-InboxRule','UpdateInboxRules','Set-Mailbox','Add-MailboxPermission')",
      '"New-InboxRule" OR "Set-InboxRule" OR ForwardingSmtpAddress', "bec"),
    H("oauth-consent", "App granted access to the tenant", "High", "T1528",
      "A malicious app keeps mailbox access after a password reset.",
      r"consent to application|add oauth2permissiongrant|add service principal credentials|add delegated permission grant",
      CLOUD % "ActionType has_any ('Consent to application','Add OAuth2PermissionGrant')",
      AUDIT % "OperationName has_any ('Consent to application','Add delegated permission grant','Add service principal credentials')",
      '"Consent to application"', "account"),
    H("mfa-change", "Sign-in method added or removed", "Medium", "T1098.005",
      "Attackers register their own phone or app so they can come back.",
      r"user registered security info|user deleted security info|update strongauthentication|admin registered security info",
      "", AUDIT % "OperationName has_any ('User registered security info','User deleted security info','Admin registered security info')",
      '"registered security info"', "account"),
    H("log-clearing", "Security logs cleared or auditing turned off", "High", "T1070.001",
      "Clearing logs hides earlier activity.",
      r"eventid=(1102|104)\b|wevtutil(\.exe)?\s+(cl|clear-log)|clear-eventlog|audit log was cleared|unifiedauditlogingestionenabled.{0,20}false",
      "DeviceEvents | where Timestamp > ago({days}d) | where ActionType == 'SecurityLogCleared' | project Timestamp, DeviceName, InitiatingProcessAccountName, ActionType | take 200",
      SEC % "EventID == 1102", '"audit log was cleared" OR "wevtutil cl"', "privileged"),
    H("new-account", "Account created or added to an admin group", "High", "T1136",
      "New or promoted accounts give lasting access.",
      r"eventid=(4720|4728|4732|4756)\b|net(1|\.exe)?\s+(user\s+\S+\s+\S+\s+/add|localgroup\s+administrators\s+\S+\s+/add)|add member to role|\buseradd\b",
      "DeviceEvents | where Timestamp > ago({days}d) | where ActionType in ('UserAccountCreated','UserAccountAddedToLocalGroup') | project Timestamp, DeviceName, AccountName, InitiatingProcessAccountName, ActionType, AdditionalFields | take 200",
      SEC % "EventID in (4720,4728,4732,4756)", '"4720" OR "4732" OR "Add member to role"', "privileged"),
    H("persistence", "New service or scheduled task that runs a script", "High", "T1543.003",
      "Services and tasks restart malware after a reboot.",
      r"(eventid=(7045|4697|4698)\b|schtasks.{0,40}/create|\bsc(\.exe)?\s+create\b).{0,1500}(\\temp\\|\\appdata\\|\\programdata\\|\\users\\public\\|powershell|cmd\.exe|rundll32|mshta)",
      PROC % "(FileName =~ 'schtasks.exe' and ProcessCommandLine has '/create') or (FileName =~ 'sc.exe' and ProcessCommandLine has 'create')",
      SEC % "EventID in (4697,4698)", '"schtasks" AND "create"', "malware"),
    H("defender-off", "Antivirus turned off or given exclusions", "High", "T1562.001",
      "Security tools are switched off before the main attack.",
      r"set-mppreference.{0,200}(disablerealtimemonitoring|exclusionpath)|add-mppreference.{0,100}exclusion|eventid=(5001|5007)\b|sc(\.exe)?\s+(stop|delete)\s+(windefend|sense)",
      PROC % "ProcessCommandLine has_any ('DisableRealtimeMonitoring','ExclusionPath') or ProcessCommandLine has_all ('stop','windefend')",
      SEC % "EventID == 4688 and CommandLine has_any ('DisableRealtimeMonitoring','ExclusionPath')",
      'DisableRealtimeMonitoring OR ExclusionPath', "malware"),
    H("lateral-movement", "Remote execution on other machines", "High", "T1021",
      "Attackers spread with admin tools.",
      r"psexe(c|svc)|wmic.{0,20}/node:|winrs(\.exe)?\s+-r:|wmiprvse\.exe.{0,200}(cmd|powershell)\.exe|invoke-command.{0,60}-computername",
      PROC % "ProcessCommandLine has_any ('psexec','/node:','winrs') or (InitiatingProcessFileName in~ ('psexesvc.exe','wmiprvse.exe') and FileName in~ ('cmd.exe','powershell.exe'))",
      SEC % "EventID == 4688 and CommandLine has_any ('psexec','/node:','winrs')", "psexec OR psexesvc OR winrs", "privileged"),
    H("data-theft", "Data packed or sent to outside storage", "High", "T1567",
      "Data is often copied out before encryption or discovery.",
      r"\brclone\b|megasync|megacmd|\brar(\.exe)?\s+a\b|7z(a|\.exe)?\s+a\s.{0,100}-p|anonymouslinkcreated",
      PROC % "FileName in~ ('rclone.exe','megacmd.exe','rar.exe','7z.exe') or ProcessCommandLine has 'rclone'",
      OFFICE % "Operation in ('FileDownloaded','AnonymousLinkCreated','FileSyncDownloadedFull')", "rclone OR megasync", "breach"),
    H("web-attack", "Web attack strings or web shell", "High", "T1190",
      "Public web servers are probed and then used as a way in.",
      r"union(\s|\+|%20)+(all(\s|\+|%20)+)?select|\.\./\.\./|%2e%2e%2f|\$\{jndi:|/etc/passwd|[?&]cmd=(whoami|id|ls)\b|(w3wp|httpd|nginx|php-fpm).{0,120}(cmd\.exe|/bin/sh|whoami)",
      PROC % "InitiatingProcessFileName in~ ('w3wp.exe','httpd.exe','nginx.exe','php-cgi.exe') and FileName in~ ('cmd.exe','powershell.exe','whoami.exe')",
      "", '"union select" OR "/etc/passwd" OR jndi', "web"),
]
BY_ID = {h["id"]: h for h in HUNTS}

FAIL = re.compile(r"failed password|authentication failure|eventid=4625\b|userloginfailed|login failed|logon failed|failed login|"
                  r"(?:errorcode|resulttype|resultcode|error code)=(?!0\b)\d{4,}|(?:status|result)=fail", re.I)
GOOD = re.compile(r"accepted (password|publickey)|eventid=4624\b|\buserloggedin\b|login succe|logon succe|"
                  r"(?:errorcode|resulttype|error code)=0\b|(?:status|result)=succe", re.I)
MFA_NO = re.compile(r"(?:errorcode|resulttype|error code)=500121\b|mfa (denied|rejected)|user declined the authentication|"
                    r"authentication failed during strong authentication", re.I)
COUNTRY = re.compile(r"\b(?:countryorregion|country)=([A-Za-z]{2})\b", re.I)


def add_finding(cid, key, severity, title, detail, mitre, refs, source="Rule"):
    refs = " ".join(refs)
    old = db.row("SELECT id FROM findings WHERE case_id=? AND key=?", cid, key)
    if old:  # keep the analyst's status, refresh the facts
        db.run("UPDATE findings SET detail=?, refs=?, severity=?, title=? WHERE case_id=? AND id=?", detail, refs, severity, title, cid, old["id"])
        return old["id"]
    return db.add_numbered("findings", "F", cid, key=key, severity=severity, title=title, detail=detail, mitre=mitre,
                           source=source, refs=refs, created=db.now())


def describe(events):
    def top(field):
        seen = list(dict.fromkeys(e[field] for e in events if e[field]))
        return ", ".join(seen[:5]) + (f" and {len(seen) - 5} more" if len(seen) > 5 else "")
    times = sorted(e["time"] for e in events if e["time"])
    parts = [f"{len(events)} matching event{'s' if len(events) != 1 else ''}"]
    if times:
        parts.append(f"from {times[0]} to {times[-1]}" if times[0] != times[-1] else f"at {times[0]}")
    for label, f in (("hosts", "host"), ("users", "user"), ("addresses", "ip")):
        if top(f):
            parts.append(f"{label}: {top(f)}")
    return "; ".join(parts) + "."


def refs_of(events):
    return [f"EV{e['id']}" for e in events]


def minutes(a, b):
    f = "%Y-%m-%dT%H:%M:%SZ"
    return (datetime.strptime(b, f) - datetime.strptime(a, f)).total_seconds() / 60


def hunt_evidence(cid):
    """Run every hunt and correlation over the case evidence. Returns (findings, events searched)."""
    events = db.rows("SELECT id,ev_id,time,host,user,ip,action,detail FROM events WHERE case_id=? ORDER BY time IS NULL, time, id", cid)
    for e in events:
        e["text"] = f"{e['action']} {e['detail']}"
    db.run("DELETE FROM hunts WHERE case_id=? AND place='Case evidence'", cid)
    found = 0
    for h in HUNTS:
        hits = [e for e in events if h["pattern"].search(e["text"])]
        refs, fid = refs_of(hits[:12]), ""
        if hits:
            found += 1
            fid = add_finding(cid, f"hunt:{h['id']}", h["severity"], h["name"],
                              f"{h['idea']} {describe(hits)} First match: {hits[0]['detail'][:400]}", h["mitre"], refs)
        db.run("INSERT INTO hunts(case_id,time,name,hypothesis,place,query,hits,outcome,refs) VALUES(?,?,?,?,?,?,?,?,?)",
               cid, db.now(), h["name"], h["idea"], "Case evidence", f"Built-in detection: {h['id']}", len(hits),
               f"Finding {fid}" if hits else ("Nothing found" if events else "No events to search"), " ".join(refs))
    return found + _logons(cid, events), len(events)


def _flag_ip(cid, ip, context):
    if ingest.is_public(ip):
        ingest.add_ioc(cid, "ip", ip, context, True)


def _logons(cid, events):
    n = 0
    by_ip, denied, good = defaultdict(list), defaultdict(list), []
    for e in events:
        if MFA_NO.search(e["text"]) and e["user"]:
            denied[e["user"].lower()].append(e)
        if FAIL.search(e["text"]):
            if e["ip"]:
                by_ip[e["ip"]].append(e)
        elif GOOD.search(e["text"]):
            good.append(e)

    for ip, fails in by_ip.items():
        users = {e["user"].lower() for e in fails if e["user"]}
        if len(fails) < 10 and len(users) < 5:
            continue
        what = "Password spraying" if len(users) >= 5 else "Password guessing"
        first = min((e["time"] for e in fails if e["time"]), default="")
        wins = [e for e in good if e["ip"] == ip and (e["time"] or "") >= first]
        add_finding(cid, f"logon:{ip}", "Critical" if wins else "Medium",
                    f"{what} from {ip}" + (", then a successful sign-in" if wins else ""),
                    describe(fails) + (f" Successful sign-ins from the same address afterwards: {describe(wins)}" if wins
                                       else " No successful sign-in from this address was seen in the evidence."),
                    "T1110.003" if len(users) >= 5 else "T1110.001", refs_of(fails[:6] + wins[:6]))
        _flag_ip(cid, ip, what)
        n += 1

    for user, no in denied.items():
        if len(no) < 4:
            continue
        ok = [e for e in good if e["user"].lower() == user and e["time"] and no[0]["time"] and e["time"] >= no[0]["time"]]
        add_finding(cid, f"mfa:{user}", "Critical" if ok else "High",
                    f"Repeated MFA prompts refused for {user}" + (", then a sign-in succeeded" if ok else ""),
                    "Someone who had the password triggered these prompts. The account owner, not the attacker, refused or ignored them. "
                    + describe(no) + (f" Later success: {describe(ok)} The owner may have approved a prompt by then, so ask them." if ok else ""), "T1621", refs_of(no[:6] + ok[:6]))
        n += 1

    per_user = defaultdict(list)
    for e in good:
        c = COUNTRY.search(e["detail"])
        if c and e["user"] and e["time"]:
            per_user[e["user"].lower()].append((e["time"], c.group(1).upper(), e))
    for user, items in per_user.items():
        items.sort(key=lambda x: x[0])
        for (t1, c1, a), (t2, c2, b) in zip(items, items[1:]):
            if c1 != c2 and minutes(t1, t2) < 240:
                add_finding(cid, f"travel:{user}", "High", f"Sign-ins from two countries within hours for {user}",
                            f"{c1} at {t1} from {a['ip'] or 'unknown'}, then {c2} at {t2} from {b['ip'] or 'unknown'}. A VPN can also cause this.",
                            "T1078.004", refs_of([a, b]))
                _flag_ip(cid, b["ip"], "Unusual sign-in location")
                n += 1
                break
    return n


def assess(cid):
    """A rule-based type and severity. The model may raise the severity but cannot lower it."""
    score, worst = defaultdict(int), "Unrated"
    for f in db.rows("SELECT * FROM findings WHERE case_id=? AND status!='False positive'", cid):
        if SEV[f["severity"]] > SEV[worst]:
            worst = f["severity"]
        key, weight = f["key"] or "", SEV[f["severity"]] + 1
        if key.startswith("hunt:"):
            points = BY_ID[key[5:]]["points"] if key[5:] in BY_ID else ""
            if points:
                score[points] += weight * (5 if points in ("ransomware", "bec") else 1)
        elif key.startswith("logon:"):
            score["account" if "successful" in f["title"] else "bruteforce"] += weight
        elif key.startswith(("mfa:", "travel:")):
            score["account"] += weight
        elif "T1566" in f["mitre"]:
            score["phishing"] += 2
        else:
            score["malware"] += 1
    return (max(score, key=score.get) if score else "other"), worst
