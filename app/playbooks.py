"""Runbook content per incident type.

{user} {host} {ip} are filled from the case, only with values that are safe to put in a command."""
import re

TYPES = {
    "phishing": "Phishing", "bec": "Business email compromise", "account": "Compromised account",
    "privileged": "Privileged account compromise", "bruteforce": "Password guessing or spraying", "malware": "Malware infection",
    "ransomware": "Ransomware", "breach": "Data breach", "insider": "Insider threat", "web": "Web application attack",
    "dos": "Denial of service", "vulnerability": "Vulnerability exploitation", "supplychain": "Third-party compromise",
    "device": "Lost or stolen device", "other": "General security incident"}
TOOLKIT = {"ransomware": "IR-PB-01", "phishing": "IR-PB-02", "bec": "IR-PB-03", "breach": "IR-PB-04", "malware": "IR-PB-05",
           "account": "IR-PB-06", "privileged": "IR-PB-07", "insider": "IR-PB-08", "dos": "IR-PB-09", "web": "IR-PB-10",
           "device": "IR-PB-12", "supplychain": "IR-PB-13", "vulnerability": "IR-PB-14", "bruteforce": "IR-PB-16"}
STAGES = [("contain", "Contain"), ("eradicate", "Eradicate"), ("recover", "Recover")]


def S(text, cmd="", check="", undo="", owner="IR lead"):
    return dict(text=text, cmd=cmd, check=check, undo=undo, owner=owner)


ISOLATE = S("Isolate {host} from the network. Leave it powered on so memory evidence is kept. For a production system, get the owner's approval first.",
            "Defender portal: Assets > Devices > {host} > Isolate device. Without Defender, unplug the cable and turn off Wi-Fi.",
            "The device cannot reach file servers or the internet.", "Release from isolation after eradication is verified.", "Endpoint team")
BLOCK_USER = S("Block sign-in for {user}.", "Update-MgUser -UserId '{user}' -AccountEnabled:$false",
               "A test sign-in is refused.", "Update-MgUser -UserId '{user}' -AccountEnabled:$true", "Identity team")
END_SESSIONS = S("End every active session for {user}.", "Revoke-MgUserSignInSession -UserId '{user}'",
                 "New sign-ins need fresh authentication. Existing access tokens can keep working for up to about an hour.", "", "Identity team")
RESET = S("Reset the password for {user} and give it to them by phone or in person.", "",
          "The user signs in with the new password only.", "", "Identity team")
METHODS = S("Review sign-in methods for {user} and remove any they do not recognise.",
            "Get-MgUserAuthenticationMethod -UserId '{user}'", "Only methods the user confirms by voice remain.", "", "Identity team")
RESTORE_USER = S("Turn sign-in back on for {user} after the checks above pass.", "Update-MgUser -UserId '{user}' -AccountEnabled:$true",
                 "The user signs in with MFA.", "", "Identity team")
LIST_RULES = S("List mailbox rules for {user}, including hidden ones. Save the output as evidence before you change anything.",
               "Get-InboxRule -Mailbox '{user}' -IncludeHidden | Format-List Name,Enabled,From,SubjectContainsWords,ForwardTo,RedirectTo,DeleteMessage,MoveToFolder",
               "The output is attached to the case.", "", "Messaging team")
STOP_RULE = S("Disable the malicious rule. Do not delete it until the evidence is saved.",
              "Disable-InboxRule -Mailbox '{user}' -Identity '<rule name>'", "The rule shows Enabled: False.",
              "Enable-InboxRule -Mailbox '{user}' -Identity '<rule name>'", "Messaging team")
FORWARDING = S("Check and clear mailbox forwarding for {user}.",
               "Get-Mailbox '{user}' | Format-List ForwardingAddress,ForwardingSmtpAddress,DeliverToMailboxAndForward\n"
               "Set-Mailbox '{user}' -ForwardingAddress $null -ForwardingSmtpAddress $null -DeliverToMailboxAndForward $false",
               "Both forwarding values are empty.", "Set the recorded original values again.", "Messaging team")
APPS = S("Review apps that {user} has allowed and remove unknown ones.",
         "Entra admin center: Users > {user} > Applications, then Enterprise applications > Permissions.",
         "No unknown app holds mail or file permissions.", "", "Identity team")
BLOCK_IP = S("Block {ip} at the firewall, and in Conditional Access if it was used for cloud sign-ins.",
             "New-NetFirewallRule -DisplayName 'IR block {ip}' -Direction Outbound -RemoteAddress {ip} -Action Block",
             "New connections to the address fail.", "Remove-NetFirewallRule -DisplayName 'IR block {ip}'", "Network team")
COLLECT = S("Collect a triage from {host} before any clean-up, and a memory capture if you have a tool for it.", "powershell -ExecutionPolicy Bypass -File .\\Invoke-IRTriage.ps1",
            "The triage zip is added to this case.")
SCOPE = S("Search all devices and accounts for the same indicators. Find the first victim and the way in.",
          "In Rhino: connect your live systems and run Hunt, or add more logs and run it again.", "Each match is in the case, or the search is recorded as empty.", "", "SOC")
SCAN = S("Run a full antivirus scan on {host} and keep the results.", "Start-MpScan -ScanType FullScan\nGet-MpThreatDetection",
         "The scan finishes with no active threats.", "", "Endpoint team")
PERSIST = S("Remove the malicious tasks, services and startup entries listed in the findings.",
            "Export-ScheduledTask -TaskName '<task name>' | Out-File task-backup.xml\nUnregister-ScheduledTask -TaskName '<task name>'\nsc.exe delete <service name>",
            "A second triage shows none of them.", "Restore the task from the exported file.", "Endpoint team")
REBUILD = S("Rebuild {host} from a trusted image if the attacker had admin access. Cleaning is not enough in that case.", "",
            "The rebuilt device is patched and monitored.", "", "Endpoint team")
KRBTGT = S("If domain controllers were reached, reset the krbtgt password twice, with at least 10 hours between resets.", "",
           "Replication is healthy after each reset.", "", "Identity team")
WATCH = S("Watch the affected accounts, devices and indicators closely for at least 30 days. Lift temporary blocks only with approval.", "",
          "An alert exists for each confirmed indicator.", "", "SOC")

P = {
    "phishing": dict(
        contain=[
            S("Find everyone who received the message.", "Defender portal: Email & collaboration > Explorer. Filter by sender and subject.",
              "The recipient list is saved to the case.", "", "Messaging team"),
            S("Remove the message from all mailboxes. Check the search count before you purge.",
              "New-ComplianceSearch -Name 'IR-purge' -ExchangeLocation All -ContentMatchQuery '<sender and subject query>'\n"
              "Start-ComplianceSearch 'IR-purge'\nNew-ComplianceSearchAction -SearchName 'IR-purge' -Purge -PurgeType SoftDelete",
              "No copies remain in inboxes.", "Soft-deleted mail can be recovered from Recoverable Items.", "Messaging team"),
            S("Block the sender and links.", "Defender portal: Policies & rules > Threat policies > Tenant Allow/Block Lists.",
              "A test link is blocked.", "Remove the entry.", "Messaging team"),
            S("Ask each recipient if they clicked, signed in or opened the attachment. Treat a yes as a compromised account.", "",
              "Every recipient has an answer recorded.", "", "Help desk")],
        eradicate=[END_SESSIONS, RESET, SCAN],
        recover=[S("Tell staff what the message looked like and how to report the next one.", "", "Notice sent.", "", "Communications"), WATCH]),
    "bec": dict(
        contain=[
            S("Call the bank now if money moved. Ask for a recall and report it to law enforcement. Hours matter.", "",
              "The bank's reference number is recorded.", "", "Finance"),
            S("Freeze payment and bank detail changes until each is checked by phone, using a number already on file.", "",
              "Finance confirms the freeze.", "", "Finance"),
            BLOCK_USER, END_SESSIONS, LIST_RULES, STOP_RULE, FORWARDING],
        eradicate=[RESET, METHODS, APPS, BLOCK_IP],
        recover=[S("Warn customers and suppliers who got mail from the account. Use the phone or another channel.", "",
                   "The contact list is complete.", "", "Communications"), RESTORE_USER, WATCH]),
    "account": dict(
        contain=[BLOCK_USER, END_SESSIONS, BLOCK_IP],
        eradicate=[RESET, METHODS, LIST_RULES, STOP_RULE, FORWARDING, APPS],
        recover=[S("Check what the account opened, sent and downloaded while it was compromised.",
                   "Purview portal: Audit > search by user and time range.", "The list is added to the case."), RESTORE_USER, WATCH]),
    "privileged": dict(
        contain=[
            S("Confirm a working emergency admin account before you change others.", "", "The emergency account can sign in.", "", "Identity team"),
            S("Disable the affected admin account {user}.", "Disable-ADAccount -Identity '{user}'", "Sign-in is refused.",
              "Enable-ADAccount -Identity '{user}'", "Identity team"), END_SESSIONS, ISOLATE, COLLECT],
        eradicate=[
            S("List members of every admin group and remove accounts nobody can explain.",
              "Get-ADGroupMember 'Domain Admins' -Recursive\nGet-ADGroupMember 'Enterprise Admins' -Recursive", "Each member has a named owner.", "", "Identity team"),
            S("Reset all admin and service account passwords the attacker could have reached.", "", "Services run with the new passwords.", "", "Identity team"),
            KRBTGT, PERSIST, REBUILD],
        recover=[WATCH]),
    "bruteforce": dict(
        contain=[BLOCK_IP,
                 S("Check for a successful sign-in from the same source. If there is one, follow the compromised account steps too.", "", "The result is recorded.", "", "SOC"),
                 S("Take remote access off the public internet, or limit it to VPN.", "", "An outside port check shows it closed.", "", "Network team")],
        eradicate=[S("Reset passwords for accounts that were guessed or are weak.", "", "The reset list is complete.", "", "Identity team"),
                   S("Turn on account lockout, and MFA for all remote access.", "", "A test sign-in asks for MFA.", "", "Identity team")],
        recover=[WATCH]),
    "malware": dict(
        contain=[ISOLATE, COLLECT, BLOCK_IP,
                 S("Block the file hashes from the indicator list.", "Defender portal: Settings > Endpoints > Indicators > File hashes.",
                   "The block is active.", "Remove the indicator.", "Endpoint team")],
        eradicate=[PERSIST, SCAN,
                   S("Reset passwords for everyone who used {host}, from a clean device.", "", "The resets are recorded.", "", "Identity team"), REBUILD],
        recover=[S("Collect a second triage and compare it with the first before you reconnect {host}.", "", "No confirmed finding remains."), WATCH]),
    "ransomware": dict(
        contain=[
            S("Isolate {host} and every device that shows encryption. Power off only if encryption is still running and you cannot isolate.",
              "Defender portal: Assets > Devices > Isolate device, or unplug the network.", "No new files are being encrypted.", "Release after rebuild.", "Endpoint team"),
            S("Disconnect backups from the network now and confirm they are intact.", "", "A test restore works on a separate network.", "", "Infrastructure"),
            S("Disable accounts used by the attacker, including service accounts.", "", "Sign-ins are refused.", "", "Identity team"),
            S("Contact legal, leadership and the cyber insurer before any contact with the attacker.", "", "Names and times are recorded.", "", "Leadership"), COLLECT],
        eradicate=[
            S("Find and close the way in before you restore anything.", "", "The entry point is confirmed with evidence."),
            S("Keep the ransom note and sample encrypted files. Check nomoreransom.org for a free decryptor.", "", "The result is recorded."), PERSIST,
            S("Rebuild affected systems from trusted images.", "", "Systems are patched and monitored.", "", "Infrastructure"), KRBTGT],
        recover=[
            S("Restore in order: identity, core infrastructure, then business systems. Scan each restore first.", "", "Owners confirm their system works.", "", "Infrastructure"),
            S("Check for signs that data was taken before encryption.", "", "The answer is documented for legal."), WATCH]),
    "breach": dict(
        contain=[S("Close the path the data left by: sharing link, account, app or server.", "", "The path no longer works."), END_SESSIONS,
                 S("Save access and download logs before they expire.", "", "The logs are in the case."),
                 S("Bring in legal and privacy now. They decide on notification.", "", "The time of contact is recorded.", "", "Legal")],
        eradicate=[S("List exactly what data was exposed, whose it is and how many people are affected.", "", "Each count has a source in evidence.", "", "Data owner"),
                   S("Remove excess access to the affected data.", "", "The access review is signed off.", "", "Data owner")],
        recover=[S("Complete the notification worksheet with legal.", "", "Legal has signed off.", "", "Legal"), WATCH]),
    "insider": dict(
        contain=[S("Keep this need-to-know. Involve HR and legal before any contact with the person.", "", "HR and legal contacts are recorded."),
                 S("Preserve mailbox and files under legal hold.", "Purview portal: eDiscovery > create a hold.", "The hold is active.", "", "Legal"),
                 S("Limit access at the time HR and legal choose.", "", "Access is removed.", "", "Identity team")],
        eradicate=[S("Collect company devices and record custody.", "", "The custody record is signed.", "", "HR")],
        recover=[S("Review what similar roles can reach.", "", "The review is complete.", "", "Data owner"), WATCH]),
    "web": dict(
        contain=[S("Put the site in maintenance mode or behind strict firewall rules.", "", "Attack requests are blocked.", "Return the site to service.", "Web team"),
                 S("Copy web, application and database logs, and take a server snapshot.", "", "The copies are hashed in the case.", "", "Infrastructure"), BLOCK_IP],
        eradicate=[S("Fix the vulnerable code or component.", "", "The original request no longer works.", "", "Web team"),
                   S("Search for web shells and files changed since the first attack request.", "", "Each changed file is explained.", "", "Web team"),
                   S("Change all secrets stored on the server.", "", "The old secrets are refused.", "", "Web team")],
        recover=[S("Redeploy from a known good source.", "", "File hashes match the build.", "", "Web team"), WATCH]),
    "dos": dict(
        contain=[S("Call the internet provider or DDoS protection service and turn on mitigation.", "", "Traffic falls to a normal level.", "", "Network team"),
                 S("Rate-limit or block the main sources.", "", "The service responds.", "Remove the temporary rules.", "Network team")],
        eradicate=[S("Check that the flood is not covering another attack.", "", "Other alerts are reviewed.", "", "SOC")],
        recover=[S("Remove temporary blocks one at a time.", "", "The service stays up.", "", "Network team"), WATCH]),
    "vulnerability": dict(
        contain=[S("Take the vulnerable service off the internet or apply the vendor workaround.", "", "An outside check cannot reach it.", "", "Infrastructure"), COLLECT],
        eradicate=[S("Patch every affected system.", "", "The version check passes everywhere.", "Roll back from a snapshot.", "Infrastructure"), PERSIST],
        recover=[S("Check for access that happened before the patch.", "", "The result is recorded."), WATCH]),
    "supplychain": dict(
        contain=[S("Cut the third party's access: accounts, VPN, API keys and remote tools.", "", "Access attempts fail.", "Restore access after written assurance.", "Identity team"),
                 S("Ask the supplier for a written statement and their indicators.", "", "The reply is added as evidence.", "", "Vendor manager")],
        eradicate=[S("Remove or roll back the affected product version.", "", "No affected version remains.", "", "Infrastructure"), PERSIST],
        recover=[S("Give access back with less privilege.", "", "The new access is approved.", "", "Vendor manager"), WATCH]),
    "device": dict(
        contain=[S("Lock or wipe the device remotely.", "Intune admin center: Devices > select the device > Wipe or Remote lock.", "Intune shows the action as complete.", "", "Endpoint team"),
                 END_SESSIONS, RESET],
        eradicate=[S("Confirm that disk encryption was on. This helps decide if it counts as a data breach.", "Intune admin center: Devices > select the device > Hardware",
                     "The encryption status is recorded with its source.", "", "Endpoint team")],
        recover=[S("File a police report and record its number.", "", "The number is recorded.", "", "Device owner"), WATCH]),
    "other": dict(contain=[ISOLATE, COLLECT, END_SESSIONS], eradicate=[PERSIST, SCAN], recover=[WATCH]),
}

SAFE = {"user": (r"[\w.+-]{1,64}(@[\w.-]{1,100})?", "<affected user>"),
        "host": (r"[\w][\w.-]{0,63}", "<affected device>"),
        "ip": (r"[0-9a-fA-F][0-9a-fA-F.:]{2,44}", "<attacker address>")}


def fill(text, values):
    """These values come from evidence, so an attacker may have chosen them. Anything unusual stays a placeholder."""
    for k, (rule, name) in SAFE.items():
        v = values.get(k) or ""
        text = text.replace("{" + k + "}", v if re.fullmatch(rule, v, re.A) else name)
    return text


def steps(kind, values):
    plan = dict(P.get(kind, P["other"]))
    if kind not in ("dos", "device"):
        plan["contain"] = plan["contain"] + [SCOPE]
    return {s: [{k: fill(v, values) for k, v in step.items()} for step in plan[s]] for s, _ in STAGES}
