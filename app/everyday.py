"""Written answers for the problems people report most. Shown at once, so the common cases do not depend on the model."""
import re

TODAY, LATER = "Deal with it today", "Not urgent"
FAILS = r"(not work|n'?t work|stopped|stops|no longer|not? (get|load|send|receiv|sync|updat|open|connect)|n'?t (get|load|send|receiv|sync|updat|open|connect)|cannot|can ?not|can'?t|won'?t|fail|error|broken|down\b|problem|trouble|issue|disconnect|dropp?(s|ing|ed)|keeps?|unable|missing|gone|lost|\bout\b|unstable|denied|offline|jam|nothing|\bno\b)"


def near(a, b, gap=60):
    return rf"(?:{a}).{{0,{gap}}}(?:{b})|(?:{b}).{{0,{gap}}}(?:{a})"


def step(do, expect):
    return {"do": do, "expect": expect}


def cause(name, likelihood, why, check, fix):
    return {"cause": name, "likelihood": likelihood, "why": why, "it_check": check, "it_fix": fix}


# Sound, microphone and camera are easy to mix up. What decides it is who cannot hear or see whom
CANT = r"(?:can ?not|can'?t|cant|could ?n'?t|could not|do(?:es)? ?n'?t|do(?:es)? not|unable to|(?:can|could) (?:barely|hardly)|barely|hardly)"
OTHERS = r"(?:they|people|everyone|everybody|others|callers?|customers?|clients?|coworkers?|colleagues?|(?:my|the) \w+|person|side|participants|team)"
I_CANT_HEAR = rf"\b(?:i|we) (?:can )?hear nothing\b|\b(?:i|we)(?: still| just| suddenly)? {CANT} (?:really |even )?hear\b(?! (?:back|from)\b)|(?:\A|[.!?,]\s*){CANT} hear (?!(?:me|us|my voice|back|from)\b)"
HEARD = rf"\b{OTHERS} (?:can|could)(?: still| all)? hear (?:me|us)\b|\b{OTHERS} hears? (?:me|us) fine"
NOT_HEARD = rf"\b(?:no ?(?:body|one)|none)\b(?:(?!\bbut\b).){{0,30}}\bhea(?:rs?|rd) (?:me|us)\b|\b{CANT} (?:really |even )?hear (?:me|us|my (?:voice|mic\w*))\b|\b(?:says?|saying|tell|tells|told|telling)\b.{{0,15}}\b(?:i|i'm|i am|my voice)\b.{{0,15}}\b(?:sound|mute|muted|quiet|choppy|voice is)\b|\bmy voice\b.{{0,20}}(?:n'?t|not|low|quiet|cuts|cutting|choppy)|\bstop(?:s|ped)? hearing (?:me|us)\b"
NOT_SEEN = rf"\bhears? me but {CANT} see me\b|\b(?:no ?(?:body|one)|none)\b(?:(?!\bbut\b).){{0,30}}\bsees? (?:me|us|my (?:face|video))\b|\b{OTHERS} {CANT} see (?:me|us|my (?:face|video))\b"
FINE = r"(?: (?!to\b)\w+){0,3} (?:works?|is (?:fine|ok|okay|working|good))\b"
MIC, CAM = r"\b(?:mic|mike|microphone)s?\b", r"(?<!security )(?<!door )(?<!surveillance )\b(?:web ?cams?|camera)\b"
SOUND = r"\b(?:sound(?! (?:file|recording))|audio(?! (?:file|recording))|speakers?|headphones?|head ?sets?|ear ?buds?|air ?pods?|volume)\b"
QUIET = r"|\bto work\b|does ?n'?t\b|does not\b|quiet|silent|\blow\b|one ear|one side|muffled|choppy|crackl\w*|robot\w*|cuts? out|cutting|blocked|muted?s?\b|black|gr[ae]y|blurry|dark|not (?:found|detect\w*|show\w*|recogni[sz]ed|pick\w*)|n'?t (?:show\w*|get|find|detect|recogni[sz]e|pick\w*|see|turn|play|come|hear)|not (?:turn|play|com)\w*"


M, P, L = "Most likely", "Possible", "Less likely"
# In order: the first one that matches is used
GUIDES = [
    dict(key="popup", name="Warning pop-up", kind="not_security", urgency=TODAY,
         match=near(r"pop-?ups?|warning (message|screen|page)|virus (warning|alert|message)|security (alert|warning)", r"virus|infected|call|number|warning|alert|keeps?|strange|scary|won'?t (close|go)|can'?t close|computer|browser|screen", 80) + r"|\b(computer|screen|browser|laptop|pc)\b.{0,30}\bcall (a|this|the) number",
         opinion="This is probably a fake warning from a web page, made to scare you into calling or paying. Seeing it does not mean that your computer is infected.",
         steps=[step("Do not call the number, pay, or click anything inside the message.", "Real warnings from Microsoft or Apple never give a phone number to call."),
                step("Close the web browser. If it will not close on Windows, press Alt and F4 together.", "The message should disappear. If it does not, restart the computer."),
                step("Open the browser again. If it offers to restore your pages, say no.", "The message should not come back."),
                step("Tell your IT person what you saw, even if it is gone.", "They can check the computer and warn others.")],
         stop_when="You called the number, paid, typed a password, let someone connect, or downloaded something. Also call if the message comes back when no web page is open.",
         causes=[cause("A fake warning on a web page or in an advert", M, "These pages copy real warnings and are very common.", "Review browser history and DNS or proxy logs for the page. Check browser notification permissions and extensions.", "Remove the site's notification permission and any unknown extension, and block the domain."),
                 cause("An unwanted program on the computer", P, "This fits if the message shows when no web page is open.", "Check startup items, scheduled tasks, recent installs and Defender protection history.", "Isolate the device first if a program ran. Keep the evidence, then run a full scan and remove it.")],
         questions=["Did you call, pay, or type anything?", "Does it show up when no web page is open?"]),
    dict(key="suspicious", name="Suspicious email or message", kind="phishing", urgency=TODAY,
         match=near(r"e-?mails?|messages?|texts?\b|\bsms\b|links?|attachments?|invoice", r"suspicious|strange|weird|odd\b|fake|phish\w*|scam\w*|spam|not sure|is (this|it) (real|safe|legit)|legit|worried|do(n'?t| not) (know|recogni[sz]e) (the |this |who)|unexpected|did(n'?t| not) expect")
         + r"|(clicked|opened|tapped).{0,40}(link|attachment)|phishing|(e-?mail|text|message)\b.{0,60}\b(click|asking (me|for)|wants me|says (my|that my|i)\b)",
         opinion="Treat this message as unsafe until your IT person has checked it. If you only opened or read it, the risk is usually low. If you clicked something, tell IT today.",
         steps=[step("Do not reply, click anything else, or open any attachment.", "Leave the message where it is. IT may need it."),
                step("If a page or file opened, close it without typing anything.", "If a file downloaded, do not open it."),
                step("If it seems to come from someone you know, call them on a number you already have.", "Do not use a number from the message. Ask if they really sent it."),
                step("Report it to your IT person. Tell them if you clicked, and when.", "They can check it and warn others who got it.")],
         stop_when="You typed a password or code, opened an attachment, sent money, or the computer acts strangely. Call right away in any of these cases.",
         causes=[cause("A message made to steal a password or money", M, "Unexpected messages that ask you to click, pay or hurry are often this.", "Get the original with full headers. Check SPF, DKIM and DMARC, the Reply-To, the URLs, and who else received or clicked it.", "Purge it from all mailboxes and block the sender and URL. If someone entered a password, reset it, revoke sessions, and check MFA methods and inbox rules."),
                 cause("A real message that looks odd", P, "Newsletters and automatic messages can look strange.", "Compare the sending domain and message path with earlier mail from the sender.", "Release it, and tell the person it is safe.")],
         questions=["Did you click anything or type anything?", "Who does it say it is from?"]),
    dict(key="mail_password", name="Email stopped after a password change", kind="not_security", urgency=TODAY,
         match=rf"\A(?=.*\b(e-?mails?|mail|outlook|gmail|inbox)\b)(?=.*(chang|new|reset|updat|expired).{{0,30}}password|.*password.{{0,30}}(chang|reset|updat|expired|new))(?=.*{FAILS})",
         opinion="Your phone or mail app is probably still using your old password. This is common after a password change and is easy to fix.",
         steps=[step("Check that you can sign in to your email in a web browser with the new password.", "If you can, the new password works, and only the phone or app needs it. If you can't, stop here and call IT."),
                step("On the device where email stopped, open the mail app. If it asks for a password, enter the new one.", "New messages should arrive within a few minutes."),
                step("If it does not ask, open the account in the mail app's settings and look for Sign in or Password. Enter the new password there.", "On an iPhone or iPad, mail accounts are in the Settings app. In Outlook, open its own settings and select the account."),
                step("Do the same on any other phone, tablet or computer that uses this email.", "One device with the old password can lock your account.")],
         stop_when="The new password is refused, your account gets locked, or you did not change the password yourself.",
         causes=[cause("The device still has the old password", M, "Email stopped right after the password changed.", "Check the user's sign-in logs for failures from the mail app, such as Entra error 50126 or event 4625, and match the device.", "Sign in again on the device. If it never prompts, remove and add the account. Warn: unsent drafts and mail stored only on the device can be lost."),
                 cause("The account is locked from repeated tries with the old password", P, "Devices keep trying the old password in the background.", "Check for lockout: event 4740 on the domain controller, or Entra error 50053.", "Find the device with the old password first, then unlock the account."),
                 cause("The sign-in must be approved again", P, "Some companies ask for a new approval after a password change.", "Check Conditional Access results, MFA status and device compliance for the sign-in.", "Have the user complete the prompt, or fix device compliance.")],
         questions=["Did you change the password yourself?", "Does email work in a web browser?"]),
    dict(key="printer", name="Printer not working", kind="not_security", urgency=LATER,
         match=near(r"\bprint(er|ers|ing|s)?\b", FAILS + r"|slow|blank|paper|\bink\b|toner"),
         opinion="This is probably an ordinary printer problem. The usual causes are paper, the connection, or a stuck print job.",
         steps=[step("Look at the printer. Check that it is on, has paper, and shows no error or red light.", "If it shows a message, do what it says or write it down for IT."),
                step("Ask someone nearby to print, or try another document.", "If nobody can print, the printer is the problem. If only you can't, continue."),
                step("When you print, check that the right printer is selected.", "Computers sometimes switch to another printer."),
                step("Turn the printer off, wait 30 seconds, and turn it on again. Ask first if others are using it.", "Wait until it is ready, then print one page."),
                step("Save your work and restart your computer, then try once more.", "This often clears a stuck print job.")],
         stop_when="You smell burning or see smoke: unplug it if that is safe. Also call if the printer prints pages that nobody sent, or still fails after these steps.",
         causes=[cause("The printer needs attention", M, "Paper, ink and jams are the most common reasons.", "Read the printer's panel or web page for errors and supply levels.", "Clear the jam, refill, or replace the part."),
                 cause("A print job is stuck", P, "One stuck job holds up all the others.", "Open the print queue, and check the Print Spooler service and the PrintService log.", "Cancel the stuck job, then restart the Print Spooler. Warn: waiting jobs are lost when the queue is cleared."),
                 cause("The computer has lost the printer", P, "The printer's address or driver may have changed.", "Ping the printer, and compare its IP address with the port on the computer or print server.", "Correct the port or add the printer again. Give the printer a fixed address.")],
         questions=["Can anyone else print?", "Is there a message on the printer?"]),
    dict(key="shared", name="Shared folder will not open", kind="not_security", urgency=TODAY,
         match=near(r"(shared|network|company|team|mapped) (folders?|drives?|files?)|sharepoint|\b[a-z]: drive|(folders?|drives?) (on|from) the (server|network)", FAILS + r"|access"),
         opinion="Your computer has probably lost its connection to the place where the folder is kept, or your access to it has changed.",
         steps=[step("Open a web page.", "If it does not load, the problem is your internet, not the folder. Ask Rhino about that instead."),
                step("If you work from home and your company uses a VPN (a program that connects you to the office), check that it is connected.", "Shared folders often need it."),
                step("Ask a coworker if the same folder opens for them.", "If it fails for everyone, tell IT, because only they can fix it."),
                step("Save your work, restart your computer, and try the folder again.", "This connects you again."),
                step("If it still fails, write down the exact message and the folder's name for IT.", "Access denied means that IT must check your permission.")],
         stop_when="Files have strange new names, will not open, are missing, or there is a note that asks for payment. Call at once and do not restart anything.",
         causes=[cause("The connection to the server was lost", M, "This is common after a network change, sleep, or when the VPN is off.", "Test name resolution and TCP 445 to the file server. Check VPN status and `net use`.", "Reconnect the VPN or map the drive again. Fix DNS if the name does not resolve."),
                 cause("Your access changed", P, "Permission can change when groups or passwords change.", "Compare group membership with the share and NTFS permissions. Check event 5145 on the server if it is audited.", "Get the owner's approval, then add the right group. The user must sign out and in again."),
                 cause("The server has a problem", P, "This fits if it fails for everyone.", "Check the server is up, its disk space, and for mass file changes or unknown file extensions.", "Restore the service. If files look encrypted, treat it as ransomware and isolate it, do not reboot.")],
         questions=["Can a coworker open it?", "What does the message say?"]),
    dict(key="locked", name="Forgotten password or locked account", kind="not_security", urgency=TODAY,
         match=r"\A(?!.*\bwi-?fi\b)(?:.*(?:" + r"(forgot|forgotten|lost|(don'?t|do not|can'?t|cannot) remember).{0,30}password|keep typing my password|password.{0,20}(won'?t take|doesn'?t take)|locked out|account.{0,30}locked|locked.{0,30}account|password.{0,40}(wrong|incorrect|expired|not (work|accept)|n'?t (work|accept)|refused|rejected)|(wrong|incorrect|expired) password|(can'?t|cannot|can not|unable to|won'?t let me) (sign|log) ?in" + "))",
         opinion="You probably need a password reset or an unlock. That is routine, and your IT person can do it quickly.",
         steps=[step("Check that Caps Lock is off. Then type the password slowly, one time.", "If it fails again, stop. More tries can lock the account for longer."),
                step("If you changed your password lately, use the new one.", "An old password saved on a phone can also lock your account."),
                step("If your company has its own password reset page, open it the way you always do.", "Never use a reset link from an email or text that you did not ask for."),
                step("If that does not work, call your IT person on a number you already know and ask for a reset.", "They will check who you are. That is normal. They never need your old password.")],
         stop_when="You did not try to sign in and the account is locked anyway, you got a reset message that you did not ask for, or your password was changed and it was not you. Someone may be trying to get in.",
         causes=[cause("The password was mistyped, forgotten or has expired", M, "This is by far the most common reason.", "Check the account's status, password age and recent failures (event 4625, or Entra error 50126 or 50055).", "Verify the person's identity by calling a known number, then reset or unlock with a temporary password."),
                 cause("A device keeps trying an old password", P, "Phones and saved sign-ins do this after a change.", "Find the source: the caller computer in event 4740, or the app and address in the Entra sign-in logs.", "Update or remove the saved password on that device, then unlock the account."),
                 cause("Someone else is trying to get in", L, "This fits if you did not try to sign in yourself.", "Look for failures from unknown addresses, against many accounts, or followed by a success.", "Keep the account locked, open a case, block the source, reset the password and revoke sessions.")],
         questions=["Were you trying to sign in when it locked?", "Did you change your password lately?"]),
    dict(key="microphone", name="People cannot hear you", kind="not_security", urgency=TODAY,
         match=rf"\A(?!.*{I_CANT_HEAR})(?:(?=.*(?:{NOT_HEARD}))|(?!.*(?:{HEARD}|{MIC}{FINE}))(?=.*(?:" + near(MIC, FAILS + QUIET) + ")))",
         opinion="Your microphone is probably muted, or the call is listening to a different microphone. Both are common and easy to fix.",
         steps=[step("In the call, look at the microphone button. If it has a line through it, click it once.", "The line should disappear. Ask if they can hear you now."),
                step("If you use a headset, look for a mute button or switch on it or its cable. Check that it is charged or plugged in.", "Some headsets mute when you lift the microphone arm."),
                step("In the call's audio settings, look at which microphone is selected. Choose the one you are using.", "In most apps, a bar moves when you talk. If it moves, the microphone works."),
                step("Leave the call and join again. If the app or browser asks to use your microphone, choose Allow.", "Only allow it for a call that you meant to join."),
                step("Save your work, restart the computer, and try again.", "If you cannot wait, join the call from your phone.")],
         stop_when="It still fails after a restart, or the computer shows that the microphone is in use when you are not in a call.",
         causes=[cause("The microphone is muted", M, "The app, the headset and some keyboards each have their own mute.", "Check mute in the app, on the headset and on the keyboard. Watch the input level in the Windows sound settings.", "Unmute at the place where it is muted."),
                 cause("The call uses the wrong microphone", M, "Computers often switch when a headset or dock is connected.", "Compare the input device in the app with the default input device in Windows or macOS.", "Select the right device in both places."),
                 cause("The app may not use the microphone", P, "A privacy setting or an update can block it.", "Check Settings, Privacy and security, Microphone in Windows, or Privacy & Security, Microphone in macOS. Check the browser's site permission and any device policy.", "Allow only the app or site that needs it, then restart the app."),
                 cause("The driver or the microphone has a fault", L, "This fits if it fails in every app.", "Test with another headset and in Sound Recorder. Check the audio device in Device Manager and recent driver updates.", "Install the computer maker's audio driver or roll it back. Replace the headset if it fails on another computer.")],
         questions=["Does it happen in every call, or only in one app?", "Do you use a headset?"]),
    dict(key="camera", name="Camera not working", kind="not_security", urgency=LATER,
         match=rf"\A(?:(?=.*(?:{NOT_SEEN}))|(?!.*{CAM}{FINE})(?=.*(?:" + near(CAM, FAILS + QUIET) + r"|\bblack (?:square|box|screen) instead of (?:me|my)|\bmy face\b.{0,20}(?:n'?t|not) (?:show|appear)|\bmy video\b.{0,30}(?:froze|freez|not work|n'?t work|black|won'?t|not show|n'?t show))))",
         opinion="Your camera is probably covered, turned off in the call, or being used by another program.",
         steps=[step("Look at the camera. Many laptops have a small cover that slides over it, or a camera key on the keyboard.", "Open the cover or press the key once."),
                step("In the call, look at the camera button. If it has a line through it, click it once.", "Your picture should appear."),
                step("Close other programs that may use the camera, such as another meeting app or a browser tab.", "Usually only one program can use the camera at a time."),
                step("In the call's video settings, check which camera is selected. If your camera has a cable, unplug it and plug it in again.", "You should see yourself in the preview."),
                step("Leave the call and join again. If the app or browser asks to use your camera, choose Allow.", "Only allow it for a call that you meant to join."),
                step("Save your work, restart the computer, and try again.", "You can still join with sound only, or use your phone.")],
         stop_when="The camera light is on when you are not using the camera, or it still fails after a restart.",
         causes=[cause("The camera is covered or turned off", M, "A cover or a camera key gives a black picture or no camera.", "Check the shutter, the keyboard camera key and the maker's privacy setting.", "Open the shutter or turn the camera on."),
                 cause("Another program is using the camera", P, "This is common when two meeting apps are open.", "Look at recent activity under Settings, Privacy and security, Camera. Make sure that the program is a known one.", "Close that program. If nobody knows it, save the evidence and open a case."),
                 cause("The app may not use the camera", P, "A privacy setting or an update can block it.", "Check the camera privacy settings in Windows or macOS, the browser's site permission and any device policy.", "Allow only the app or site that needs it, then restart the app."),
                 cause("The driver or the camera has a fault", L, "This fits if it fails in every app.", "Test in the Camera app. Check Device Manager and recent driver updates.", "Install the computer maker's camera driver or roll it back. Use a USB camera until it is repaired.")],
         questions=["Does it fail in every app, or only in one?", "Is the picture black, or is no camera found?"]),
    dict(key="sound", name="You cannot hear sound", kind="not_security", urgency=LATER,
         match=rf"\A(?=.*(?:{I_CANT_HEAR}|\b(?:computer|laptop|pc|calls?|meeting)\b.{{0,15}}\b(?:is|was|went|are) silent|" + near(SOUND, FAILS + QUIET) + "))",
         opinion="The volume is probably down or muted, or the sound is going to a different speaker or headset. If other people can hear you, your microphone is fine.",
         steps=[step("Turn the volume up, and check that it is not muted. On a computer, click the speaker picture near the clock.", "A line or an X on the picture means that it is muted."),
                step("Next to the volume, check which speaker or headset is selected. Choose the one you are using.", "Sound often goes to a headset or a monitor that you are not listening to."),
                step("Unplug your headset, or turn off a wireless one, and play a video.", "If you hear it now, the headset is the problem. Charge it or plug it in again."),
                step("If only the call is silent, look at the speaker chosen in the call's audio settings. Then leave and join again.", "You should hear the other people."),
                step("Save your work, restart the computer, and try again.", "If you cannot wait, join the call from your phone.")],
         stop_when="There is still no sound after a restart, or the sound fails with every speaker and headset.",
         causes=[cause("The sound goes to the wrong speaker or headset", M, "Computers often switch when a headset, dock or monitor is connected.", "Compare the default output device in Windows or macOS with the speaker selected in the app.", "Select the right output in both places. Disable unused monitor audio outputs if it keeps switching."),
                 cause("The volume is down or muted", M, "The computer, the app and the headset each have their own volume.", "Check the Windows volume mixer, the app's volume and the headset's controls.", "Raise or unmute the one that is down."),
                 cause("The connection is weak", P, "This fits if voices are choppy or cut out, but other sounds are fine.", "Check packet loss and jitter in the call's statistics, and the Wi-Fi signal.", "Move closer to the router or use a cable. Fix the network if it affects others."),
                 cause("The driver or the speaker has a fault", L, "This fits if no program has sound.", "Check Device Manager, the Windows Audio service and recent driver updates.", "Restart the Windows Audio service. Install the computer maker's audio driver or roll it back.")],
         questions=["Is all sound gone, or only in the call?", "Do you use a headset?"]),
    dict(key="internet", name="No internet or Wi-Fi", kind="not_security", urgency=TODAY,
         match=near(r"\bwi-?fi\b|\binternet\b|\bweb ?(sites?|pages?)\b", FAILS + r"|slow"),
         opinion="This is probably a connection problem with your Wi-Fi, your router or your internet provider.",
         steps=[step("Check if another device, such as your phone on the same Wi-Fi, can open a web page.", "If it can, the problem is this computer. If nothing works, the problem is the connection."),
                step("Check that airplane mode is off, Wi-Fi is on, and you are on the right network. If you use a cable, push it in at both ends.", "The network should show as connected."),
                step("Turn Wi-Fi off, wait 10 seconds, and turn it on again.", "Then try a web page."),
                step("Save your work and restart the computer.", "This fixes many connection problems."),
                step("At home, unplug the router, wait 30 seconds, and plug it in again. At work, do not touch the network equipment. Call IT.", "Give the router about 5 minutes.")],
         stop_when="Nobody in the office has internet, or the connection stops again after these steps. At home, call your internet provider if no device works.",
         causes=[cause("The Wi-Fi or router needs a restart", M, "This is the most common reason at home.", "Compare devices, then ping the gateway, an outside address and a name, in that order.", "Restart the router. Update its firmware if it keeps happening."),
                 cause("The provider or office network is down", P, "This fits if no device works.", "Check the provider's status page, and the firewall, switch and WAN link.", "Fail over if there is a second link, and open a ticket with the provider."),
                 cause("This computer's network settings are wrong", P, "This fits if only one device has the problem.", "Check `ipconfig /all` for a 169.254 address, wrong DNS or a proxy. Check for a failed VPN client.", "Renew the address and correct DNS or proxy. Warn: a network reset removes saved Wi-Fi networks and VPN connections.")],
         questions=["Does your phone work on the same Wi-Fi?", "Are you at home or at work?"]),
    dict(key="slow", name="Slow computer", kind="not_security", urgency=LATER,
         match=near(r"\b(computer|pc|laptop|desktop|mac|macbook|windows|everything|machine)\b", r"\bslow(er|ly)?\b|sluggish|freez\w*|frozen|hang(s|ing)\b|\bfroze\b|laggy?|takes forever"),
         opinion="This is probably an ordinary slowdown. The usual causes are too many open programs, an update that is running, or a computer that needs a restart.",
         steps=[step("Save your work, then close programs and browser tabs that you do not need.", "The computer may speed up within a minute."),
                step("Restart the computer. Choose Restart, not Shut down.", "Wait 5 minutes after it starts, then try again."),
                step("If it says that updates are installing, leave it on and plugged in until they finish.", "It should be faster afterward."),
                step("Check if it is slow in everything, or only in one program or on web pages.", "Tell IT which one. Only web pages often means that the internet is slow.")],
         stop_when="It is still slow after a restart, it makes clicking noises, it gets very hot, or you see programs, pop-ups or mouse movements that you did not start.",
         causes=[cause("Too many programs are open, or it needs a restart", M, "Computers slow down when they run for days with a lot open.", "Check CPU, memory and disk in Task Manager, uptime, and startup apps.", "Cut startup apps, and add memory if it stays above 85 percent in normal use."),
                 cause("An update or scan is running", P, "These run in the background and use the disk heavily.", "Look at Windows Update, Defender scan status and the busiest processes.", "Let it finish, and schedule it outside work hours."),
                 cause("The disk is full or failing", P, "A full or worn disk slows down everything.", "Check free space, SMART status and System log disk events 7, 51 and 153.", "Back up first. Free space or replace the disk."),
                 cause("An unwanted program is running", L, "This fits if you also see odd pop-ups or programs.", "Look for unsigned processes with high CPU, new scheduled tasks and unusual outbound connections.", "Isolate the device and open a case. Do not clean it before you have saved the evidence.")],
         questions=["Is it slow in everything or in one program?", "When did you last restart it?"]),
]
BY_KEY = {g["key"]: g for g in GUIDES}
# Signs that an ordinary-looking problem may not be ordinary. The model and the person must look closer
ODD = re.compile(r"\b(clicked|downloaded|installed|hack\w*|virus|malware|stolen|strange|suspicious|weird)\b|by (itself|themselves)|on its own|did(n'?t| not) (start|open|do) (it|that|them)", re.I)
ORDINARY = {"printer", "shared", "locked", "microphone", "camera", "sound", "internet", "slow"}


def find(text):
    """The guide for this problem, or None. Long or technical questions go to the model."""
    if len(text) > 800:
        return None
    text = text.replace("\u2019", "'")
    for g in GUIDES:
        if re.search(g["match"], text, re.I | re.S):
            return None if g["key"] in ORDINARY and ODD.search(text) else g
    return None


def answer(g):
    return {"guide": g["key"], "for_it": [], **{k: g[k] for k in ("opinion", "kind", "urgency", "steps", "stop_when", "causes", "questions")}}
