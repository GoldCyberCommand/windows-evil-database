# The Evil Database

A behaviour-first reference for Windows detection engineering: what the behaviour is, why it is malicious, what to look for, and what normal looks like so the rule can be tuned rather than muted.

**224 behaviours** across 12 ATT&CK tactics - 67 critical, 116 high, 41 medium.

Severity is the weight to give the behaviour on its own, before context:

| Severity | Meaning |
|---|---|
| Critical | Rarely or never benign. Alert directly and investigate. |
| High | Strongly suspicious. Alert with tuning, or escalate when paired with anything else. |
| Medium | Meaningful only in context. Use for scoring and correlation, not standalone alerts. |

## Contents

- [Initial Access](#initial-access) - 14 behaviours
- [Execution](#execution) - 26 behaviours
- [Persistence](#persistence) - 30 behaviours
- [Privilege Escalation](#privilege-escalation) - 16 behaviours
- [Defense Evasion](#defense-evasion) - 32 behaviours
- [Credential Access](#credential-access) - 24 behaviours
- [Discovery](#discovery) - 16 behaviours
- [Lateral Movement](#lateral-movement) - 18 behaviours
- [Collection](#collection) - 10 behaviours
- [Command and Control](#command-and-control) - 14 behaviours
- [Exfiltration](#exfiltration) - 10 behaviours
- [Impact](#impact) - 14 behaviours

## Initial Access

### EVD-IA-001 - Office document spawns a script host or shell

`Critical` | T1566.001 Spearphishing Attachment | Windows

**What makes it malicious.** Word, Excel, PowerPoint and Outlook have no legitimate reason to launch cmd, PowerShell, wscript or mshta. This parent-child pair is the classic macro-enabled phishing document detonating its payload.

**What to look for.** winword.exe / excel.exe / powerpnt.exe / outlook.exe as the parent of cmd.exe, powershell.exe, wscript.exe, cscript.exe, mshta.exe, rundll32.exe, regsvr32.exe or certutil.exe. Check the document path - it is usually in the Outlook temp folder or Downloads.

**What normal looks like.** Office processes spawn only their own helpers - splwow64.exe, WerFault.exe, ai.exe, OfficeClickToRun.exe, and browsers when a user clicks a hyperlink.

**Where to look.** Sysmon 1 / Security 4688 / EDR process telemetry

**Detection logic.** `parent in (winword|excel|powerpnt|outlook|mspub|msaccess).exe AND child in (cmd|powershell|pwsh|wscript|cscript|mshta|rundll32|regsvr32|certutil|bitsadmin|curl).exe`

**False positives.** A small number of legacy line-of-business macros do shell out. Baseline them per-document-hash and per-user rather than suppressing the rule.

### EVD-IA-003 - Explorer spawns a shell shortly after a Run-dialog entry (ClickFix / paste-and-run)

`Critical` | T1204.004 User Execution: Malicious Copy and Paste | Windows

**What makes it malicious.** The ClickFix social-engineering pattern tricks a user into pasting an attacker-supplied command into the Run dialog or a terminal, usually disguised as a CAPTCHA or 'fix your browser' step. Explorer becoming the parent of an encoded PowerShell command is a direct fingerprint.

**What to look for.** explorer.exe as parent of powershell.exe, cmd.exe or mshta.exe, correlated with a new value written under HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU. Command lines commonly contain long base64, curl/iwr to a remote host, or a comment padded with whitespace to hide the payload off-screen.

**What normal looks like.** explorer.exe legitimately launches user applications the person double-clicks - browsers, Office, installers. Encoded or download-bearing command lines are not part of that pattern.

**Where to look.** Sysmon 1 / 4688, Sysmon 13 (registry value set), PowerShell 4104

**Detection logic.** `parent=explorer.exe AND child in (powershell|cmd|mshta|wscript).exe AND cmdline matches (-enc|frombase64|iwr |irm |curl |mshta http)`

**False positives.** Power users and developers do occasionally run commands from the Run dialog. Score on the command-line content, not the lineage alone.

### EVD-IA-005 - Exploitation of a public-facing service - web server process spawns a shell

`Critical` | T1190 Exploit Public-Facing Application | Windows

**What makes it malicious.** w3wp.exe, tomcat, nginx, httpd, php-cgi and java worker processes serve content; they do not run whoami or net user. A shell under them means the application has been exploited or a web shell has been planted.

**What to look for.** w3wp.exe / httpd.exe / nginx.exe / java.exe / php-cgi.exe as parent of cmd.exe, powershell.exe, whoami.exe, net.exe or bash.exe. Correlate with a newly written .aspx/.ashx/.jsp/.php file in the web root.

**What normal looks like.** Web workers spawn only their own runtime helpers and, on IIS, occasionally csc.exe/cvtres.exe for genuine ASP.NET page compilation from the temporary ASP.NET files directory.

**Where to look.** Sysmon 1 / 4688, IIS logs, Sysmon 11 for web-root file writes

**Detection logic.** `parent in (w3wp|httpd|nginx|tomcat|php-cgi|java).exe AND child in (cmd|powershell|pwsh|whoami|net|net1|bash).exe`

**False positives.** Genuine ASP.NET compilation spawns csc.exe from the ASP.NET temp path - exclude that specific chain, not all children.

### EVD-IA-006 - New web shell file written into a web root

`Critical` | T1505.003 Server Software Component: Web Shell | Windows

**What makes it malicious.** A server-side script appearing in a published web directory outside a deployment window is the standard persistence foothold after exploiting an internet-facing application.

**What to look for.** Creation or modification of .aspx, .asmx, .ashx, .jsp, .jspx, .php, .cfm files under inetpub, wwwroot, htdocs, webapps or an Exchange virtual directory - especially by w3wp.exe, a service account, or an unexpected user. Small file size with eval/Request/ProcessStartInfo content.

**What normal looks like.** Web content changes arrive through the deployment pipeline, from a build agent or deployment service account, in bulk, during a change window.

**Where to look.** Sysmon 11, file integrity monitoring, IIS logs

**Detection logic.** `file create/modify under (inetpub|wwwroot|htdocs|webapps|FrontEnd\\HttpProxy) AND extension in (aspx|ashx|asmx|jsp|php|cfm)`

**False positives.** Legitimate deploys. Baseline the deployment identity and the change window; anything outside both is a finding.

### EVD-IA-014 - Inbound exploitation attempt followed by an outbound connection from the same service

`Critical` | T1190 Exploit Public-Facing Application | Windows

**What makes it malicious.** A server that receives an exploit attempt and then reaches outward is no longer just being probed - the payload has run and is calling home or pulling stage two.

**What to look for.** IDS or WAF alert on an internet-facing host, followed within minutes by an outbound connection from the same service process to a rare external address, or by that process spawning a downloader.

**What normal looks like.** Internet-facing services accept inbound connections and talk only to known internal backends, update endpoints and telemetry services.

**Where to look.** IDS/WAF alerts, Sysmon 3, firewall egress logs

**Detection logic.** `inbound exploit alert on host H THEN outbound conn from server process on H to rare destination within 10 min`

**False positives.** Vulnerability scanners generate constant exploit-shaped traffic. Exclude scanner sources before alerting.

### EVD-IA-002 - Mark-of-the-Web absent on a file delivered from the internet

`High` | T1553.005 Mark-of-the-Web Bypass | Windows

**What makes it malicious.** Attackers deliver payloads inside ISO, IMG, VHD, 7z or password-protected archives specifically because the container does not propagate the Zone.Identifier stream to its contents, so Office and SmartScreen do not apply Protected View.

**What to look for.** Executables, scripts or Office documents in Downloads or a user temp path with no Zone.Identifier alternate data stream, and mounting of .iso/.img/.vhd files by a user process rather than a backup or virtualisation product.

**What normal looks like.** Genuine internet downloads carry a Zone.Identifier ADS with ZoneId=3. Users rarely mount raw disk images; those that do are IT staff working with install media.

**Where to look.** Sysmon 15 (FileCreateStreamHash), Sysmon 11, Microsoft-Windows-VHDMP/Operational

**Detection logic.** `file created in user download/temp path AND extension in (exe|dll|js|vbs|lnk|hta|docm|xlsm) AND no Zone.Identifier stream`

**False positives.** Files created locally, extracted by trusted deployment tooling, or synced from an internal file share legitimately have no MotW.

### EVD-IA-004 - Browser process writes an executable then a new process runs it

`High` | T1189 Drive-by Compromise | Windows

**What makes it malicious.** A download that immediately executes without user interaction indicates a drive-by, a malicious browser extension, or a fake-update lure. Legitimate downloads sit on disk until the user opens them.

**What to look for.** chrome.exe / msedge.exe / firefox.exe creating a .exe, .dll, .msi, .js or .hta in Downloads or %TEMP%, followed within seconds to minutes by execution of that exact path.

**What normal looks like.** Browsers write files constantly, but the gap between download and execution is normally minutes to never, and execution is parented by explorer.exe after a user click.

**Where to look.** Sysmon 11 + Sysmon 1 correlation, EDR file and process telemetry

**Detection logic.** `browser writes file X AND process create image=X within 300 seconds`

**False positives.** Software updaters and IT-approved web installers do this legitimately. Allow-list by signer, not by filename.

### EVD-IA-007 - External RDP logon from an unusual source or geography

`High` | T1133 External Remote Services | Windows

**What makes it malicious.** Internet-exposed RDP remains one of the most common ransomware entry points. A successful interactive logon from an address or country the account has never used means credentials are in someone else's hands.

**What to look for.** Security 4624 Logon Type 10 (or Type 3 followed by 4778) where the source IP is external, is new for that account, or resolves to a hosting or VPN provider. Pair with preceding 4625 failures for brute force.

**What normal looks like.** Staff connect from a known corporate range or the VPN pool, from the same handful of countries, during working hours, to the same handful of hosts.

**Where to look.** Security 4624/4625/4778/4779, Terminal-Services RemoteConnectionManager 1149, firewall logs

**Detection logic.** `EventID=4624 AND LogonType=10 AND src_ip not in known ranges`

**False positives.** Genuine remote working, travel and third-party support. Baseline per account; treat first-time country plus off-hours as the escalation trigger.

### EVD-IA-008 - Password spray - many accounts, few attempts each, one source

`High` | T1110.003 Brute Force: Password Spraying | Windows

**What makes it malicious.** Spraying is deliberately shaped to stay under lockout thresholds, so per-account failure counts look innocuous. The signal only appears when you pivot on the source rather than the account.

**What to look for.** One source IP or one workstation name producing 4625 or 4771 failures against many distinct accounts within a short window, typically with the same failure reason (0xC000006A bad password), followed by one success.

**What normal looks like.** Normal failed logons cluster on a single account - someone mistyping a password or a stale service credential - and come from that person's own device.

**Where to look.** Security 4625 / 4771 / 4776, Azure AD or Entra sign-in logs

**Detection logic.** `count(distinct target_user) by src_ip over 30 min > 10 AND status = bad password`

**False positives.** A misconfigured application or expired service account can generate broad failures. Check whether the source is a server running scheduled jobs.

### EVD-IA-009 - Malicious ISO, LNK or OneNote container executed from a temp path

`High` | T1204.002 User Execution: Malicious File | Windows

**What makes it malicious.** Attackers wrap payloads in containers to defeat mail filtering and Mark-of-the-Web. A .lnk that launches PowerShell, or a OneNote attachment spawning a script host, has no legitimate equivalent.

**What to look for.** Execution originating from a mounted volume letter that is not a fixed disk, .lnk files in %TEMP% or Downloads with command-line arguments, and onenote.exe as the parent of a script host.

**What normal looks like.** Users open documents from network shares, SharePoint sync folders and Downloads. Shortcuts on the desktop point at installed applications with no embedded script arguments.

**Where to look.** Sysmon 1 with parent image and cmdline, Sysmon 11, VHDMP/Operational

**Detection logic.** `parent=onenote.exe AND child in (cmd|powershell|wscript|cscript|mshta).exe; OR image path on a removable/mounted volume`

**False positives.** Software vendors still ship ISO install media. Distinguish by what runs from the volume - setup.exe versus a script host.

### EVD-IA-011 - Trusted-relationship abuse - supplier or MSP account acting outside its remit

`High` | T1199 Trusted Relationship | Windows

**What makes it malicious.** Third-party accounts hold standing access and are weakly monitored, making them an efficient path in. Compromise shows up as the supplier account doing things outside the narrow job it exists for.

**What to look for.** A vendor, MSP or support account authenticating to hosts it has never touched, at an unusual hour, or running discovery and credential tooling rather than its normal maintenance actions.

**What normal looks like.** Supplier accounts touch a small, stable set of systems, on a predictable schedule, from a known jump host or supplier VPN range.

**Where to look.** Security 4624/4672, VPN logs, PAM/jump-host session logs

**Detection logic.** `user in supplier_accounts AND (dest_host not in baseline OR process in recon/credential tooling)`

**False positives.** Genuine incident support or a new project can widen a supplier's footprint. Confirm against change records.

### EVD-IA-012 - Valid-account logon at an impossible time or from an impossible location

`High` | T1078 Valid Accounts | Windows

**What makes it malicious.** Stolen credentials are used on the attacker's schedule, not the user's. Geographic or temporal impossibility is one of the few high-confidence signals available without endpoint telemetry.

**What to look for.** Two successful authentications for the same account from locations too far apart for the elapsed time, or a first-ever logon from a hosting provider, Tor exit or residential-proxy address.

**What normal looks like.** A user authenticates from one or two networks, in one timezone, in a repeatable daily pattern.

**Where to look.** Security 4624, Entra ID sign-in logs, VPN concentrator logs

**Detection logic.** `same user AND two sign-ins where distance/elapsed exceeds feasible travel speed`

**False positives.** VPN egress, mobile roaming and cloud-hosted virtual desktops routinely break geolocation. Exclude your own egress ranges first.

### EVD-IA-013 - Malicious OAuth or app consent granted to an unknown application

`High` | T1528 Steal Application Access Token | Windows

**What makes it malicious.** Consent phishing bypasses passwords and MFA entirely - the attacker gets a durable token to mail and files without ever touching a credential.

**What to look for.** Consent granted to an application with no publisher verification, a newly registered app ID, or high-privilege scopes such as Mail.ReadWrite, Files.ReadWrite.All or offline_access, especially granted by a non-admin user.

**What normal looks like.** Application consent is granted by administrators, to a small catalogue of known SaaS products, as part of a documented onboarding.

**Where to look.** Entra ID audit log 'Consent to application', 'Add service principal'

**Detection logic.** `consent event AND app_id not in approved catalogue AND scope contains (Mail.|Files.|offline_access|Directory.)`

**False positives.** Legitimate self-service SaaS adoption. Maintain an approved-app list so the exceptions are small and reviewable.

### EVD-IA-010 - Removable media autorun-style execution

`Medium` | T1091 Replication Through Removable Media | Windows

**What makes it malicious.** Worms and initial-access kits still propagate on USB, relying on a user double-clicking a disguised shortcut or executable on the drive.

**What to look for.** Process execution whose image path sits on a removable drive, especially script hosts, .lnk files, or executables with folder or document icons. Correlate with device-installation events for a newly attached mass-storage device.

**What normal looks like.** Users copy documents off USB media; they rarely execute binaries directly from it, and corporate builds usually block it outright.

**Where to look.** Sysmon 1, Microsoft-Windows-DriverFrameworks-UserMode 2003/2102, Security 6416

**Detection logic.** `image path drive type = removable AND image in (exe|scr|js|vbs|lnk|hta)`

**False positives.** Field engineers and OT environments legitimately run tools from USB. Scope the rule to your corporate estate.

## Execution

### EVD-EXE-002 - PowerShell download cradle

`Critical` | T1059.001 Command and Scripting Interpreter: PowerShell | Windows

**What makes it malicious.** Fetching code from the internet straight into memory and executing it leaves no file for AV to scan. This one-liner is the single most common fileless execution pattern in the wild.

**What to look for.** IEX / Invoke-Expression combined with Invoke-WebRequest, iwr, irm, Net.WebClient, DownloadString, DownloadData or Start-BitsTransfer. Also watch for reflective loads - [Reflection.Assembly]::Load, [System.Convert]::FromBase64String piped into IEX.

**What normal looks like.** Admin scripts reference internal file shares or a signed internal repository, and are executed from a .ps1 file rather than being piped from the network.

**Where to look.** PowerShell 4104 script block logging, Sysmon 1, Sysmon 3

**Detection logic.** `(iex|invoke-expression).*(downloadstring|downloaddata|invoke-webrequest|iwr|irm|net\.webclient)`

**False positives.** Developer bootstrap scripts and package installers use this pattern. Judge by the destination host reputation.

### EVD-EXE-005 - AMSI bypass string in a script block

`Critical` | T1562.001 Impair Defenses: Disable or Modify Tools | Windows

**What makes it malicious.** Patching AmsiScanBuffer or flipping amsiInitFailed disables the scanning interface that lets AV inspect script content at runtime. There is no defensive use for it.

**What to look for.** Script blocks referencing amsiInitFailed, AmsiScanBuffer, AmsiUtils, System.Management.Automation.AmsiUtils, or VirtualProtect calls against amsi.dll.

**What normal looks like.** No legitimate administrative script touches AMSI internals.

**Where to look.** PowerShell 4104 script block logging, EDR memory telemetry

**Detection logic.** `amsiinitfailed|amsiscanbuffer|amsiutils|amsi\.dll.*virtualprotect`

**False positives.** Security researchers and purple-team tooling on lab machines. Everywhere else, treat as confirmed.

### EVD-EXE-008 - mshta.exe executing remote or inline script

`Critical` | T1218.005 System Binary Proxy Execution: Mshta | Windows

**What makes it malicious.** mshta runs HTML applications with full trust and no browser sandbox. Pointing it at a URL or an inline script is a well-worn way to execute attacker code through a Microsoft-signed binary.

**What to look for.** mshta.exe with an http/https argument, a .hta in a temp path, or inline vbscript: / javascript: content. Also mshta spawned by Office, explorer or a script host.

**What normal looks like.** Almost nothing in a modern estate uses HTA. A handful of legacy internal admin tools might, from a fixed internal path.

**Where to look.** Sysmon 1, Sysmon 3, Security 4688

**Detection logic.** `mshta(\.exe)?\s+.*(http|javascript:|vbscript:|\.hta)`

**False positives.** Legacy internal HTA tooling. Enumerate and allow-list by full path.

### EVD-EXE-009 - regsvr32 scriptlet execution (Squiblydoo)

`Critical` | T1218.010 System Binary Proxy Execution: Regsvr32 | Windows

**What makes it malicious.** regsvr32 /i with a scrobj.dll scriptlet executes remote COM script without writing a DLL to disk, bypassing application control that trusts the Microsoft-signed binary.

**What to look for.** regsvr32.exe with /i: pointing at a URL or .sct file, /s /u combinations, or scrobj.dll in the command line. Also regsvr32 registering a DLL from a user-writable path.

**What normal looks like.** regsvr32 is used by installers to register COM DLLs from Program Files or System32, with a local path and no /i: URL.

**Where to look.** Sysmon 1, Sysmon 3, Security 4688

**Detection logic.** `regsvr32.*(/i:.*http|scrobj\.dll|\.sct)`

**False positives.** Legitimate installers register local DLLs. The URL and .sct forms have no benign equivalent.

### EVD-EXE-015 - MSBuild, InstallUtil or other .NET LOLBins compiling inline code

`Critical` | T1127.001 Trusted Developer Utilities Proxy Execution: MSBuild | Windows

**What makes it malicious.** MSBuild will compile and run C# embedded in a project file, giving arbitrary code execution through a Microsoft-signed developer tool that application control usually trusts.

**What to look for.** msbuild.exe running a .csproj/.xml from a temp or user path, installutil.exe with /logfile= /LogToConsole=false /U, or csc.exe/vbc.exe invoked by a non-developer parent such as PowerShell or Office.

**What normal looks like.** MSBuild runs on build agents and developer workstations, against source-controlled project files in a repository path.

**Where to look.** Sysmon 1, Sysmon 7, Security 4688

**Detection logic.** `msbuild.*(\\temp\\|\\appdata\\|\\public\\)|installutil.*(/logfile=|/logtoconsole=false)`

**False positives.** Genuine development. Restrict the rule to hosts that are not developer or build machines.

### EVD-EXE-018 - Process name matches a system binary but the path does not

`Critical` | T1036.005 Masquerading: Match Legitimate Name or Location | Windows

**What makes it malicious.** Naming a payload svchost.exe and running it from %TEMP% defeats analysts skimming a process list. The mismatch between name and expected location has no benign explanation.

**What to look for.** svchost.exe, lsass.exe, csrss.exe, services.exe, winlogon.exe, smss.exe, spoolsv.exe, explorer.exe, taskhostw.exe running from anywhere other than their canonical System32 / Windows path. Also typosquats - scvhost.exe, svch0st.exe, lsasss.exe, rundl132.exe.

**What normal looks like.** Core Windows processes always run from C:\Windows\System32 (explorer.exe from C:\Windows), under SYSTEM or the expected service account, with a fixed parent.

**Where to look.** Sysmon 1, Security 4688

**Detection logic.** `image name in core_process_list AND image path not in expected_dirs`

**False positives.** Practically none. This rule is safe to alert on directly.

### EVD-EXE-019 - Impossible process lineage - core process with the wrong parent

`Critical` | T1036 Masquerading | Windows

**What makes it malicious.** Windows process genealogy is deterministic. services.exe is always started by wininit.exe; lsass.exe never spawns children. Deviations mean injection, hollowing or a fake.

**What to look for.** lsass.exe spawning any child (other than WerFault), services.exe spawning cmd or powershell, svchost.exe with a parent other than services.exe, winlogon.exe spawning a shell, or a core process running as a normal user account.

**What normal looks like.** The genealogy chart is stable: System > smss > csrss/wininit/winlogon > services/lsass > svchost.

**Where to look.** Sysmon 1 with ParentImage, Security 4688

**Detection logic.** `parent/child pair not in expected genealogy table`

**False positives.** WerFault and wermgr appear as children of almost anything during crashes - exclude them explicitly.

### EVD-EXE-021 - Signed binary side-loading an unsigned DLL from its own directory

`Critical` | T1574.002 Hijack Execution Flow: DLL Side-Loading | Windows

**What makes it malicious.** Dropping a legitimate signed executable next to a malicious DLL of the expected name makes the payload inherit the signer's reputation. It is the standard delivery for several major intrusion sets.

**What to look for.** A Microsoft- or vendor-signed EXE running from a non-standard path (temp, AppData, a user folder) loading a DLL from that same directory where the DLL is unsigned or signed by a different entity.

**What normal looks like.** Signed applications run from Program Files and load DLLs from System32 or their own install directory, and both files carry the same publisher.

**Where to look.** Sysmon 7 (image load) with signature status, Sysmon 1

**Detection logic.** `signed exe outside its normal install path AND loads unsigned dll from same directory`

**False positives.** Portable applications and some developer tooling. Judge on path plus signature mismatch together.

### EVD-EXE-001 - Encoded PowerShell command line

`High` | T1059.001 Command and Scripting Interpreter: PowerShell | Windows

**What makes it malicious.** Base64 encoding exists to hide the command from casual inspection and from string-matching controls. Administrators write readable scripts; attackers and frameworks encode.

**What to look for.** -EncodedCommand, -enc, -e followed by a long base64 blob, often with -NoProfile, -WindowStyle Hidden, -ExecutionPolicy Bypass and -NonInteractive. Decode the blob before triaging - the payload usually reveals a download or an injection.

**What normal looks like.** Legitimate administrative PowerShell is plain text, run from a console or a signed script file, usually by an IT account on a management host.

**Where to look.** Sysmon 1, Security 4688 with command line auditing, PowerShell 4104

**Detection logic.** `powershell.*\s-e(nc|ncodedcommand)?\s+[A-Za-z0-9+/=]{40,}`

**False positives.** Some management products (SCCM, RMM tools, Intune) legitimately pass encoded commands. Allow-list by parent process and signer.

### EVD-EXE-004 - PowerShell downgrade to version 2

`High` | T1562.010 Impair Defenses: Downgrade Attack | Windows

**What makes it malicious.** PowerShell v2 predates AMSI, script block logging and module logging. Explicitly requesting it is an attempt to run unobserved.

**What to look for.** powershell.exe -version 2 or -v 2 in a command line, and PowerShell engine start events reporting EngineVersion 2.x on a modern host.

**What normal looks like.** Modern estates run PowerShell 5.1 or 7.x. Nothing legitimate asks for v2 unless a very old line-of-business script demands it, and those are rare and known.

**Where to look.** Sysmon 1, PowerShell 400 (engine lifecycle), Security 4688

**Detection logic.** `powershell.*\s-v(ersion)?\s+2`

**False positives.** A handful of legacy applications. Document them explicitly; the list should be short enough to enumerate.

### EVD-EXE-007 - WMI process creation

`High` | T1047 Windows Management Instrumentation | Windows

**What makes it malicious.** WMI process creation runs code with an unusual parent (WmiPrvSE.exe) and historically weaker logging, which is exactly why offensive tooling favours it.

**What to look for.** wmic process call create, Invoke-WmiMethod / Invoke-CimMethod with Win32_Process, or wmiprvse.exe as the parent of cmd.exe or powershell.exe. The /node: switch indicates the remote variant.

**What normal looks like.** WmiPrvSE.exe legitimately parents inventory and management queries, but rarely an interactive shell. Most estates use WMI for reads, not process creation.

**Where to look.** Sysmon 1, Security 4688, WMI-Activity/Operational 5857/5860/5861

**Detection logic.** `wmic.*process\s+call\s+create|invoke-wmimethod.*win32_process|parent=wmiprvse.exe AND child in (cmd|powershell).exe`

**False positives.** SCCM, monitoring agents and some backup products create processes via WMI. Allow-list those parents.

### EVD-EXE-010 - rundll32 with no arguments, inline script, or a user-path DLL

`High` | T1218.011 System Binary Proxy Execution: Rundll32 | Windows

**What makes it malicious.** rundll32 is a generic DLL launcher, so it is the default host for injected and downloaded code. Argument-free invocation is a hallmark of injection into a spawned rundll32.

**What to look for.** rundll32.exe with an empty command line, with javascript: / mshtml RunHTMLApplication, calling an ordinal (#1, #5) from a DLL in %TEMP%, %APPDATA% or ProgramData, or making outbound network connections.

**What normal looks like.** Genuine rundll32 usage names a System32 DLL and a documented exported function - shell32.dll,Control_RunDLL, printui.dll,PrintUIEntry and similar.

**Where to look.** Sysmon 1, Sysmon 3, Sysmon 7 (image load)

**Detection logic.** `rundll32(\.exe)?\s*$|rundll32.*(javascript:|runhtmlapplication|,#\d+|\\temp\\|\\appdata\\)`

**False positives.** Control-panel applets and printer UI calls are common and benign. Focus on path and ordinal usage.

### EVD-EXE-011 - certutil used as a downloader or decoder

`High` | T1105 Ingress Tool Transfer | Windows

**What makes it malicious.** certutil is a certificate utility. Its URL cache and base64 decode functions are repurposed to fetch and unpack payloads through a signed Microsoft binary.

**What to look for.** certutil with -urlcache -split -f and a URL, or -decode / -decodehex converting a disguised text file into an executable. Outbound connections from certutil.exe are themselves suspicious.

**What normal looks like.** Genuine certutil use manipulates the local certificate store - -store, -addstore, -dump, -repairstore - and does not reach the internet.

**Where to look.** Sysmon 1, Sysmon 3, Security 4688

**Detection logic.** `certutil.*(-urlcache|-decode|-decodehex|-verifyctl|http)`

**False positives.** Some PKI operations use -urlcache against internal CRL endpoints. Judge by destination.

### EVD-EXE-012 - bitsadmin transfer of an executable

`High` | T1197 BITS Jobs | Windows

**What makes it malicious.** BITS downloads survive reboots, run under a service context and blend into Windows Update traffic, which is why attackers use it for staging and persistence.

**What to look for.** bitsadmin /transfer or /create with an external URL and a local destination in a user-writable path, or /SetNotifyCmdLine attaching a command to job completion.

**What normal looks like.** BITS is normally driven by Windows Update, Intune, SCCM and Defender definition updates - via the API, not the command-line tool.

**Where to look.** Sysmon 1, Bits-Client/Operational 3, 59, 60

**Detection logic.** `bitsadmin.*(/transfer|/create|/addfile|/setnotifycmdline)`

**False positives.** A few deployment scripts use bitsadmin. Check the source URL and the invoking account.

### EVD-EXE-013 - curl.exe or wget fetching a payload to a user-writable path

`High` | T1105 Ingress Tool Transfer | Windows

**What makes it malicious.** Native curl.exe ships with Windows and is increasingly the tool of choice for staging because it draws less attention than certutil or bitsadmin.

**What to look for.** curl.exe with -o / -O writing to %TEMP%, %APPDATA%, ProgramData or Public, especially with -k to ignore certificate errors, a raw IP destination, or a non-standard port.

**What normal looks like.** Developers use curl against internal APIs and package registries and generally write to a project directory, not a temp path.

**Where to look.** Sysmon 1, Sysmon 3

**Detection logic.** `curl(\.exe)?\s+.*(-o|-O|--output).*(\\temp\\|\\appdata\\|\\public\\|\\programdata\\)`

**False positives.** Legitimate developer and build activity. Scope by host role - a workstation in Finance running curl is different from a build agent.

### EVD-EXE-014 - MSI installed from a remote URL

`High` | T1218.007 System Binary Proxy Execution: Msiexec | Windows

**What makes it malicious.** msiexec will fetch and execute an installer straight from a URL, giving attackers a signed-binary delivery path that also runs with elevated rights.

**What to look for.** msiexec with /i or /package pointing at http/https, combined with /q or /quiet, or installing an MSI from a temp path.

**What normal looks like.** Software deployment installs MSIs from an internal share or the local SCCM/Intune cache, referenced by UNC or local path.

**Where to look.** Sysmon 1, MsiInstaller 1033/11707, Security 4688

**Detection logic.** `msiexec.*(/i|/package).*(http|https)`

**False positives.** Some vendors publish web-hosted MSIs. Allow-list by domain.

### EVD-EXE-016 - Script host executing from a temporary or user-writable path

`High` | T1059.005 Command and Scripting Interpreter: Visual Basic | Windows

**What makes it malicious.** Payload scripts land in writable directories because that is where a low-privilege process can drop them. Location is one of the cheapest and most durable signals available.

**What to look for.** wscript.exe or cscript.exe running a .vbs, .js, .wsf, .jse or .vbe from %TEMP%, %APPDATA%, ProgramData, Public, Downloads or a Recycle Bin path.

**What normal looks like.** Corporate scripts live in NETLOGON, SYSVOL, a script share or Program Files, and are launched by Group Policy, a scheduled task or a logon script.

**Where to look.** Sysmon 1, Security 4688

**Detection logic.** `(wscript|cscript)(\.exe)?\s+.*(\\temp\\|\\appdata\\|\\programdata\\|\\public\\|\\downloads\\|\$recycle)`

**False positives.** Some installers extract and run VBS from temp. Correlate with a preceding trusted-installer file write.

### EVD-EXE-023 - Container binary abuse - cmstp, odbcconf, forfiles, pcalua, ieexec

`High` | T1218 System Binary Proxy Execution | Windows

**What makes it malicious.** These lesser-known signed binaries all provide an indirect way to launch code, which is precisely their value to an attacker facing application control.

**What to look for.** cmstp.exe /s /ns with an INF file, odbcconf /a {regsvr ...}, forfiles /p /c launching cmd, pcalua -a, ieexec with a URL, or explorer.exe used to break the parent-child chain.

**What normal looks like.** None of these appear in a normal endpoint's daily process list. cmstp is for VPN profile installation and is essentially unused in modern estates.

**Where to look.** Sysmon 1, Security 4688

**Detection logic.** `(cmstp.*\/(s|ns)|odbcconf.*regsvr|forfiles.*\/c\s+.*cmd|pcalua\s+-a|ieexec.*http)`

**False positives.** Very rare. Treat any hit as worth a look.

### EVD-EXE-025 - Interactive shell running under a service or machine account

`High` | T1059 Command and Scripting Interpreter | Windows

**What makes it malicious.** Service accounts run services, not interactive shells. A shell under one usually means an attacker has stolen the token or is executing through a compromised service.

**What to look for.** cmd.exe, powershell.exe or a script host running as a gMSA, a svc_ account, NETWORK SERVICE, or a computer account, particularly with discovery commands following.

**What normal looks like.** Service accounts appear in process telemetry as the owner of their own service binary and its supporting processes only.

**Where to look.** Sysmon 1 with user, Security 4688 with SubjectUserName

**Detection logic.** `user matches service-account naming AND process in (cmd|powershell|pwsh|wscript|cscript).exe`

**False positives.** Some application servers run scripted maintenance under a service account. Baseline them by host and schedule.

### EVD-EXE-003 - PowerShell execution-policy bypass with hidden window

`Medium` | T1059.001 Command and Scripting Interpreter: PowerShell | Windows

**What makes it malicious.** Hiding the window serves the attacker, not the administrator. Combined with a policy bypass it signals code the user is not meant to see.

**What to look for.** -ExecutionPolicy Bypass / -ep bypass together with -WindowStyle Hidden / -w hidden and -NoProfile / -nop. On its own each flag is weak; together they are a recognisable tradecraft cluster.

**What normal looks like.** Scheduled administrative scripts often use -NoProfile and -ExecutionPolicy Bypass, but generally run under SYSTEM or a service account from a known script path and do not need to hide a window.

**Where to look.** Sysmon 1, Security 4688, PowerShell 4103/4104

**Detection logic.** `powershell.*(-w(indowstyle)?\s+hidden).*(-ep|-executionpolicy)\s+bypass`

**False positives.** Software installers and RMM agents. Baseline the parent process.

### EVD-EXE-006 - Obfuscated command line - excessive concatenation, escaping or entropy

`Medium` | T1027 Obfuscated Files or Information | Windows

**What makes it malicious.** Obfuscation is intent. String splitting, caret escaping and format-operator tricks exist to break signature matching, and administrators have no reason to use them.

**What to look for.** Command lines heavy in ^, backticks, +, {0}{1} format operators, char-code arrays, or with unusually high character entropy and length. Also -join, [char], and repeated string reversal.

**What normal looks like.** Administrative commands are short, readable and typed the way the documentation writes them.

**Where to look.** Sysmon 1, Security 4688, PowerShell 4104

**Detection logic.** `cmdline length > 400 AND (count of ^ or ` > 5 OR contains [char] or -join or {0}{1})`

**False positives.** Minified deployment scripts and some installers produce long command lines. Combine with parent-process context.

### EVD-EXE-017 - Executable running from an unusual directory

`Medium` | T1036.005 Masquerading: Match Legitimate Name or Location | Windows

**What makes it malicious.** Legitimate software installs into Program Files or Windows. Binaries executing from writable user paths bypass that norm because the attacker cannot write to protected directories.

**What to look for.** Any .exe whose image path is under %TEMP%, %APPDATA%\Roaming, %LOCALAPPDATA%\Temp, ProgramData, C:\Users\Public, C:\PerfLogs, C:\Intel, C:\Windows\Temp, or a Recycle Bin folder.

**What normal looks like.** Installed applications run from Program Files, Program Files (x86), Windows\System32 and a small set of vendor directories. Some legitimate apps (Teams, Zoom, Chrome updaters, Slack) do live in AppData.

**Where to look.** Sysmon 1, Security 4688

**Detection logic.** `image path matches (\\temp\\|\\appdata\\|\\programdata\\|\\public\\|\\perflogs\\|\$recycle)`

**False positives.** Per-user installed apps and updaters. Build an allow-list of the specific known binaries - it is short and stable.

### EVD-EXE-020 - Scheduled task or service used purely to run a command now

`Medium` | T1053.005 Scheduled Task/Job: Scheduled Task | Windows

**What makes it malicious.** Creating a task, running it immediately and deleting it is a way to execute as SYSTEM or another user without a suspicious parent-child relationship.

**What to look for.** schtasks /create followed within minutes by /run and /delete for the same task name, particularly with /ru SYSTEM or /s <remote host>. Random or system-mimicking task names.

**What normal looks like.** Real scheduled tasks are created once and persist, with meaningful names, under a documented folder, and run on a schedule.

**Where to look.** Security 4698/4699/4702, TaskScheduler/Operational 106/140/141/200

**Detection logic.** `task created AND same task deleted within 15 minutes`

**False positives.** Some installers create transient tasks. Check whether the action points at a script interpreter.

### EVD-EXE-022 - Windows Subsystem for Linux used to run tooling

`Medium` | T1202 Indirect Command Execution | Windows

**What makes it malicious.** WSL provides a Linux userland that most Windows EDR sensors instrument poorly, so it is used to run recon and tunnelling tools out of view.

**What to look for.** wsl.exe with -e / --exec / -u root, bash.exe invocations, or wslhost.exe on a machine with no development remit. Outbound connections attributed to the WSL virtual adapter.

**What normal looks like.** WSL appears on developer machines, launched interactively from a terminal, running build and language tooling.

**Where to look.** Sysmon 1, Sysmon 3, Security 4688

**Detection logic.** `wsl(\.exe)?\s+(-e|--exec|-u\s+root)|bash\.exe\s+-c`

**False positives.** Legitimate developer use. Alert only on hosts where WSL has no business being installed.

### EVD-EXE-024 - Command shell launched by an unusual or automated parent

`Medium` | T1059.003 Command and Scripting Interpreter: Windows Command Shell | Windows

**What makes it malicious.** cmd.exe under a service, a document reader, a browser or a Java process indicates something other than a person at a keyboard is driving execution.

**What to look for.** cmd.exe or powershell.exe parented by acrobat/acrord32, browsers, java, python packaged apps, printer or scanner software, or any service binary that should not need a shell.

**What normal looks like.** cmd.exe is normally parented by explorer.exe (a user opened it), a terminal host, or a known automation agent.

**Where to look.** Sysmon 1, Security 4688

**Detection logic.** `child in (cmd|powershell|pwsh).exe AND parent not in known_shell_parents`

**False positives.** Many legitimate applications shell out for small tasks. Build the allow-list from a week of baseline data.

### EVD-EXE-026 - Python, Node or other interpreter running from a user-writable path on a non-developer host

`Medium` | T1059.006 Command and Scripting Interpreter: Python | Windows

**What makes it malicious.** Attackers increasingly ship packaged interpreters to run cross-platform tooling. On a finance or HR endpoint, a Python interpreter in AppData is not a development environment.

**What to look for.** python.exe, pythonw.exe, node.exe, perl.exe or a packaged interpreter executing from %APPDATA%, %TEMP% or ProgramData on a host with no development role, especially with a script argument in the same directory.

**What normal looks like.** Developers install interpreters into Program Files, a versioned Python directory, or a managed toolchain path, and use them constantly.

**Where to look.** Sysmon 1, Security 4688

**Detection logic.** `interpreter image path in user-writable dir AND host role != developer`

**False positives.** Some commercial software embeds Python. Enumerate those vendors and allow-list their install paths.

## Persistence

### EVD-PER-002 - Winlogon Shell or Userinit value modified

`Critical` | T1547.004 Boot or Logon Autostart Execution: Winlogon Helper DLL | Windows

**What makes it malicious.** Winlogon Shell and Userinit are executed at every interactive logon with the user's full token. Appending a payload here is durable and rarely inspected.

**What to look for.** Changes to HKLM\Software\Microsoft\Windows NT\CurrentVersion\Winlogon values Shell, Userinit, Notify, or Taskman - anything appended after the default explorer.exe or userinit.exe,

**What normal looks like.** Shell should read exactly 'explorer.exe' and Userinit exactly 'C:\Windows\system32\userinit.exe,' on a healthy system.

**Where to look.** Sysmon 13, Security 4657

**Detection logic.** `registry value Winlogon\\(Shell|Userinit|Notify|Taskman) modified AND data != default`

**False positives.** Some VDI and kiosk products legitimately replace the shell. Those are known, documented and few.

### EVD-PER-004 - Hidden scheduled task - security descriptor removed from TaskCache

`Critical` | T1053.005 Scheduled Task/Job: Scheduled Task | Windows

**What makes it malicious.** Deleting the SD value under the TaskCache registry tree makes the task invisible to schtasks and the Task Scheduler UI while it continues to run. This is deliberate concealment.

**What to look for.** A task present under HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree with no SD value, or a task XML file in System32\Tasks with no corresponding visible entry.

**What normal looks like.** Every legitimate task has an SD value. There is no supported way and no reason to remove it.

**Where to look.** Sysmon 12/13 on TaskCache, offline registry review, forensic task-file listing

**Detection logic.** `TaskCache\\Tree\\<task> exists AND SD value absent`

**False positives.** None. Treat as confirmed malicious concealment.

### EVD-PER-005 - New service installed pointing at a script or user-writable binary

`Critical` | T1543.003 Create or Modify System Process: Windows Service | Windows

**What makes it malicious.** A service runs as SYSTEM at boot without a user present. Combined with an ImagePath in a writable directory it is both persistence and privilege escalation.

**What to look for.** System event 7045 or Security 4697 where ImagePath contains cmd /c, powershell, rundll32, an -enc blob, or a path under Temp, AppData, ProgramData or Public. Random 8-character service names are a strong tell.

**What normal looks like.** Legitimate services are installed by vendor installers, are named after their product, and point at a signed binary under Program Files or System32.

**Where to look.** System 7045, Security 4697, Sysmon 13 on Services keys

**Detection logic.** `7045 AND ImagePath matches (powershell|cmd\s+/c|rundll32|-enc|\\temp\\|\\programdata\\|\\appdata\\)`

**False positives.** Software installs and some remote-support tools create services. Baseline your normal install activity.

### EVD-PER-007 - WMI permanent event subscription created

`Critical` | T1546.003 Event Triggered Execution: WMI Event Subscription | Windows

**What makes it malicious.** A filter-consumer-binding trio stores code in the WMI repository rather than on disk, triggers on system events, survives reboots and is missed by most autoruns reviews.

**What to look for.** Sysmon 19/20/21, or creation of __EventFilter, CommandLineEventConsumer, ActiveScriptEventConsumer and __FilterToConsumerBinding instances. Also mofcomp.exe compiling a .mof file.

**What normal looks like.** A handful of management products (SCCM, some monitoring agents) register consumers, and they do it at install time with recognisable names.

**Where to look.** Sysmon 19/20/21, WMI-Activity/Operational 5859/5861

**Detection logic.** `wmi consumer created AND consumer type in (CommandLine|ActiveScript) AND name not in known-good list`

**False positives.** SCCM and monitoring agents. Enumerate existing subscriptions once and alert only on additions.

### EVD-PER-010 - Image File Execution Options debugger set

`Critical` | T1546.012 Event Triggered Execution: Image File Execution Options Injection | Windows

**What makes it malicious.** An IFEO Debugger value causes Windows to launch the attacker's binary instead of the named program - a persistence and privilege-escalation mechanism that also enables accessibility backdoors.

**What to look for.** New Debugger values under HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\<exe>, especially for sethc.exe, utilman.exe, osk.exe, magnify.exe, narrator.exe, taskmgr.exe or a security product's binary.

**What normal looks like.** IFEO exists for debugging and is rarely populated on production systems; the GlobalFlag subkeys that do exist are usually set by a vendor for crash handling.

**Where to look.** Sysmon 12/13, Security 4657

**Detection logic.** `registry set 'Image File Execution Options\\.*\\Debugger'`

**False positives.** Developers debugging a startup crash. Should be rare enough to confirm individually.

### EVD-PER-012 - Accessibility binary replaced or hijacked (sticky keys backdoor)

`Critical` | T1546.008 Event Triggered Execution: Accessibility Features | Windows

**What makes it malicious.** Replacing sethc.exe or utilman.exe gives a SYSTEM shell from the pre-authentication logon screen - a backdoor that survives password resets and works over RDP.

**What to look for.** Modification of sethc.exe, utilman.exe, osk.exe, magnify.exe, narrator.exe or DisplaySwitch.exe in System32, or IFEO Debugger entries for them. Also winlogon.exe spawning cmd.exe.

**What normal looks like.** These binaries are only modified by Windows servicing, with matching Microsoft signatures and file versions.

**Where to look.** Sysmon 11 on System32, Security 4663, Sysmon 12/13, Sysmon 1 lineage

**Detection logic.** `file modify System32\\(sethc|utilman|osk|magnify|narrator)\.exe OR IFEO debugger for those names`

**False positives.** Windows updates change these files legitimately; correlate with the servicing stack.

### EVD-PER-014 - LSA authentication or notification package added

`Critical` | T1547.002 Boot or Logon Autostart Execution: Authentication Package | Windows

**What makes it malicious.** A DLL registered as an LSA package is loaded into lsass.exe at boot, giving persistent code execution inside the process that handles every credential on the machine.

**What to look for.** Changes to Authentication Packages, Notification Packages, Security Packages under HKLM\SYSTEM\CurrentControlSet\Control\Lsa, or lsass.exe loading a DLL from a non-System32 path.

**What normal looks like.** These values contain a short, stable list - msv1_0, scecli, rassfm, kerberos, wdigest, tspkg - written at install time.

**Where to look.** Sysmon 13, Sysmon 7 (lsass image load), Security 4657

**Detection logic.** `registry set Control\\Lsa\\(Authentication Packages|Notification Packages|Security Packages)`

**False positives.** Smart-card and third-party MFA products add packages legitimately, at install time.

### EVD-PER-020 - AdminSDHolder or Group Policy object modified to grant access

`Critical` | T1484.001 Domain or Tenant Policy Modification: Group Policy Modification | Windows

**What makes it malicious.** AdminSDHolder ACL changes propagate to every protected group member hourly, and a GPO edit pushes attacker configuration or payloads to every machine in scope. Both are domain-wide persistence.

**What to look for.** ACL modifications on CN=AdminSDHolder, changes to GPOs linked at the domain or a large OU, new startup/logon scripts or scheduled task preferences inside a GPO, and edits by identities that are not the usual GPO owners.

**What normal looks like.** GPO changes are made by a small set of admins, through a change process, and are usually scoped to a specific OU.

**Where to look.** Security 5136/5137/4662, SYSVOL file changes, GPO version increments

**Detection logic.** `5136 on AdminSDHolder OR SYSVOL change adding Scripts/ScheduledTasks to a GPO`

**False positives.** Legitimate policy work. Alert on the identity and the object, then confirm against change records.

### EVD-PER-021 - Skeleton key or LSASS credential-provider tampering

`Critical` | T1556.001 Modify Authentication Process: Domain Controller Authentication | Windows

**What makes it malicious.** Injecting a master password into LSASS on a domain controller lets an attacker authenticate as any user without changing any password, and leaves no account-level trace.

**What to look for.** mimikatz misc::skeleton usage, unexpected DLL loads into lsass.exe, a domain controller rebooted into safe mode, or lsass process access from an unusual tool.

**What normal looks like.** Nothing writes to lsass memory except Windows itself and, on some estates, an approved EDR agent.

**Where to look.** Sysmon 7/8/10 on lsass, EDR memory alerts, Security 4673

**Detection logic.** `lsass.exe loads unsigned dll OR remote thread created in lsass.exe`

**False positives.** EDR products legitimately interact with lsass. Allow-list your agent explicitly and alert on everything else.

### EVD-PER-030 - Bootkit or UEFI-level tampering indicators

`Critical` | T1542.003 Pre-OS Boot: Bootkit | Windows

**What makes it malicious.** Code that runs before Windows defeats every in-OS control. Bootkit installation is rare but represents the deepest persistence available on a Windows machine.

**What to look for.** Writes to the EFI system partition, bcdedit changes disabling integrity checks (nointegritychecks, testsigning on, disable-dynamic), Secure Boot turned off, or raw writes to \\.\PhysicalDrive0.

**What normal looks like.** The EFI partition changes only during firmware and OS updates. Secure Boot and integrity checks stay on.

**Where to look.** Sysmon 9 (raw access read), Sysmon 1 cmdline, Security 4657, boot configuration audit

**Detection logic.** `bcdedit.*(nointegritychecks|testsigning\s+on|disable-dynamic)|raw write to PhysicalDrive`

**False positives.** Driver development and some legacy hardware. Should be exceptional and documented.

### EVD-PER-001 - Run / RunOnce registry key written with a script or temp-path target

`High` | T1547.001 Boot or Logon Autostart Execution: Registry Run Keys | Windows

**What makes it malicious.** Run keys are the simplest way to regain execution at logon, and remain the most commonly used persistence mechanism because they need no privilege beyond the user's own hive.

**What to look for.** New values under HKCU or HKLM \Software\Microsoft\Windows\CurrentVersion\Run, RunOnce, RunServices, or the Wow6432Node equivalents, where the data points at a script host, an encoded command, or a binary in %TEMP%, %APPDATA%, ProgramData or Public.

**What normal looks like.** Legitimate Run entries name installed applications in Program Files or a vendor AppData directory (OneDrive, Teams, Dropbox, updaters) and are written by an installer during setup.

**Where to look.** Sysmon 12/13/14, Security 4657, autoruns baseline

**Detection logic.** `registry set under \\CurrentVersion\\Run.* AND data matches (powershell|cmd|wscript|cscript|mshta|rundll32|\\temp\\|\\appdata\\|-enc)`

**False positives.** Application installs and updates. Diff against a clean autoruns baseline rather than alerting on every write.

### EVD-PER-003 - Scheduled task created with a script interpreter or temp-path action

`High` | T1053.005 Scheduled Task/Job: Scheduled Task | Windows

**What makes it malicious.** Scheduled tasks survive reboots, can run as SYSTEM, and can be triggered on logon, idle or a schedule - a complete persistence primitive requiring only local admin.

**What to look for.** Security 4698 or TaskScheduler 106 where the action is powershell/cmd/wscript/mshta/rundll32, the binary sits in a user-writable path, the task runs as SYSTEM, or the task name mimics a Microsoft one but sits in the root task folder.

**What normal looks like.** Genuine tasks are created by installers and Group Policy, live in vendor-named subfolders under \Microsoft\ or a vendor folder, point at binaries in Program Files, and are stable over time.

**Where to look.** Security 4698/4702, TaskScheduler/Operational 106/140/200, C:\Windows\System32\Tasks file writes

**Detection logic.** `task action matches (powershell|cmd\s+/c|wscript|cscript|mshta|rundll32|-enc|\\temp\\|\\appdata\\)`

**False positives.** Software deployment creates tasks constantly. Alert on the action content, not the creation event alone.

### EVD-PER-006 - Existing service binary path or failure command modified

`High` | T1543.003 Create or Modify System Process: Windows Service | Windows

**What makes it malicious.** Repointing an existing service is quieter than creating one because it produces no 7045 and the service name already looks legitimate.

**What to look for.** Registry writes to HKLM\SYSTEM\CurrentControlSet\Services\<name>\ImagePath, ServiceDll, or FailureCommand, or sc config / sc failure commands changing a service's binary.

**What normal looks like.** Service configuration changes normally accompany a documented software update and come from an installer or msiexec.

**Where to look.** Sysmon 13, Security 4697/7040, System 7040

**Detection logic.** `sc(\.exe)?\s+(config|failure)\b|registry set Services\\.*\\(ImagePath|ServiceDll|FailureCommand)`

**False positives.** Patching and upgrades. Correlate with change windows and the identity making the change.

### EVD-PER-008 - COM object hijacked via a user-hive CLSID entry

`High` | T1546.015 Event Triggered Execution: Component Object Model Hijacking | Windows

**What makes it malicious.** HKCU CLSID entries take precedence over HKLM, so writing an InprocServer32 value for a commonly loaded CLSID silently redirects a system component to attacker code with no admin rights needed.

**What to look for.** New keys under HKCU\Software\Classes\CLSID\{...}\InprocServer32 or LocalServer32, especially where the same CLSID exists under HKLM, and the DLL sits in a user-writable path.

**What normal looks like.** The user Classes hive normally holds file associations and per-user application registrations, not overrides of system CLSIDs.

**Where to look.** Sysmon 12/13, Sysmon 7 (image load from user path)

**Detection logic.** `registry set HKCU\\Software\\Classes\\CLSID\\.*\\InprocServer32 AND data in user-writable path`

**False positives.** Per-user application installs (some Office add-ins). Compare each CLSID against the HKLM view.

### EVD-PER-011 - SilentProcessExit monitor configured

`High` | T1546.012 Event Triggered Execution: Image File Execution Options Injection | Windows

**What makes it malicious.** SilentProcessExit launches a chosen program when a monitored process exits, giving both persistence and a way to re-launch tooling when a defender kills it.

**What to look for.** Values under HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit\<exe> with MonitorProcess and ReportingMode set, commonly paired with a GlobalFlag of 512 in IFEO.

**What normal looks like.** This key is essentially empty on normal systems.

**Where to look.** Sysmon 12/13

**Detection logic.** `registry set 'SilentProcessExit\\.*\\MonitorProcess'`

**False positives.** Effectively none outside debugging scenarios.

### EVD-PER-013 - AppInit_DLLs or AppCertDLLs populated

`High` | T1546.010 Event Triggered Execution: AppInit DLLs | Windows

**What makes it malicious.** AppInit_DLLs loads a DLL into every user-mode process that links user32.dll - broad, automatic code injection with a single registry write.

**What to look for.** Non-empty AppInit_DLLs under HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows (and the Wow6432Node copy), LoadAppInit_DLLs set to 1, or entries under Session Manager\AppCertDlls.

**What normal looks like.** AppInit_DLLs is empty and LoadAppInit_DLLs is 0 on a modern, Secure Boot enabled system. AppCertDlls is empty.

**Where to look.** Sysmon 13, Security 4657

**Detection logic.** `registry set (AppInit_DLLs|LoadAppInit_DLLs|AppCertDlls) AND data non-empty`

**False positives.** A few legacy accessibility and DRM products. Rare enough to enumerate.

### EVD-PER-015 - Netsh helper DLL registered

`High` | T1546.007 Event Triggered Execution: Netsh Helper DLL | Windows

**What makes it malicious.** A netsh helper DLL loads every time netsh runs, which on most systems is often enough to be a reliable trigger, and it hides in a rarely reviewed key.

**What to look for.** New values under HKLM\SOFTWARE\Microsoft\NetSh, or netsh add helper commands pointing at a DLL outside System32.

**What normal looks like.** The NetSh key holds a fixed set of Microsoft helper DLLs from System32.

**Where to look.** Sysmon 13, Sysmon 1 cmdline

**Detection logic.** `registry set SOFTWARE\\Microsoft\\NetSh|netsh\s+add\s+helper`

**False positives.** A few VPN and networking products register helpers at install.

### EVD-PER-016 - Print monitor or print processor DLL registered

`High` | T1547.010 Boot or Logon Autostart Execution: Port Monitors | Windows

**What makes it malicious.** A port monitor DLL is loaded by spoolsv.exe as SYSTEM at boot, giving privileged persistence through a driver-adjacent path that few defenders inspect.

**What to look for.** New subkeys under HKLM\SYSTEM\CurrentControlSet\Control\Print\Monitors or \Print\Environments\...\Print Processors with a Driver value naming a DLL outside System32, or spoolsv.exe loading a DLL from a writable path.

**What normal looks like.** Monitors contain the standard set (Local Port, Standard TCP/IP Port, USB Monitor, WSD Port) plus genuine printer vendor entries added by driver installs.

**Where to look.** Sysmon 13, Sysmon 7 for spoolsv loads

**Detection logic.** `registry set Control\\Print\\(Monitors|Environments) AND Driver value dll not in System32`

**False positives.** Printer driver installation. Correlate with a driver install event.

### EVD-PER-017 - Local account created or added to a privileged group

`High` | T1136.001 Create Account: Local Account | Windows

**What makes it malicious.** Creating an account is persistence that survives malware removal and password rotation for other users. Adding it to Administrators or Remote Desktop Users makes it useful.

**What to look for.** Security 4720 (account created), 4732 (added to a local group), 4728/4756 (added to a global/universal group), especially for Administrators, Domain Admins, Remote Desktop Users, Backup Operators. Names ending in $ or mimicking service accounts are a tell.

**What normal looks like.** Account creation follows a joiner process, is performed by IT identities on a domain controller or via an IAM tool, and is accompanied by a ticket.

**Where to look.** Security 4720/4722/4724/4728/4732/4756, Directory Service changes

**Detection logic.** `EventID in (4720,4728,4732,4756) AND target group in privileged set AND actor not in IAM identities`

**False positives.** Legitimate onboarding and break-glass accounts. Match against your joiner-mover-leaver records.

### EVD-PER-019 - Kerberos delegation or SPN added to an account

`High` | T1098 Account Manipulation | Windows

**What makes it malicious.** Adding an SPN makes an account Kerberoastable; adding delegation rights turns it into an impersonation primitive. Both are quiet directory changes with large blast radius.

**What to look for.** Directory changes writing servicePrincipalName, msDS-AllowedToActOnBehalfOfOtherIdentity, or setting TRUSTED_FOR_DELEGATION / TRUSTED_TO_AUTH_FOR_DELEGATION in userAccountControl. Security 4738 and 5136.

**What normal looks like.** SPNs are set by service installations and by administrators during documented application onboarding. Delegation is rare, deliberate and reviewed.

**Where to look.** Security 4738, 5136 (directory object modified), 4742 (computer account changed)

**Detection logic.** `5136 AND attribute in (servicePrincipalName, msDS-AllowedToActOnBehalfOfOtherIdentity, userAccountControl delegation bits)`

**False positives.** Application onboarding. These changes should always be traceable to a change record.

### EVD-PER-022 - Malicious Outlook rule, form or Home Page configured

`High` | T1137.005 Office Application Startup: Outlook Rules | Windows

**What makes it malicious.** A client-side rule can run a program or forward mail whenever a trigger message arrives, giving both persistence and covert exfiltration that survives a password reset.

**What to look for.** Rules with a 'start application' or 'run a script' action, a WebView / Home Page URL set on a mailbox folder, or custom Outlook forms. In Exchange, look for New-InboxRule with ForwardTo or DeleteMessage.

**What normal looks like.** Users create rules that file mail into folders, mark as read, or set out-of-office. They do not create rules that launch programs.

**Where to look.** Exchange admin audit log, Unified Audit Log New-InboxRule/Set-InboxRule, Sysmon 13 on Outlook keys

**Detection logic.** `inbox rule with ForwardTo/ForwardAsAttachmentTo external OR rule action = start application`

**False positives.** Genuine forwarding to a personal address happens; it should still be reviewed as a policy matter.

### EVD-PER-023 - Office template, add-in or startup folder payload

`High` | T1137 Office Application Startup | Windows

**What makes it malicious.** Code placed in Normal.dotm, the Office STARTUP folder, or registered as an add-in runs every time the user opens that application, with no macro prompt on subsequent launches.

**What to look for.** Writes to %APPDATA%\Microsoft\Word\STARTUP, \Excel\XLSTART, Normal.dotm, or new entries under HKCU\Software\Microsoft\Office\<ver>\<app>\Addins. Also .wll, .xll and .xlam files appearing in those paths.

**What normal looks like.** Corporate templates are deployed from a share by Group Policy; add-ins are installed by IT and are few in number.

**Where to look.** Sysmon 11, Sysmon 13 on Office Addins keys

**Detection logic.** `file create in (XLSTART|Word\\STARTUP|Normal\.dotm) OR registry set Office\\.*\\Addins`

**False positives.** Legitimate business add-ins. Enumerate the approved set.

### EVD-PER-024 - BITS job created with a long lifetime or notify command

`High` | T1197 BITS Jobs | Windows

**What makes it malicious.** A BITS job can persist for months and re-fetch its payload, and SetNotifyCmdLine turns it into a self-restarting execution trigger owned by a trusted service.

**What to look for.** bitsadmin /SetMinRetryDelay with a large value, /SetNoProgressTimeout extended, /SetNotifyCmdLine attaching cmd or powershell, or jobs visible in bitsadmin /list that no administrator recognises.

**What normal looks like.** Windows Update, Intune and Defender create short-lived BITS jobs that complete and disappear.

**Where to look.** Bits-Client/Operational 3/59/60, Sysmon 1

**Detection logic.** `bitsadmin.*(setnotifycmdline|setminretrydelay|setnoprogresstimeout)`

**False positives.** Rare. Any surviving job with a notify command warrants investigation.

### EVD-PER-026 - SSH authorized_keys written on a Windows host

`High` | T1098.004 Account Manipulation: SSH Authorized Keys | Windows

**What makes it malicious.** OpenSSH ships with Windows Server, and an added public key gives password-free, MFA-free access that survives credential rotation entirely.

**What to look for.** File writes to %USERPROFILE%\.ssh\authorized_keys or C:\ProgramData\ssh\administrators_authorized_keys, and changes to sshd_config enabling key auth.

**What normal looks like.** Key files are placed during controlled onboarding of an automation account, by a configuration-management tool, with a documented key fingerprint.

**Where to look.** Sysmon 11, file integrity monitoring, OpenSSH/Operational

**Detection logic.** `file write matching (\\.ssh\\authorized_keys|administrators_authorized_keys)`

**False positives.** Legitimate automation. Maintain an inventory of approved public keys and diff against it.

### EVD-PER-027 - Remote Desktop enabled or hardened settings weakened

`High` | T1021.001 Remote Services: Remote Desktop Protocol | Windows

**What makes it malicious.** Turning RDP on, or disabling network-level authentication, creates a reliable re-entry path and is a standard step before hands-on-keyboard activity.

**What to look for.** Registry writes setting fDenyTSConnections to 0, UserAuthentication to 0, changing the RDP port, or netsh rules opening 3389. Also adding accounts to Remote Desktop Users.

**What normal looks like.** RDP state is set by build policy or Group Policy and does not change ad hoc on workstations.

**Where to look.** Sysmon 13, Security 4657, Security 4732, netsh command lines

**Detection logic.** `registry set Terminal Server\\fDenyTSConnections = 0 OR UserAuthentication = 0`

**False positives.** IT enabling remote support. Should be traceable to a ticket and performed by an admin identity.

### EVD-PER-028 - Unauthorised remote monitoring and management agent installed

`High` | T1219 Remote Access Software | Windows

**What makes it malicious.** RMM tools give full interactive control, are signed, are allowed by most application control, and are widely abused as a stealthy backdoor because they look like IT tooling.

**What to look for.** Installation or execution of AnyDesk, TeamViewer, ScreenConnect/ConnectWise, Atera, Splashtop, Action1, NetSupport, RemotePC, Syncro or LogMeIn on hosts where that product is not the sanctioned one - especially portable versions run from a temp path.

**What normal looks like.** One sanctioned remote-support product, deployed centrally, present on managed endpoints, with a known process name and install path.

**Where to look.** Sysmon 1, Sysmon 3, service install 7045, software inventory

**Detection logic.** `process or service name in rmm_tool_list AND product != sanctioned tool`

**False positives.** Third parties and suppliers sometimes bring their own tool. That is still worth knowing about.

### EVD-PER-029 - Time provider, LSA extension or Netsh-style DLL loaded from a writable path

`High` | T1547.003 Boot or Logon Autostart Execution: Time Providers | Windows

**What makes it malicious.** Any DLL-registration key that Windows loads at boot into a system process is a persistence slot. Time providers are loaded by the W32Time service running as LOCAL SERVICE.

**What to look for.** New DllName values under HKLM\SYSTEM\CurrentControlSet\Services\W32Time\TimeProviders, or a time provider DLL that is unsigned or lives outside System32.

**What normal looks like.** TimeProviders holds NtpClient, NtpServer and VMICTimeProvider, all pointing at System32 DLLs.

**Where to look.** Sysmon 13, Sysmon 7

**Detection logic.** `registry set W32Time\\TimeProviders\\.*\\DllName AND value not in System32`

**False positives.** Hypervisor integration components. Few and identifiable.

### EVD-PER-009 - Startup folder shortcut or script dropped

`Medium` | T1547.001 Boot or Logon Autostart Execution: Startup Folder | Windows

**What makes it malicious.** The Startup folder needs no privilege and no registry write. It is old, obvious and still widely used because it works.

**What to look for.** File creation in %APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup or the All Users equivalent, particularly .lnk files with script-host targets and arguments, .vbs, .js or .bat files.

**What normal looks like.** Startup entries are typically shortcuts to installed applications the user chose to auto-start, created during installation.

**Where to look.** Sysmon 11, file integrity monitoring

**Detection logic.** `file create under \\Start Menu\\Programs\\Startup AND extension in (lnk|vbs|js|bat|cmd|ps1|exe|hta)`

**False positives.** Users and installers add legitimate startup shortcuts. Inspect the shortcut target.

### EVD-PER-018 - Existing account re-enabled or password reset outside process

`Medium` | T1098 Account Manipulation | Windows

**What makes it malicious.** Reviving a dormant account is quieter than creating one and often escapes joiner-leaver review entirely.

**What to look for.** Security 4722 (enabled), 4724/4723 (password reset), 4738 (account changed) for accounts that have been disabled or unused for months, particularly former staff or service accounts.

**What normal looks like.** Account state changes come from the IAM platform or service desk, in response to a request, during business hours.

**Where to look.** Security 4722/4723/4724/4738, IAM audit logs

**Detection logic.** `EventID=4722 AND target account last-logon older than 90 days`

**False positives.** Genuine returners and seasonal staff. Correlate with HR data if available.

### EVD-PER-025 - Shortcut (.lnk) file modified to launch a script

`Medium` | T1547.009 Boot or Logon Autostart Execution: Shortcut Modification | Windows

**What makes it malicious.** Repointing a shortcut the user clicks daily gives execution at a predictable moment while the original application still launches, so nothing looks broken.

**What to look for.** Modification of .lnk files on the desktop, in the Start Menu, or in the taskbar pinned folder where the target becomes cmd, powershell, or a binary in a user-writable path, often with the original app launched afterwards.

**What normal looks like.** Shortcuts are created by installers and point at the application executable in Program Files with no arguments.

**Where to look.** Sysmon 11, file integrity monitoring on Start Menu/Desktop

**Detection logic.** `lnk file modified AND target in (cmd|powershell|wscript|mshta) or user-writable path`

**False positives.** Users sometimes edit shortcut arguments legitimately. Weigh the target.

## Privilege Escalation

### EVD-PRV-001 - UAC bypass via auto-elevating binary (fodhelper, computerdefaults, sdclt)

`Critical` | T1548.002 Abuse Elevation Control Mechanism: Bypass User Account Control | Windows

**What makes it malicious.** These binaries auto-elevate without a prompt and read their launch target from a user-writable registry key, so a standard user can obtain a high-integrity process silently.

**What to look for.** Registry writes to HKCU\Software\Classes\ms-settings\Shell\Open\command, \Classes\mscfile\shell\open\command, \Classes\exefile\shell\runas\command, or \Classes\Folder\shell\open\command, immediately followed by execution of fodhelper.exe, computerdefaults.exe, sdclt.exe, eventvwr.exe or slui.exe.

**What normal looks like.** These HKCU Classes keys are empty or absent on a normal system, and the binaries are launched by a user opening Settings or Event Viewer, with no preceding registry write.

**Where to look.** Sysmon 12/13, Sysmon 1 with integrity level, Security 4688

**Detection logic.** `registry set HKCU\\Software\\Classes\\(ms-settings|mscfile|exefile|Folder)\\shell\\.*\\command THEN process (fodhelper|computerdefaults|sdclt|eventvwr|slui)\.exe`

**False positives.** Practically none. The registry-write-then-launch sequence is definitive.

### EVD-PRV-003 - Named pipe impersonation to obtain SYSTEM

`Critical` | T1134.001 Access Token Manipulation: Token Impersonation/Theft | Windows

**What makes it malicious.** Creating a pipe, forcing a SYSTEM service to connect, and impersonating the resulting token is the classic getsystem primitive used by Cobalt Strike, Meterpreter and their derivatives.

**What to look for.** Named pipes with random or framework-typical names (msagent_, postex_, status_, \\.\pipe\<8 random chars>), created by a non-service process, immediately followed by a SYSTEM-context action from that process.

**What normal looks like.** Legitimate named pipes have descriptive, stable names owned by known products - lsass, spoolss, browser, atsvc, SQL, Chrome.

**Where to look.** Sysmon 17/18 (pipe created/connected), Security 4672

**Detection logic.** `pipe name matches (msagent_|postex_|status_[0-9a-f]{4,}|\\\\pipe\\\\[a-z0-9]{8}$)`

**False positives.** Some applications generate random pipe names. Combine with the process that created them.

### EVD-PRV-006 - Vulnerable driver loaded (bring your own vulnerable driver)

`Critical` | T1068 Exploitation for Privilege Escalation | Windows

**What makes it malicious.** A signed but vulnerable driver gives kernel read/write, which is used to disable EDR callbacks and terminate protected processes. The driver is legitimately signed, so signature checks pass.

**What to look for.** Kernel driver loads for known-abused drivers - RTCore64.sys, gdrv.sys, dbutil_2_3.sys, DBUtilDrv2.sys, procexp152.sys, iqvw64e.sys, mhyprot2.sys, truesight.sys, viragt64.sys - especially from a temp path or on a host with no matching hardware.

**What normal looks like.** Drivers load from System32\drivers at boot, match installed hardware or software, and the set is stable across a fleet build.

**Where to look.** Sysmon 6 (driver loaded), System 219, Security 4697, Code Integrity 3001-3023

**Detection logic.** `driver load AND (name in known_vulnerable_drivers OR path not in System32\\drivers)`

**False positives.** Genuine hardware utilities (Dell, Intel, Gigabyte) ship some of these. Scope by whether the hardware is actually present.

### EVD-PRV-007 - Print Spooler loading a DLL from a user-writable path

`Critical` | T1068 Exploitation for Privilege Escalation | Windows

**What makes it malicious.** spoolsv.exe runs as SYSTEM and historically accepted attacker-supplied driver DLLs. A load from a writable directory is PrintNightmare-class exploitation.

**What to look for.** spoolsv.exe loading a DLL from %TEMP%, a user profile, ProgramData or a UNC path, or new files in System32\spool\drivers\x64\3\ that are not signed printer drivers.

**What normal looks like.** The spooler loads signed printer drivers from the spool driver store, installed through a driver package.

**Where to look.** Sysmon 7 for spoolsv, Sysmon 11, PrintService/Admin 808, Security 4688

**Detection logic.** `image load by spoolsv.exe AND dll path not in (System32|spool\\drivers)`

**False positives.** Legitimate printer driver installs write to the driver store. Judge on path and signature.

### EVD-PRV-014 - Certificate template abuse - certificate requested for another principal

`Critical` | T1649 Steal or Forge Authentication Certificates | Windows

**What makes it malicious.** AD CS misconfigurations (ESC1-ESC8) let a low-privileged user request a certificate that authenticates as a domain administrator, producing durable credentials immune to password resets.

**What to look for.** Certificate Services events 4886/4887 where the requester and the subject or SAN differ, requests against templates allowing subject-name supply, or tooling names such as Certify, Certipy, ForgeCert appearing in process telemetry.

**What normal looks like.** Certificate enrolment is automatic via autoenrolment, with the subject matching the requesting principal.

**Where to look.** Certificate Services 4886/4887/4888, Security 4768 with certificate logon, Sysmon 1

**Detection logic.** `4886/4887 AND SAN principal != requester; OR process name matches (certify|certipy|forgecert)`

**False positives.** Enrolment agents legitimately request on behalf of others, and are few and known.

### EVD-PRV-015 - Kernel exploit or driver load causing EDR callback removal

`Critical` | T1068 Exploitation for Privilege Escalation | Windows

**What makes it malicious.** Once kernel access is obtained, attackers strip the notification callbacks EDR relies on. The endpoint then looks healthy while reporting nothing.

**What to look for.** Sudden loss of EDR telemetry from a host that remains online, EDR service running but silent, a driver load shortly before the silence, or Code Integrity events for an unsigned or revoked driver.

**What normal looks like.** EDR telemetry is continuous while the host is powered on; gaps align with reboots and patching.

**Where to look.** EDR heartbeat/health telemetry, Sysmon 6, Code Integrity 3023, System 219

**Detection logic.** `EDR heartbeat gap on a host with continued network/auth activity`

**False positives.** Network outages and maintenance. Correlate with other evidence that the host is alive.

### EVD-PRV-002 - Process integrity level jumps from Medium to High or System without a consent prompt

`High` | T1548.002 Abuse Elevation Control Mechanism: Bypass User Account Control | Windows

**What makes it malicious.** Legitimate elevation goes through consent.exe and produces a visible prompt. Elevation without it means the UAC mechanism was subverted.

**What to look for.** A child process at High or System integrity whose parent was Medium, with no consent.exe in the lineage and no 4672 for an admin logon. Also DLL loads into an auto-elevating binary from a user path.

**What normal looks like.** Elevation is preceded by consent.exe and performed by a user who is a local administrator, for an installer or an admin tool.

**Where to look.** Sysmon 1 IntegrityLevel, Security 4688 with token elevation type, Security 4672

**Detection logic.** `child integrity in (High,System) AND parent integrity = Medium AND consent.exe not in lineage`

**False positives.** Some services legitimately spawn elevated children. Baseline the parents.

### EVD-PRV-004 - SeDebugPrivilege or other sensitive privilege enabled by a non-admin tool

`High` | T1134 Access Token Manipulation | Windows

**What makes it malicious.** SeDebugPrivilege allows opening any process, including lsass. Enabling it is a prerequisite for most credential theft and injection.

**What to look for.** Security 4673/4674 showing SeDebugPrivilege, SeTcbPrivilege, SeLoadDriverPrivilege or SeBackupPrivilege used by a process that is not a debugger, backup agent or EDR component.

**What normal looks like.** Debuggers, backup software and EDR agents legitimately hold these privileges; the set of processes doing so is small and stable.

**Where to look.** Security 4673/4674/4703

**Detection logic.** `privilege in (SeDebugPrivilege,SeLoadDriverPrivilege,SeTcbPrivilege) AND process not in allow-list`

**False positives.** Noisy if logged broadly. Enable selectively and allow-list your known tooling.

### EVD-PRV-005 - Parent process ID spoofing

`High` | T1134.004 Access Token Manipulation: Parent PID Spoofing | Windows

**What makes it malicious.** Attackers set a benign parent (explorer.exe) on a malicious child to defeat lineage-based detection. The give-away is a lineage that contradicts other evidence.

**What to look for.** A process whose recorded parent had already exited, whose parent start time is after the child's, or whose claimed parent has no window/session consistent with the child. Also explorer.exe as parent of unusual binaries with no user interaction.

**What normal looks like.** Real parents are alive when the child starts and their session and integrity level are consistent with the child's.

**Where to look.** Sysmon 1 with ParentProcessGuid and timestamps, EDR lineage telemetry

**Detection logic.** `child start_time < parent start_time OR parent process already terminated at child creation`

**False positives.** Timestamp skew in noisy telemetry can create false pairs. Use process GUIDs rather than PIDs.

### EVD-PRV-008 - Unquoted service path or weak service permissions exploited

`High` | T1574.009 Hijack Execution Flow: Path Interception by Unquoted Path | Windows

**What makes it malicious.** An unquoted ImagePath containing spaces lets a file named after the first token execute instead. It costs an attacker only a file write into a directory they already control.

**What to look for.** Creation of an executable whose name matches the truncated first token of an unquoted service path (for example C:\Program.exe), or sc config changing a service binary after a permissions weakness was enumerated.

**What normal looks like.** Services have quoted paths, or paths without spaces, and their binaries change only during upgrades.

**Where to look.** Sysmon 11, Sysmon 13, service configuration audit

**Detection logic.** `file create matching C:\\Program\.exe or a path-token collision with an unquoted service`

**False positives.** Rare in practice; the audit finding is more common than live exploitation.

### EVD-PRV-009 - DLL search-order hijack - DLL written next to a running application

`High` | T1574.001 Hijack Execution Flow: DLL Search Order Hijacking | Windows

**What makes it malicious.** Windows searches the application directory first. Placing a DLL with the right name there gives execution inside a trusted, often elevated, process.

**What to look for.** A DLL created in an application's directory shortly before that application starts, where the DLL is unsigned or signed by a different publisher than the EXE. Common targets include version.dll, dbghelp.dll, wininet.dll, textinputframework.dll, msimg32.dll.

**What normal looks like.** Application DLLs are installed together with the EXE by the vendor installer, share the same signature, and do not change between updates.

**Where to look.** Sysmon 7 with signature, Sysmon 11, file integrity monitoring on Program Files

**Detection logic.** `dll created in app dir AND signer != exe signer AND load follows within minutes`

**False positives.** Application updates replace DLLs legitimately. Correlate with the installer process.

### EVD-PRV-010 - Token theft - process handle opened to a higher-privileged process

`High` | T1134.001 Access Token Manipulation: Token Impersonation/Theft | Windows

**What makes it malicious.** Duplicating a SYSTEM or admin process token gives an attacker that identity without needing a password, and leaves no authentication event.

**What to look for.** ProcessAccess events requesting PROCESS_QUERY_INFORMATION plus PROCESS_DUP_HANDLE against winlogon.exe, lsass.exe or a service running as SYSTEM, from a user-context process.

**What normal looks like.** Only EDR, debuggers and management agents open handles to system processes, and they do so consistently across the fleet.

**Where to look.** Sysmon 10 (ProcessAccess) with GrantedAccess, EDR telemetry

**Detection logic.** `SourceImage not in allow-list AND TargetImage in (winlogon|lsass|services).exe AND GrantedAccess includes dup-handle rights`

**False positives.** Legitimate security and monitoring tooling. Allow-list it precisely, by path and signer.

### EVD-PRV-011 - Service running as SYSTEM spawns an interactive process on the user desktop

`High` | T1543.003 Create or Modify System Process: Windows Service | Windows

**What makes it malicious.** A SYSTEM service creating a visible interactive process is the pattern used to escalate from a service compromise to full desktop control.

**What to look for.** A SYSTEM-context process creating a child in an interactive session (session ID > 0) that is a shell, browser or script host.

**What normal looks like.** Services run in session 0 and interact with users only through their own tray applications, which are separate, signed, and launched at logon.

**Where to look.** Sysmon 1 with LogonId and integrity, Security 4688

**Detection logic.** `parent user = SYSTEM AND child session != 0 AND child in (cmd|powershell|explorer|browser)`

**False positives.** Some installer and support tools do this legitimately during setup.

### EVD-PRV-012 - Scheduled task or service configured to run as SYSTEM by a non-admin path

`High` | T1053.005 Scheduled Task/Job: Scheduled Task | Windows

**What makes it malicious.** Any mechanism that lets a lower-privileged user cause SYSTEM execution is escalation. Tasks pointing at user-writable files are the most common form.

**What to look for.** A task or service whose action path is writable by non-administrators (a user profile, ProgramData subfolder with loose ACLs, or a world-writable directory) while running as SYSTEM or a privileged account.

**What normal looks like.** Privileged tasks reference binaries in System32 or Program Files, which standard users cannot modify.

**Where to look.** Security 4698, System 7045, ACL review of referenced paths

**Detection logic.** `task/service RunAs in (SYSTEM, admin) AND target path ACL grants write to Users/Everyone/Authenticated Users`

**False positives.** Poorly packaged commercial software creates these by accident. Still worth fixing.

### EVD-PRV-013 - AlwaysInstallElevated policy enabled

`High` | T1548.002 Abuse Elevation Control Mechanism: Bypass User Account Control | Windows

**What makes it malicious.** With this policy set in both hives, any user can install an MSI as SYSTEM. It is a single registry value that converts a standard user into a local administrator.

**What to look for.** AlwaysInstallElevated set to 1 under both HKLM and HKCU \Software\Policies\Microsoft\Windows\Installer, and subsequent msiexec /quiet /i of a user-supplied MSI.

**What normal looks like.** The value is absent or 0 on a correctly configured system.

**Where to look.** Sysmon 13, Security 4657, configuration baseline

**Detection logic.** `registry set Policies\\Microsoft\\Windows\\Installer\\AlwaysInstallElevated = 1`

**False positives.** Almost never legitimate. Treat any host with it enabled as a finding regardless of activity.

### EVD-PRV-016 - Local privilege escalation tooling executed

`High` | T1068 Exploitation for Privilege Escalation | Windows

**What makes it malicious.** Off-the-shelf escalation tools have recognisable names and command lines, and their presence indicates hands-on-keyboard post-exploitation regardless of whether they succeed.

**What to look for.** Execution of PrintSpoofer, RoguePotato, JuicyPotato, SweetPotato, GodPotato, PowerUp, SharpUp, WinPEAS, Watson, or SigmaPotato - including renamed copies identified by command-line switches and loaded modules.

**What normal looks like.** None of these appear on a managed endpoint. Legitimate audit work uses them with prior notification.

**Where to look.** Sysmon 1, Security 4688, EDR file reputation

**Detection logic.** `image or cmdline matches (printspoofer|roguepotato|juicypotato|sweetpotato|godpotato|winpeas|powerup|sharpup)`

**False positives.** Authorised penetration tests. Confirm with the testing schedule before escalating.

## Defense Evasion

### EVD-DEF-001 - Security event log cleared

`Critical` | T1070.001 Indicator Removal: Clear Windows Event Logs | Windows

**What makes it malicious.** Clearing the Security log destroys the record of everything that came before it. It has no operational purpose and is one of the highest-fidelity signals available on Windows.

**What to look for.** Security event 1102 (audit log cleared) and System event 104 (a log file was cleared), plus wevtutil cl, Clear-EventLog, or wmic nteventlog cleareventlog in process telemetry.

**What normal looks like.** Event logs roll over by size or retention policy. Administrators do not clear them, and forwarding means the cleared events already exist upstream.

**Where to look.** Security 1102, System 104, Sysmon 1 cmdline

**Detection logic.** `EventID in (1102,104) OR cmdline matches (wevtutil\s+cl|clear-eventlog|cleareventlog)`

**False positives.** Rebuilding or imaging a machine. Should be a small, identifiable set of hosts.

### EVD-DEF-002 - Sysmon or EDR service stopped, removed or reconfigured

`Critical` | T1562.001 Impair Defenses: Disable or Modify Tools | Windows

**What makes it malicious.** Removing telemetry at the source is a prerequisite for the noisy work that follows. The last events before the silence are often the most important in the incident.

**What to look for.** Sysmon 4 (service state change) or 16 (configuration change), service stop/delete for the EDR agent, driver unload, or sc delete / net stop against a security product. Also a sudden telemetry gap from a host that stays online.

**What normal looks like.** Security agents restart during upgrades, producing a short, fleet-wide, scheduled pattern.

**Where to look.** Sysmon 4/16, System 7036/7040/7045, EDR health telemetry

**Detection logic.** `cmdline matches (sc\s+(stop|delete)|net\s+stop|taskkill.*/im).*(sysmon|sense|csfalcon|cylance|carbonblack|windefend|sentinel|sophos|mcafee)`

**False positives.** Legitimate agent upgrades. Correlate with the deployment schedule.

### EVD-DEF-003 - Windows Defender real-time protection disabled

`Critical` | T1562.001 Impair Defenses: Disable or Modify Tools | Windows

**What makes it malicious.** Disabling real-time monitoring is the single most common pre-payload step on Windows endpoints because it is scriptable and needs only local admin.

**What to look for.** Set-MpPreference -DisableRealtimeMonitoring $true, -DisableBehaviorMonitoring, -DisableIOAVProtection, -DisableScriptScanning, registry writes to Policies\Microsoft\Windows Defender\DisableAntiSpyware, or Defender event 5001.

**What normal looks like.** Defender stays enabled and managed by policy; where a third-party AV is present, Defender goes passive automatically at install time.

**Where to look.** Defender/Operational 5001/5007/5010/5012, Sysmon 1, Sysmon 13

**Detection logic.** `set-mppreference.*-disable(realtimemonitoring|behaviormonitoring|ioavprotection|scriptscanning)\s+\$?true`

**False positives.** Legitimate exclusion of a conflicting product, done once at build time.

### EVD-DEF-009 - ETW provider disabled or patched

`Critical` | T1562.006 Impair Defenses: Indicator Blocking | Windows

**What makes it malicious.** ETW is the pipe most EDR products drink from. Patching EtwEventWrite in-process or disabling a provider removes telemetry without stopping any service, so the agent still reports healthy.

**What to look for.** logman stop / delete against an EDR or Microsoft-Windows-Threat-Intelligence session, registry writes disabling an autologger, or memory writes to ntdll!EtwEventWrite detected by EDR.

**What normal looks like.** ETW sessions are created at boot and persist; autologger configuration is static.

**Where to look.** Sysmon 13 on Autologger keys, EDR memory-integrity alerts, Sysmon 1

**Detection logic.** `logman.*(stop|delete).*(autologger|threat-intelligence|eventlog-)|registry set Autologger\\.*\\Start = 0`

**False positives.** Performance troubleshooting occasionally stops a trace session. Rare.

### EVD-DEF-010 - Process injection - remote thread created in another process

`Critical` | T1055 Process Injection | Windows

**What makes it malicious.** Running inside a trusted process inherits its reputation, its network allowances and its persistence. Cross-process thread creation is the plainest form.

**What to look for.** Sysmon 8 (CreateRemoteThread) where the source is not a debugger or EDR component, especially into explorer.exe, svchost.exe, winlogon.exe, a browser, or any process the source has no relationship with.

**What normal looks like.** Legitimate remote thread creation is limited to debuggers, security products and a few injection-based accessibility tools.

**Where to look.** Sysmon 8, Sysmon 10, EDR memory telemetry

**Detection logic.** `CreateRemoteThread AND SourceImage not in allow-list`

**False positives.** EDR and some application-compatibility shims. Allow-list precisely.

### EVD-DEF-011 - Executable memory allocated in a remote process (hollowing / RWX)

`Critical` | T1055.012 Process Injection: Process Hollowing | Windows

**What makes it malicious.** Unbacked executable memory means code is running that corresponds to no file on disk, defeating file-based detection entirely.

**What to look for.** RWX or RX private memory regions in a process with no backing image, a suspended process created then written to and resumed, or a process whose in-memory image differs from its file on disk.

**What normal looks like.** Normal processes execute from image-backed memory. JIT engines (browsers, .NET, Java) are the notable and identifiable exception.

**Where to look.** EDR memory scanning, Sysmon 8/10, Sysmon 25 (process tampering)

**Detection logic.** `process created SUSPENDED by a non-debugger parent THEN WriteProcessMemory THEN ResumeThread`

**False positives.** JIT compilers legitimately allocate RWX. Exclude known runtimes by module.

### EVD-DEF-024 - Safe Mode boot configured with a service registered

`Critical` | T1562.009 Impair Defenses: Safe Mode Boot | Windows

**What makes it malicious.** Most security products do not start in Safe Mode. Booting there with a malicious service registered gives an unprotected environment, and it is a documented ransomware technique.

**What to look for.** bcdedit /set safeboot minimal or network, combined with a service added to the SafeBoot registry key, followed by a forced reboot.

**What normal looks like.** Safe Mode is used for troubleshooting by IT, in person, and is not scripted.

**Where to look.** Sysmon 1, Sysmon 13 on Control\SafeBoot, System 1074 (shutdown)

**Detection logic.** `bcdedit.*\/set.*safeboot|registry set Control\\SafeBoot\\.*`

**False positives.** IT troubleshooting. Should be rare and attributable.

### EVD-DEF-004 - Defender exclusion path or process added

`High` | T1562.001 Impair Defenses: Disable or Modify Tools | Windows

**What makes it malicious.** An exclusion creates a safe harbour where payloads can be staged and executed without scanning, and it is far quieter than turning protection off entirely.

**What to look for.** Add-MpPreference -ExclusionPath / -ExclusionProcess / -ExclusionExtension, or registry writes under Windows Defender\Exclusions. Broad exclusions such as C:\ or an entire user profile are especially telling.

**What normal looks like.** Exclusions are set by policy for known applications (databases, build agents, line-of-business software), are narrow, and are managed centrally.

**Where to look.** Defender/Operational 5007, Sysmon 13, Sysmon 1

**Detection logic.** `add-mppreference\s+-exclusion(path|process|extension)|registry set 'Windows Defender\\Exclusions'`

**False positives.** Genuine performance exclusions. Require them to come from policy, not from an interactive session.

### EVD-DEF-005 - Tamper protection or security policy weakened

`High` | T1562.001 Impair Defenses: Disable or Modify Tools | Windows

**What makes it malicious.** Tamper protection exists to stop exactly the changes above, so disabling it is a preparatory step with no legitimate ad hoc use.

**What to look for.** Registry writes to Defender Features\TamperProtection, Windows Security Center service disabled, SmartScreen set to Off, or attack-surface-reduction rules set to Disabled.

**What normal looks like.** These settings are enforced by Intune or Group Policy and do not change locally.

**Where to look.** Sysmon 13, Defender/Operational, Security 4657

**Detection logic.** `registry set (TamperProtection|SmartScreenEnabled|ASRRules) to disabled values`

**False positives.** Rare and should always trace back to a policy change.

### EVD-DEF-006 - Host firewall disabled or a permissive rule added

`High` | T1562.004 Impair Defenses: Disable or Modify System Firewall | Windows

**What makes it malicious.** Turning the firewall off or opening a port supports inbound lateral movement and C2, and is a routine step in hands-on intrusions.

**What to look for.** netsh advfirewall set allprofiles state off, netsh firewall set opmode disable, New-NetFirewallRule allowing inbound on 3389/445/5985, or firewall policy registry changes.

**What normal looks like.** Firewall configuration is delivered by Group Policy or Intune, in bulk, and does not change from an interactive shell.

**Where to look.** Security 4950/4946/4947/4948, Sysmon 1, Sysmon 13

**Detection logic.** `netsh\s+(advfirewall\s+set\s+\w+\s+state\s+off|firewall\s+set\s+opmode\s+disable)|new-netfirewallrule.*-action\s+allow.*-direction\s+inbound`

**False positives.** IT troubleshooting. Should be brief, ticketed and reversed.

### EVD-DEF-007 - Audit policy modified to reduce logging

`High` | T1562.002 Impair Defenses: Disable Windows Event Logging | Windows

**What makes it malicious.** Turning off subcategory auditing removes evidence prospectively, which is subtler than clearing logs and far less likely to be noticed.

**What to look for.** auditpol /set with /success:disable or /failure:disable, auditpol /clear, Security event 4719 (system audit policy changed), or registry edits to the EventLog channel configuration disabling a channel.

**What normal looks like.** Audit policy is set by Group Policy at build and rarely changes; when it does it is to increase coverage.

**Where to look.** Security 4719/4907, Sysmon 1, Sysmon 13

**Detection logic.** `auditpol.*(\/set.*disable|\/clear|\/remove)|EventID=4719`

**False positives.** Deliberate tuning to reduce noise. Should be documented and rare.

### EVD-DEF-008 - PowerShell script block or module logging disabled

`High` | T1562.002 Impair Defenses: Disable Windows Event Logging | Windows

**What makes it malicious.** Script block logging is the main visibility into PowerShell content. Disabling it blinds the control that catches most PowerShell tradecraft.

**What to look for.** Registry writes to Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging\EnableScriptBlockLogging = 0, ModuleLogging disabled, or Transcription turned off. Also in-session use of Group Policy cache manipulation to fake the setting.

**What normal looks like.** These are enabled by Group Policy across the estate and are stable.

**Where to look.** Sysmon 13, Security 4657, configuration baseline drift

**Detection logic.** `registry set PowerShell\\(ScriptBlockLogging|ModuleLogging|Transcription) to 0`

**False positives.** None in a hardened estate. Treat drift as a finding.

### EVD-DEF-013 - Alternate data stream used to hide a payload

`High` | T1564.004 Hide Artifacts: NTFS File Attributes | Windows

**What makes it malicious.** Content in an ADS does not appear in directory listings or affect the visible file size, and can be executed directly from the stream.

**What to look for.** File creation with a stream name (file.txt:payload.exe), execution referencing a path containing a colon after the extension, or wmic/type/powershell writing to a stream.

**What normal looks like.** The only common streams are Zone.Identifier, SummaryInformation and a few Office ones.

**Where to look.** Sysmon 15 (FileCreateStreamHash), Sysmon 1 cmdline

**Detection logic.** `path contains ':' after a file extension, or stream name not in (Zone.Identifier|SummaryInformation)`

**False positives.** A handful of applications use custom streams. Enumerate the ones seen in your estate.

### EVD-DEF-015 - Payload staged in a Recycle Bin, PerfLogs or similar overlooked directory

`High` | T1564 Hide Artifacts | Windows

**What makes it malicious.** $Recycle.Bin, C:\PerfLogs, C:\Intel and C:\Windows\Temp are writable, unremarkable, and rarely inspected, so they are favoured staging areas.

**What to look for.** Executables or archives created in $Recycle.Bin subfolders, C:\PerfLogs, C:\Intel, C:\Windows\Tasks, or C:\ProgramData root, particularly followed by execution from that path.

**What normal looks like.** The Recycle Bin holds deleted user documents. PerfLogs and Intel are usually empty.

**Where to look.** Sysmon 11, Sysmon 1

**Detection logic.** `file create or process image path matching (\$recycle\.bin|\\perflogs\\|\\intel\\|\\windows\\tasks\\)`

**False positives.** Very few. Any executable in these paths deserves review.

### EVD-DEF-016 - Files or shadow-copy artefacts deleted to remove evidence

`High` | T1070.004 Indicator Removal: File Deletion | Windows

**What makes it malicious.** Attackers delete their tooling after use. Bulk deletion of recently created executables from a staging directory is the visible half of that cleanup.

**What to look for.** sdelete or cipher /w usage, del /f /q against a staging folder, or deletion of files that were created by the same process tree minutes earlier.

**What normal looks like.** Users delete documents. They do not securely wipe free space or bulk-delete executables from temp folders.

**Where to look.** Sysmon 23 (file delete archived), Sysmon 26, Sysmon 1

**Detection logic.** `cmdline matches (sdelete|cipher\s+/w|del\s+/f\s+/q.*\\temp\\)`

**False positives.** Disk-cleanup utilities. Consider who ran it and what was removed.

### EVD-DEF-017 - USN journal or prefetch cleared

`High` | T1070.009 Indicator Removal: Clear Persistence | Windows

**What makes it malicious.** The NTFS change journal and prefetch files are two of the richest sources for reconstructing what ran. Removing them is anti-forensics, not maintenance.

**What to look for.** fsutil usn deletejournal, deletion of files in C:\Windows\Prefetch, or disabling prefetch via the EnablePrefetcher registry value.

**What normal looks like.** Neither the USN journal nor prefetch is managed manually on a healthy system.

**Where to look.** Sysmon 1 cmdline, Sysmon 23/26, Sysmon 13

**Detection logic.** `fsutil.*usn\s+deletejournal|delete of \\Windows\\Prefetch\\.*\.pf`

**False positives.** None in normal operations.

### EVD-DEF-019 - Right-to-left override or unicode trick in a filename

`High` | T1036.002 Masquerading: Right-to-Left Override | Windows

**What makes it malicious.** The RTLO character reverses displayed text so invoice_txt.exe reads as invoice_exe.txt, defeating the user's main visual check.

**What to look for.** Filenames containing U+202E, homoglyph characters, double extensions (.pdf.exe, .doc.scr), or an unusual number of trailing spaces before the extension.

**What normal looks like.** Business filenames are plain ASCII or the local script, with one extension.

**Where to look.** Sysmon 11, Sysmon 1, mail gateway logs

**Detection logic.** `filename contains \u202e or matches \.(pdf|doc|xls|jpg)\s*\.(exe|scr|com|pif|bat)$`

**False positives.** Legitimate right-to-left language filenames exist; combine with the extension check.

### EVD-DEF-020 - Renamed system or offensive tool executed

`High` | T1036.003 Masquerading: Rename System Utilities | Windows

**What makes it malicious.** Renaming psexec.exe or mimikatz.exe defeats name-based blocking while the binary's internal metadata, imports and behaviour stay the same.

**What to look for.** A process whose original filename (from version info) does not match its on-disk name, particularly for psexec, procdump, mimikatz, nltest, netcat, or any Sysinternals tool.

**What normal looks like.** Legitimate tools keep their names. Where an internal wrapper renames something, it is consistent and documented.

**Where to look.** Sysmon 1 (OriginalFileName field), EDR

**Detection logic.** `OriginalFileName != Image basename`

**False positives.** Some deployment packages rename binaries. Enumerate those exceptions.

### EVD-DEF-021 - Execution from a UNC path or WebDAV share

`High` | T1105 Ingress Tool Transfer | Windows

**What makes it malicious.** Running a binary straight off a remote share avoids writing to local disk and often avoids local AV scanning, and WebDAV lets that share live on the internet.

**What to look for.** Process images with a \\server\share or \\ip\share path, especially an external IP, or \\host@SSL@443\ WebDAV syntax. Also svchost WebClient service starting on a host that has never used WebDAV.

**What normal looks like.** Software is run from a local install or from a known internal deployment share.

**Where to look.** Sysmon 1, Sysmon 3, WebClient service start events

**Detection logic.** `image path starts with \\\\ AND host not in known internal file servers`

**False positives.** Legitimate internal share execution. Alert on external or unknown hosts.

### EVD-DEF-025 - Payload or C2 hosted on a legitimate cloud or collaboration service

`High` | T1102 Web Service | Windows

**What makes it malicious.** Traffic to Discord, Telegram, Pastebin, GitHub, OneDrive or a Cloudflare tunnel blends into normal usage and is usually allowed by policy, so it makes an ideal delivery and C2 channel.

**What to look for.** Non-browser processes (powershell, rundll32, a script host, an unsigned binary) connecting to cdn.discordapp.com, api.telegram.org, pastebin.com raw endpoints, raw.githubusercontent.com, or a *.trycloudflare.com host.

**What normal looks like.** These services are reached by browsers and their sanctioned desktop clients, not by script hosts or LOLBins.

**Where to look.** Sysmon 3, proxy logs, DNS logs

**Detection logic.** `destination in cloud_abuse_domains AND process not in (browser|sanctioned client)`

**False positives.** Developers legitimately fetch from GitHub raw. Combine destination with the requesting process.

### EVD-DEF-026 - Domain fronting or SNI mismatch

`High` | T1090.004 Proxy: Domain Fronting | Windows

**What makes it malicious.** Presenting one hostname in SNI and another in the HTTP Host header routes traffic through a trusted CDN to an attacker-controlled backend, defeating domain-based blocking.

**What to look for.** TLS SNI that does not match the HTTP Host header, connections to a CDN IP with an unexpected certificate subject, or a JA3/JA4 fingerprint that does not correspond to any installed browser.

**What normal looks like.** Client TLS fingerprints match the small set of browsers and runtimes actually installed on the estate.

**Where to look.** TLS inspection logs, Zeek/Suricata, proxy logs

**Detection logic.** `SNI != Host header, or JA3 hash not in fleet baseline`

**False positives.** Some legitimate SDKs and CDNs produce unusual fingerprints. Baseline first.

### EVD-DEF-027 - Group Policy or security tooling removed from a host

`High` | T1562.001 Impair Defenses: Disable or Modify Tools | Windows

**What makes it malicious.** Uninstalling the agent is more permanent than stopping it, and vendors' own uninstall utilities are often abused for exactly that.

**What to look for.** msiexec /x against a security product GUID, vendor uninstall tools run with a bypass token, gpupdate disabled, or the host dropping out of the management console while still authenticating.

**What normal looks like.** Agent removal happens through the management console during decommissioning, in bulk, with a record.

**Where to look.** System 7045/11724, MsiInstaller 1034, EDR console enrolment events

**Detection logic.** `msiexec\s+/x.*{security-product-guid}|uninstall of AV/EDR product`

**False positives.** Genuine decommissioning and product migration. Correlate with asset records.

### EVD-DEF-028 - Debug or dump privilege used against a security process

`High` | T1562.001 Impair Defenses: Disable or Modify Tools | Windows

**What makes it malicious.** Attackers open handles to EDR processes to unhook, suspend or terminate them. A protected-process access denial is itself an indicator.

**What to look for.** ProcessAccess events targeting MsMpEng.exe, CSFalconService.exe, SentinelAgent.exe or an equivalent, with terminate or write rights requested, and Access Denied results from protected-process enforcement.

**What normal looks like.** Nothing legitimate opens write handles to an EDR process.

**Where to look.** Sysmon 10, Security 4656/4663, EDR self-protection alerts

**Detection logic.** `TargetImage in security_products AND GrantedAccess includes PROCESS_TERMINATE or VM_WRITE`

**False positives.** Some management tools query agent status; those use read-only access.

### EVD-DEF-029 - Weakening of LSA protection or credential guard

`High` | T1562.001 Impair Defenses: Disable or Modify Tools | Windows

**What makes it malicious.** RunAsPPL and Credential Guard are what stop routine LSASS dumping. Turning them off is preparatory work with a single purpose.

**What to look for.** Registry writes setting HKLM\SYSTEM\CurrentControlSet\Control\Lsa\RunAsPPL to 0, disabling LsaCfgFlags, or removing the Credential Guard configuration, typically followed by a reboot.

**What normal looks like.** These protections are enabled by policy and stay on.

**Where to look.** Sysmon 13, Security 4657, configuration drift monitoring

**Detection logic.** `registry set Control\\Lsa\\(RunAsPPL|LsaCfgFlags) to 0`

**False positives.** Compatibility troubleshooting with a specific legacy product. Should be documented.

### EVD-DEF-030 - WDigest credential caching re-enabled

`High` | T1112 Modify Registry | Windows

**What makes it malicious.** Setting UseLogonCredential to 1 forces Windows to keep plaintext passwords in LSASS memory again, converting a hardened host back into an easy credential-theft target.

**What to look for.** Registry write to HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest\UseLogonCredential = 1, usually shortly before an LSASS dump attempt.

**What normal looks like.** The value is 0 or absent on supported Windows versions, and nothing legitimate sets it.

**Where to look.** Sysmon 13, Security 4657

**Detection logic.** `registry set WDigest\\UseLogonCredential = 1`

**False positives.** None. This is a reliable single-event detection.

### EVD-DEF-032 - Indicator removal from a remote host

`High` | T1070 Indicator Removal | Windows

**What makes it malicious.** Cleaning up on other machines shows an actor working across the estate and consolidating, which changes the scope of the incident.

**What to look for.** wevtutil cl with a /r:<remote host> argument, Clear-EventLog -ComputerName, or remote deletion of files over admin shares shortly after lateral movement to that host.

**What normal looks like.** Remote log management goes through the SIEM collector, not through interactive commands against individual hosts.

**Where to look.** Sysmon 1 cmdline, Security 1102 on the remote host, Security 5145

**Detection logic.** `wevtutil.*\/r:|clear-eventlog.*-computername`

**False positives.** None in a normal estate.

### EVD-DEF-012 - Timestomping - file timestamps altered to blend in

`Medium` | T1070.006 Indicator Removal: Timestomp | Windows

**What makes it malicious.** Backdating a dropped file hides it from timeline analysis, which is how most investigations start.

**What to look for.** Files whose $STANDARD_INFORMATION timestamps predate their $FILE_NAME timestamps, creation times matching a System32 file exactly, or timestamps with zeroed sub-second precision. Also SetFileTime API use flagged by EDR.

**What normal looks like.** Genuine files have consistent MFT attribute timestamps and sub-second precision that varies naturally.

**Where to look.** MFT analysis, Sysmon 2 (file creation time changed), EDR

**Detection logic.** `Sysmon EventID=2 (FileCreateTime changed) by a non-installer process`

**False positives.** Archive extraction and file copy tools legitimately set timestamps. Judge by the process doing it.

### EVD-DEF-014 - Files or directories hidden with system attributes

`Medium` | T1564.001 Hide Artifacts: Hidden Files and Directories | Windows

**What makes it malicious.** Marking a payload hidden and system removes it from a user's view and from many casual searches, for the cost of a single command.

**What to look for.** attrib +h +s applied to files in user-writable paths, directories named with trailing spaces or reserved names, or files placed in a Recycle Bin path.

**What normal looks like.** Installers set these attributes on their own support folders; users do not run attrib.

**Where to look.** Sysmon 1 cmdline, Sysmon 11

**Detection logic.** `attrib(\.exe)?\s+.*\+h.*\+s|attrib.*\+s.*\+h`

**False positives.** Some setup routines use attrib. Look at what is being hidden and where.

### EVD-DEF-018 - Signed binary running with an unexpected or invalid signature

`Medium` | T1036.001 Masquerading: Invalid Code Signature | Windows

**What makes it malicious.** Attackers copy version metadata and icons from Microsoft binaries, or use expired and stolen certificates, to look legitimate to both analysts and controls.

**What to look for.** Executables claiming Microsoft or a well-known vendor in their version information but with an invalid, expired, self-signed or absent Authenticode signature. Also valid signatures from certificates known to be stolen.

**What normal looks like.** Vendor binaries carry valid, current signatures matching their stated publisher.

**Where to look.** Sysmon 1/7 with signature status, EDR reputation

**Detection logic.** `version_info publisher claims a major vendor AND signature status != Valid`

**False positives.** Internal line-of-business tools are often unsigned; they simply should not claim to be Microsoft.

### EVD-DEF-022 - Virtualisation or sandbox evasion checks

`Medium` | T1497 Virtualization/Sandbox Evasion | Windows

**What makes it malicious.** Malware that checks whether it is being analysed before running is confirming intent; benign software does not care about analysis environments.

**What to look for.** Queries for VMware, VirtualBox, QEMU or Xen artefacts, checks of BIOS strings, MAC OUI, CPU core count and RAM size, IsDebuggerPresent calls, or long deliberate sleeps before activity. Also wmic computersystem get model.

**What normal looks like.** Software checks the OS version and available features, not for the presence of an analyst.

**Where to look.** EDR API telemetry, Sysmon 1 cmdline, sandbox reports

**Detection logic.** `cmdline matches (computersystem get model|baseboard get product|win32_bios) from a non-inventory process`

**False positives.** Inventory and licensing software genuinely queries hardware. Judge by the process.

### EVD-DEF-023 - Locale or keyboard-layout check causing early exit

`Medium` | T1614.001 System Location Discovery: System Language Discovery | Windows

**What makes it malicious.** Several ransomware families refuse to run on hosts using certain languages to avoid prosecution at home. The check itself is a strong malware indicator.

**What to look for.** GetKeyboardLayoutList, GetUserDefaultLangID or GetLocaleInfo calls immediately followed by process exit, or reg queries against Control Panel\International from an unexpected process.

**What normal looks like.** Applications read locale to format dates and currency, and then continue running.

**Where to look.** EDR API telemetry, Sysmon 1, Sysmon 13

**Detection logic.** `locale/keyboard query by a process that exits within seconds`

**False positives.** Genuine internationalisation. Requires API-level telemetry to be useful.

### EVD-DEF-031 - Generic suspicious registry modification of a security-relevant value

`Medium` | T1112 Modify Registry | Windows

**What makes it malicious.** Many defensive settings live in the registry, and attackers reach for them one value at a time. Watching the set as a group catches variants that individual rules miss.

**What to look for.** Writes to any value in a curated list - SmartScreen, ASR rules, Windows Update disable, LUA, EnableLUA=0, ConsentPromptBehaviorAdmin=0, DisableTaskMgr, DisableRegistryTools, HideFileExt, ShowSuperHidden.

**What normal looks like.** These values are set once by build policy and enforced by Group Policy afterwards.

**Where to look.** Sysmon 13, Security 4657

**Detection logic.** `registry set value in security_relevant_value_list`

**False positives.** Legitimate policy application writes the same values - filter by the writing process (gpsvc versus a shell).

## Credential Access

### EVD-CRD-001 - LSASS process memory accessed by a non-security tool

`Critical` | T1003.001 OS Credential Dumping: LSASS Memory | Windows

**What makes it malicious.** LSASS holds the credential material for every logged-on session. Any read handle to it from something that is not the OS or an approved agent is credential theft in progress.

**What to look for.** Sysmon 10 with TargetImage lsass.exe and GrantedAccess values such as 0x1010, 0x1410, 0x1438, 0x143a or 0x1fffff, from a source that is not the EDR agent, WerFault or a Windows component.

**What normal looks like.** Only the OS, Windows Error Reporting during a crash, and your endpoint agent open handles to LSASS.

**Where to look.** Sysmon 10, Security 4656/4663 (with SACL), EDR

**Detection logic.** `TargetImage=lsass.exe AND SourceImage not in allow-list AND GrantedAccess in (0x1010,0x1410,0x1438,0x143a,0x1fffff)`

**False positives.** EDR, backup and some monitoring agents. Allow-list by full path and signer, never by filename alone.

### EVD-CRD-002 - LSASS dumped via comsvcs.dll MiniDump

`Critical` | T1003.001 OS Credential Dumping: LSASS Memory | Windows

**What makes it malicious.** Using rundll32 with the built-in comsvcs.dll MiniDump export dumps LSASS with no third-party tool, defeating detections that look for procdump or mimikatz by name.

**What to look for.** rundll32.exe C:\Windows\System32\comsvcs.dll, MiniDump <pid> <outfile> full - and any variant with #24 as the ordinal. Also a .dmp file created in a temp path shortly afterwards.

**What normal looks like.** comsvcs.dll is a COM+ services library and is never invoked this way legitimately.

**Where to look.** Sysmon 1 cmdline, Sysmon 11, Sysmon 10

**Detection logic.** `rundll32.*comsvcs\.dll.*(minidump|#\s*24)`

**False positives.** None. This is a definitive detection.

### EVD-CRD-003 - procdump, Task Manager or a dumper writing an LSASS memory dump

`Critical` | T1003.001 OS Credential Dumping: LSASS Memory | Windows

**What makes it malicious.** A dump file of LSASS can be carried off the host and parsed offline, moving the credential theft out of reach of endpoint monitoring.

**What to look for.** procdump with -ma and lsass, taskmgr creating lsass.DMP, nanodump, or any process creating a large .dmp file whose contents reference lsass. Also MiniDumpWriteDump API calls flagged by EDR.

**What normal looks like.** Crash dumps are produced by WerFault into the Windows error-reporting queue, not into user temp folders by an interactive tool.

**Where to look.** Sysmon 11, Sysmon 1, Sysmon 10

**Detection logic.** `cmdline matches (procdump.*-ma.*lsass|nanodump) OR file create matching lsass.*\.dmp`

**False positives.** Genuine crash troubleshooting by Microsoft support. Rare and coordinated.

### EVD-CRD-004 - SAM, SYSTEM or SECURITY registry hive exported

`Critical` | T1003.002 OS Credential Dumping: Security Account Manager | Windows

**What makes it malicious.** The SAM and SYSTEM hives together yield every local account hash, including the local administrator password used across a fleet.

**What to look for.** reg save or reg export against HKLM\SAM, HKLM\SYSTEM or HKLM\SECURITY, esentutl copying the hives, or shadow-copy access to \Windows\System32\config\SAM.

**What normal looks like.** Hive backup is done by the backup product against a shadow copy, on a schedule, as part of system state backup.

**Where to look.** Sysmon 1 cmdline, Sysmon 11, Security 4663 on config files

**Detection logic.** `reg(\.exe)?\s+(save|export)\s+.*hk(lm|ey_local_machine)\\(sam|system|security)`

**False positives.** System-state backups. Distinguish by the process and the destination path.

### EVD-CRD-005 - NTDS.dit extracted from a domain controller

`Critical` | T1003.003 OS Credential Dumping: NTDS | Windows

**What makes it malicious.** ntds.dit contains every domain credential. Its theft is effectively full domain compromise, and it is a common precursor to domain-wide ransomware.

**What to look for.** ntdsutil with 'ac i ntds' / 'ifm' / 'create full', vssadmin creating a shadow copy on a DC followed by a copy of ntds.dit, or any file access to ntds.dit by a non-lsass process.

**What normal looks like.** AD backup is performed by the enterprise backup agent using VSS writers, on schedule, writing to the backup target.

**Where to look.** Sysmon 1 cmdline, Sysmon 11, Security 4663, VSS events

**Detection logic.** `ntdsutil.*(ac\s+i\s+ntds|ifm|create\s+full)|ntds\.dit accessed by non-lsass process`

**False positives.** Legitimate IFM media creation for a new DC. Should be planned and rare.

### EVD-CRD-006 - DCSync - replication requested by a non-domain-controller principal

`Critical` | T1003.006 OS Credential Dumping: DCSync | Windows

**What makes it malicious.** DCSync asks a domain controller to hand over password hashes using the replication protocol. It needs no code on the DC and leaves no dump file - only the replication request itself.

**What to look for.** Security 4662 with properties including the DS-Replication-Get-Changes (1131f6aa-9c07-11d1-f79f-00c04fc2dcd2) or Get-Changes-All (1131f6ad-...) GUIDs, where the requesting account is not a domain controller computer account or a sanctioned sync service.

**What normal looks like.** Replication happens between domain controllers, and by Entra Connect / MSOL sync accounts, on a regular schedule.

**Where to look.** Security 4662 on domain controllers, directory replication metrics

**Detection logic.** `EventID=4662 AND Properties contains replication GUIDs AND SubjectUserName not in (DC computer accounts, MSOL_*, AAD sync)`

**False positives.** Entra ID Connect and some IAM products legitimately DCSync. Enumerate and allow-list them by name.

### EVD-CRD-009 - Golden or forged Kerberos ticket in use

`Critical` | T1558.001 Steal or Forge Kerberos Tickets: Golden Ticket | Windows

**What makes it malicious.** A ticket forged with the krbtgt hash grants any identity for any duration, and by definition was never issued by a domain controller, so there is no corresponding request event.

**What to look for.** Security 4624 or 4672 for an account with no preceding 4768/4769 on any DC, tickets with anomalous lifetimes (10 years), a mismatched domain component, or a username that does not exist in the directory.

**What normal looks like.** Every ticket-based logon is preceded by a TGT request and a service-ticket request recorded on a domain controller.

**Where to look.** Security 4768/4769/4624/4672 correlation across all DCs

**Detection logic.** `4624 with Kerberos auth AND no matching 4768/4769 within the ticket lifetime window`

**False positives.** Log collection gaps across DCs create false positives. Confirm your DC coverage is complete first.

### EVD-CRD-019 - Mimikatz-style command strings observed

`Critical` | T1003 OS Credential Dumping | Windows

**What makes it malicious.** Even heavily modified builds usually retain the module syntax, so the command strings remain a durable indicator across variants.

**What to look for.** Strings such as sekurlsa::logonpasswords, lsadump::sam, lsadump::dcsync, kerberos::golden, privilege::debug, crypto::capi, misc::skeleton appearing in command lines, script blocks or memory.

**What normal looks like.** None of these strings appear in legitimate administration.

**Where to look.** Sysmon 1, PowerShell 4104, EDR memory scanning

**Detection logic.** `(sekurlsa|lsadump|kerberos::golden|privilege::debug|misc::skeleton)::`

**False positives.** Security testing and detection validation. Confirm against the test schedule.

### EVD-CRD-020 - NTLM relay or coercion tooling activity

`Critical` | T1187 Forced Authentication | Windows

**What makes it malicious.** Coercing a machine to authenticate to an attacker host, then relaying that authentication, grants access without cracking anything - a common route from a foothold to domain compromise.

**What to look for.** SMB or HTTP authentication from a server or domain controller to an unexpected internal host, PetitPotam/PrinterBug RPC calls (EfsRpcOpenFileRaw, RpcRemoteFindFirstPrinterChangeNotification), or responder-style LLMNR/NBT-NS answers from a workstation.

**What normal looks like.** Machine accounts authenticate to domain controllers and file servers they are configured to use, not to arbitrary peers.

**Where to look.** Security 4624 with machine accounts, Zeek/Suricata SMB and RPC logs, LLMNR/NBT-NS traffic

**Detection logic.** `machine account (host$) authenticating to a non-server peer; OR LLMNR/NBT-NS responses from a non-DNS host`

**False positives.** Some clustering and backup products authenticate machine-to-machine. Baseline them.

### EVD-CRD-007 - Kerberoasting - bulk service ticket requests with RC4 encryption

`High` | T1558.003 Steal or Forge Kerberos Tickets: Kerberoasting | Windows

**What makes it malicious.** Service tickets are encrypted with the service account's password hash, so requesting many and cracking them offline yields credentials without touching the target hosts.

**What to look for.** Security 4769 in volume from one account within minutes, with Ticket Encryption Type 0x17 (RC4) on a domain that otherwise issues AES, and for many distinct service names including high-value ones.

**What normal looks like.** Workstations request a handful of service tickets for the services they actually use, with AES encryption, spread through the day.

**Where to look.** Security 4769 on domain controllers

**Detection logic.** `count(distinct ServiceName) by user over 10 min > 10 AND TicketEncryptionType = 0x17`

**False positives.** Vulnerability scanners and legacy applications requesting RC4. Baseline the accounts that legitimately do this.

### EVD-CRD-008 - AS-REP roasting - ticket requested for an account without pre-authentication

`High` | T1558.004 Steal or Forge Kerberos Tickets: AS-REP Roasting | Windows

**What makes it malicious.** Accounts with Kerberos pre-authentication disabled will hand out an encrypted blob to any requester, which can be cracked offline with no failed-logon trail.

**What to look for.** Security 4768 with Pre-Authentication Type 0, especially several such requests from one source, or directory changes setting DONT_REQ_PREAUTH on an account.

**What normal looks like.** Almost no modern account has pre-authentication disabled; those that do are legacy and known.

**Where to look.** Security 4768, Security 4738 for UAC changes

**Detection logic.** `EventID=4768 AND PreAuthType=0`

**False positives.** Legacy accounts and some UNIX Kerberos integrations. Enumerate them - the list should be tiny.

### EVD-CRD-010 - Pass-the-hash - NTLM logon without an interactive credential entry

`High` | T1550.002 Use Alternate Authentication Material: Pass the Hash | Windows

**What makes it malicious.** Reusing a hash authenticates without ever knowing the password, and shows up as network logons that have no matching interactive session.

**What to look for.** Security 4624 Logon Type 3 with NTLM authentication package, Logon Process NtLmSsp, for an administrative account, from a workstation rather than a server, with a null or mismatched source workstation name.

**What normal looks like.** Modern domain traffic is predominantly Kerberos; NTLM is used by legacy applications and IP-address-based connections, from a stable set of hosts.

**Where to look.** Security 4624/4776, NTLM auditing 8004

**Detection logic.** `4624 AND LogonType=3 AND AuthenticationPackage=NTLM AND target is privileged AND source is a workstation`

**False positives.** Legacy applications and non-domain-joined systems use NTLM legitimately. Baseline which pairs are normal.

### EVD-CRD-011 - Overpass-the-hash - Kerberos TGT requested with RC4 from an unusual host

`High` | T1550.003 Use Alternate Authentication Material: Pass the Ticket | Windows

**What makes it malicious.** Converting a stolen NTLM hash into a Kerberos ticket restores full Kerberos access while leaving an RC4 fingerprint that AES-only estates do not otherwise produce.

**What to look for.** Security 4768 with encryption type 0x17 for a user account on a domain configured for AES, especially from a host that account does not normally use.

**What normal looks like.** Domain-joined Windows clients request AES256 (0x12) tickets.

**Where to look.** Security 4768 with TicketEncryptionType

**Detection logic.** `4768 AND TicketEncryptionType=0x17 AND account is a user (not a service)`

**False positives.** Legacy systems and trusts still negotiate RC4. Establish the baseline before alerting.

### EVD-CRD-012 - Credential Manager or Windows Vault enumerated

`High` | T1555.004 Credentials from Password Stores: Windows Credential Manager | Windows

**What makes it malicious.** The credential vault holds saved RDP, share and web credentials in a form that can be replayed. Enumerating it is a fast route to lateral movement material.

**What to look for.** vaultcmd /list, /listcreds, cmdkey /list, rundll32 keymgr.dll,KRShowKeyMgr, or PowerShell reading the CredMan API from a non-interactive context.

**What normal looks like.** Users interact with saved credentials through the Control Panel UI, not through vaultcmd.

**Where to look.** Sysmon 1 cmdline, Security 5379 (credential read)

**Detection logic.** `cmdline matches (vaultcmd\s+/list|cmdkey\s+/list|keymgr.*krshowkeymgr)`

**False positives.** Occasional IT troubleshooting. Uncommon enough to review.

### EVD-CRD-013 - Browser credential store files accessed by a non-browser process

`High` | T1555.003 Credentials from Password Stores: Credentials from Web Browsers | Windows

**What makes it malicious.** Saved browser passwords, cookies and session tokens allow an attacker to bypass both passwords and MFA on cloud services.

**What to look for.** Reads of Chrome/Edge 'Login Data', 'Local State', 'Cookies', 'Web Data', or Firefox logins.json / key4.db by a process other than the browser itself. Also copying the whole browser profile folder.

**What normal looks like.** Only the browser and its own updater touch these files.

**Where to look.** Sysmon 11, Security 4663 with file SACL, EDR file access telemetry

**Detection logic.** `file read of (Login Data|Local State|Cookies|key4\.db|logins\.json) AND process not the owning browser`

**False positives.** Backup agents and browser migration tools. Both are identifiable.

### EVD-CRD-014 - DPAPI master key or blob accessed

`High` | T1555 Credentials from Password Stores | Windows

**What makes it malicious.** DPAPI protects browser passwords, vault entries and RDP credentials. Extracting the master key allows offline decryption of all of them.

**What to look for.** Access to %APPDATA%\Microsoft\Protect\<SID>\ master key files, LsaRetrievePrivateData calls, mimikatz dpapi:: modules, or backup-key requests to a domain controller (LsaRetrievePrivateData for G$BCKUPKEY).

**What normal looks like.** DPAPI is used through the API by applications; the key files are not read directly by user-space tooling.

**Where to look.** Sysmon 11, Sysmon 10, Security 4662 for backup key access

**Detection logic.** `file read under \\Microsoft\\Protect\\S-1-5-21 by a non-system process; OR backup key request from a non-DC`

**False positives.** Credential migration tools. Rare.

### EVD-CRD-015 - Group Policy Preferences password retrieved from SYSVOL

`High` | T1552.006 Unsecured Credentials: Group Policy Preferences | Windows

**What makes it malicious.** GPP files stored an AES-encrypted local administrator password with a published key. Any read of them is a credential-harvesting attempt.

**What to look for.** Reads of Groups.xml, Services.xml, ScheduledTasks.xml, Printers.xml or Drives.xml under SYSVOL Policies, or Get-GPPPassword / gpp-decrypt usage.

**What normal looks like.** SYSVOL policy files are read by gpsvc on every client at policy refresh, not enumerated by an interactive user searching for cpassword.

**Where to look.** Security 5145 (file share access), Sysmon 1, DC file auditing

**Detection logic.** `5145 with SYSVOL policy XML files accessed by a user context; OR cmdline contains cpassword or Get-GPPPassword`

**False positives.** Administrators auditing for GPP passwords. That is a defensive activity worth confirming.

### EVD-CRD-017 - Keylogging or credential-prompt spoofing

`High` | T1056.001 Input Capture: Keylogging | Windows

**What makes it malicious.** Capturing keystrokes or presenting a fake Windows credential prompt harvests passwords that never appear in memory dumps.

**What to look for.** SetWindowsHookEx with WH_KEYBOARD_LL from an untrusted process, GetAsyncKeyState polling, high-frequency small writes to a log file in a temp path, or a PowerShell Get-Credential prompt raised by a non-interactive script.

**What normal looks like.** Legitimate hooks come from input-method editors, accessibility software and a few conferencing tools.

**Where to look.** EDR API telemetry, Sysmon 11, PowerShell 4104

**Detection logic.** `PowerShell script block contains Get-Credential in a non-interactive context; OR keyboard hook set by non-allow-listed process`

**False positives.** Accessibility and IME software. Identify them once.

### EVD-CRD-018 - Kerberos ticket exported from memory

`High` | T1550.003 Use Alternate Authentication Material: Pass the Ticket | Windows

**What makes it malicious.** Exported .kirbi or .ccache tickets let an attacker authenticate as the victim from a different machine for as long as the ticket lives.

**What to look for.** mimikatz sekurlsa::tickets /export, Rubeus dump / asktgt / ptt, klist with unusual arguments, or .kirbi files written to disk.

**What normal looks like.** klist is used interactively by administrators to inspect the local ticket cache and does not export tickets to files.

**Where to look.** Sysmon 1, Sysmon 11, PowerShell 4104

**Detection logic.** `cmdline matches (rubeus|sekurlsa::tickets|asktgt|\.kirbi)`

**False positives.** Authorised testing only.

### EVD-CRD-021 - Cached domain credentials extracted

`High` | T1003.005 OS Credential Dumping: Cached Domain Credentials | Windows

**What makes it malicious.** Cached credentials (mscash) let an attacker crack domain passwords offline from a workstation, without ever touching a domain controller.

**What to look for.** lsadump::cache, reg queries against HKLM\SECURITY\Cache, or tooling reading the SECURITY hive specifically for cached verifiers.

**What normal looks like.** The SECURITY hive is only accessible to SYSTEM and is not read by administrative tooling.

**Where to look.** Sysmon 1, Sysmon 13, Security 4663

**Detection logic.** `cmdline matches lsadump::cache OR access to HKLM\\SECURITY\\Cache`

**False positives.** None in normal operation.

### EVD-CRD-022 - Password spray or brute force against a service account

`High` | T1110 Brute Force | Windows

**What makes it malicious.** Service accounts often have non-expiring, weak passwords and elevated rights, which makes them a favoured target and their lockout a common incident trigger.

**What to look for.** Repeated 4625 or 4771 failures against accounts matching svc_, sql, backup, admin naming, from a single source, or a burst of 4740 lockouts across several privileged accounts.

**What normal looks like.** Service account authentication succeeds consistently from the same hosts; failures usually indicate an expired password and cluster on one account and one source.

**Where to look.** Security 4625/4740/4771/4776

**Detection logic.** `count(4625) by (target_user, src_ip) over 15 min > 10 AND target in privileged/service accounts`

**False positives.** Expired credentials after a rotation cause identical bursts. Check whether a change happened.

### EVD-CRD-023 - Multi-factor authentication fatigue or push bombing

`High` | T1621 Multi-Factor Authentication Request Generation | Windows

**What makes it malicious.** Repeated push prompts eventually get approved by a tired or confused user, defeating MFA without any technical exploit.

**What to look for.** Many MFA challenges for one account in a short window with denials or timeouts, followed by one approval - especially where the sign-ins come from an unfamiliar IP or a hosting provider.

**What normal looks like.** A user receives one prompt per sign-in and approves it promptly, from their usual location.

**Where to look.** Entra ID sign-in logs, MFA provider logs, Security 4776

**Detection logic.** `count(mfa challenges) by user over 10 min > 5 AND final result = success from new IP`

**False positives.** Genuine sync loops from a misconfigured client can spam prompts. Check the client and IP.

### EVD-CRD-016 - Credentials found in files, scripts or configuration searched for

`Medium` | T1552.001 Unsecured Credentials: Credentials In Files | Windows

**What makes it malicious.** Attackers grep the filesystem and shares for password strings because it works more often than it should. The search itself is the observable.

**What to look for.** findstr /si password, Select-String against *.config, *.xml, *.ini, unattend.xml, sysprep.inf, web.config, or bulk reads of .kdbx, .rdg, .ppk and .pem files.

**What normal looks like.** Users open the specific documents they need. Nobody recursively greps C:\ for the word password.

**Where to look.** Sysmon 1 cmdline, Sysmon 11, file access auditing

**Detection logic.** `findstr.*\/s.*(password|passwd|pwd)|select-string.*password.*-path`

**False positives.** Developers searching their own repositories. Scope by path and host role.

### EVD-CRD-024 - Directory enumeration of high-privilege accounts and their attributes

`Medium` | T1087.002 Account Discovery: Domain Account | Windows

**What makes it malicious.** Reading servicePrincipalName, adminCount and userAccountControl across the directory is how an attacker builds the Kerberoasting and delegation target list.

**What to look for.** LDAP queries filtering on servicePrincipalName=*, adminCount=1, or userAccountControl bit patterns, especially from a workstation, and BloodHound / SharpHound collection patterns.

**What normal looks like.** Directory queries come from domain controllers, IAM tooling and management servers, targeting specific objects rather than sweeping attribute filters.

**Where to look.** Directory Services 1644 (expensive LDAP), Security 4662, network LDAP telemetry

**Detection logic.** `LDAP filter contains (servicePrincipalName=*) or (adminCount=1) from a non-management host`

**False positives.** IAM and reporting tools run similar queries. Allow-list them by source host and account.

## Discovery

### EVD-DIS-005 - BloodHound or SharpHound collection

`Critical` | T1087.002 Account Discovery: Domain Account | Windows

**What makes it malicious.** A full graph collection pulls the entire directory and session data in minutes, giving an attacker every attack path to Domain Admin. The traffic pattern is distinctive.

**What to look for.** One host issuing a very large number of LDAP queries plus SMB connections to most machines in the domain within minutes, a .zip or .json collection output written to disk, or process names/arguments matching SharpHound, AzureHound, --CollectionMethod.

**What normal looks like.** No legitimate workstation enumerates every host in the domain. Even IAM tooling queries the directory, not every endpoint's sessions.

**Where to look.** Directory Services 1644, Security 4662, Sysmon 3 fan-out, Sysmon 11

**Detection logic.** `distinct destination hosts by source over 10 min > 50 AND protocol in (LDAP, SMB); OR cmdline contains collectionmethod`

**False positives.** Authorised AD assessments. Confirm against the testing calendar before escalating.

### EVD-DIS-001 - Burst of built-in reconnaissance commands from one process tree

`High` | T1082 System Information Discovery | Windows

**What makes it malicious.** Each command is individually harmless and individually common. Run back to back by one process in under a minute, they are an operator orienting themselves on a new host.

**What to look for.** Three or more of whoami, hostname, systeminfo, ipconfig /all, net user, net group, net localgroup, nltest, arp -a, netstat -ano, tasklist, query user, wmic within a short window from a single parent process.

**What normal looks like.** Users and administrators run these one at a time, in a console they opened, interspersed with pauses and other work.

**Where to look.** Sysmon 1, Security 4688

**Detection logic.** `count(distinct recon_command) by parent_process_guid over 120 seconds >= 3`

**False positives.** IT support scripts and inventory tasks do the same thing. Baseline the parent - a monitoring agent is different from a shell under a document reader.

### EVD-DIS-003 - Domain and trust enumeration

`High` | T1482 Domain Trust Discovery | Windows

**What makes it malicious.** Mapping trusts and domain controllers is how an attacker plans movement between domains and forests, and it precedes most escalation attempts.

**What to look for.** nltest /domain_trusts /all_trusts /dclist, dsquery, Get-ADTrust, Get-DomainTrust, or LDAP queries for trustedDomain objects, from a workstation or a non-administrative account.

**What normal looks like.** Trust enumeration is done by directory administrators from management hosts, infrequently.

**Where to look.** Sysmon 1, Security 4688, Directory Services 1644

**Detection logic.** `cmdline matches (nltest.*(domain_trusts|dclist|dsgetdc)|get-adtrust|get-domaintrust)`

**False positives.** AD health-check tooling. Identify the tool and its host.

### EVD-DIS-004 - Privileged group membership enumerated

`High` | T1069.002 Permission Groups Discovery: Domain Groups | Windows

**What makes it malicious.** Listing Domain Admins is target selection. It rarely happens by accident and almost always precedes an escalation attempt.

**What to look for.** net group "Domain Admins" /domain, net localgroup administrators, Get-ADGroupMember for privileged groups, or Security 4799 (security-enabled local group membership enumerated) in volume.

**What normal looks like.** Group membership is checked through the IAM tool or ADUC by identity administrators.

**Where to look.** Sysmon 1, Security 4688, Security 4798/4799

**Detection logic.** `cmdline matches net\s+(group|localgroup).*(domain admins|enterprise admins|administrators)`

**False positives.** Some inventory and access-review tools enumerate groups on a schedule. Baseline them.

### EVD-DIS-007 - Internal port or host scanning

`High` | T1046 Network Service Discovery | Windows

**What makes it malicious.** Scanning from inside is how an attacker finds the next target. The fan-out pattern is unmistakable even without payload inspection.

**What to look for.** One internal source connecting to many destinations on the same port, or to many ports on one destination, in a short window - especially 445, 3389, 22, 5985, 1433. Also nmap, masscan, or PowerShell Test-NetConnection loops.

**What normal looks like.** Workstations talk to a small set of servers. Scanning fan-out comes from vulnerability scanners and management servers, from known addresses.

**Where to look.** Sysmon 3, firewall and NetFlow logs, IDS

**Detection logic.** `distinct destination IPs by source over 5 min > 25 AND connection failure ratio high`

**False positives.** Authorised vulnerability scanners produce exactly this. Exclude their source addresses first.

### EVD-DIS-011 - Logged-on user and session enumeration on remote hosts

`High` | T1033 System Owner/User Discovery | Windows

**What makes it malicious.** Finding where a domain administrator is logged on tells an attacker which machine to compromise next. Remote session enumeration is the mechanic behind that.

**What to look for.** quser / query user with a /server argument, qwinsta against remote hosts, PsLoggedOn, NetSessionEnum or NetWkstaUserEnum calls fanned out across many hosts.

**What normal looks like.** Helpdesk staff check sessions on the one machine they are supporting.

**Where to look.** Sysmon 1, Security 5145 (srvsvc/wkssvc named pipe access), Sysmon 3

**Detection logic.** `5145 with ShareName=IPC$ and RelativeTargetName in (srvsvc, wkssvc) from one source to many hosts`

**False positives.** Some monitoring products poll sessions. Baseline their accounts.

### EVD-DIS-015 - Virtualisation and backup infrastructure enumerated

`High` | T1518 Software Discovery | Windows

**What makes it malicious.** Ransomware operators specifically look for hypervisors and backup servers, because destroying backups and encrypting datastores maximises leverage.

**What to look for.** Searches for Veeam, Commvault, Rubrik, Nakivo, vCenter, ESXi, Hyper-V hosts by service name, DNS name, or open port; queries against backup catalogues; or credential access targeting backup service accounts.

**What normal looks like.** Backup infrastructure is managed by its own administrators from their own consoles.

**Where to look.** Sysmon 1, Sysmon 3, DNS logs, backup application logs

**Detection logic.** `discovery commands or connections referencing (veeam|commvault|rubrik|vcenter|esxi|nakivo) from a non-backup-admin host`

**False positives.** Backup administration. Restrict the rule to unexpected source hosts.

### EVD-DIS-002 - whoami executed on a server or by a service account

`Medium` | T1033 System Owner/User Discovery | Windows

**What makes it malicious.** whoami is the first thing a human types after gaining access. Its appearance on a server, or under a service account, means someone is checking what they have.

**What to look for.** whoami.exe, especially with /all, /groups or /priv, run under a service account, on a domain controller, or as a child of a web server or database process.

**What normal looks like.** Administrators occasionally run whoami interactively on their own workstation or a jump host.

**Where to look.** Sysmon 1, Security 4688

**Detection logic.** `process=whoami.exe AND (host role = server OR user in service accounts OR parent in server processes)`

**False positives.** Login scripts and some deployment tooling call whoami. Allow-list by parent.

### EVD-DIS-006 - Network share enumeration

`Medium` | T1135 Network Share Discovery | Windows

**What makes it malicious.** Finding shares is how attackers locate the data worth stealing and the write locations for spreading payloads.

**What to look for.** net view /all /domain, net share, Get-SmbShare against remote hosts, or one host connecting to IPC$ on many machines in sequence.

**What normal looks like.** Users map the shares they need. Bulk enumeration is a scanning behaviour.

**Where to look.** Sysmon 1, Security 5140/5145, Sysmon 3

**Detection logic.** `cmdline matches net\s+view.*(\/all|\/domain)|distinct IPC\$ connections by source > 20 in 10 min`

**False positives.** Backup and DLP scanners enumerate shares by design. Allow-list their accounts.

### EVD-DIS-008 - Remote system discovery via ping sweep or DNS enumeration

`Medium` | T1018 Remote System Discovery | Windows

**What makes it malicious.** Sweeping the subnet builds the target list. It is cheap, quiet and precedes lateral movement.

**What to look for.** Sequential ICMP or DNS resolution across a subnet from one host, for /c loops calling ping, nslookup or Resolve-DnsName against a range, or dsquery computer.

**What normal looks like.** Hosts resolve the names they need. Sequential sweeps come from monitoring systems with known addresses.

**Where to look.** Sysmon 22 (DNS query), Sysmon 3, NetFlow

**Detection logic.** `distinct DNS queries or ICMP destinations in a contiguous range from one host over 5 min > 30`

**False positives.** Network monitoring and asset discovery tools. Exclude by source.

### EVD-DIS-009 - Process and security-software discovery

`Medium` | T1518.001 Software Discovery: Security Software Discovery | Windows

**What makes it malicious.** Checking which security products are installed lets an attacker choose their evasion. It is a distinct, deliberate step.

**What to look for.** tasklist /svc, Get-Process, wmic /namespace:\\root\SecurityCenter2 path AntiVirusProduct get, sc query against AV service names, or reg queries against security-product keys.

**What normal looks like.** Software inventory is collected by the management agent, centrally, on a schedule.

**Where to look.** Sysmon 1, Security 4688

**Detection logic.** `cmdline matches (securitycenter2|antivirusproduct|sc\s+query.*(defend|falcon|sentinel|cylance))`

**False positives.** Endpoint management tooling checks AV state legitimately.

### EVD-DIS-010 - System information and hardware enumeration

`Medium` | T1082 System Information Discovery | Windows

**What makes it malicious.** Fingerprinting the host informs both exploit selection and sandbox evasion, and is a routine early step for ransomware operators sizing up an estate.

**What to look for.** systeminfo, wmic computersystem / bios / diskdrive get, Get-ComputerInfo, or fsutil fsinfo drives, run outside an inventory context.

**What normal looks like.** Inventory agents collect this on a schedule, under their own service account.

**Where to look.** Sysmon 1, Security 4688

**Detection logic.** `process in (systeminfo.exe, wmic.exe) AND parent not in inventory agents`

**False positives.** Legitimate inventory. Distinguish by parent and account.

### EVD-DIS-012 - Cloud and identity enumeration from an endpoint

`Medium` | T1087.004 Account Discovery: Cloud Account | Windows

**What makes it malicious.** Hybrid estates mean an endpoint foothold can be pivoted into the tenant. Enumeration tooling run locally is the bridge.

**What to look for.** AzureHound, ROADrecon, Get-MgUser / Get-AzureADUser in bulk, az ad commands, or dsregcmd /status followed by token requests, from a normal user endpoint.

**What normal looks like.** Cloud administration happens from admin workstations by identity administrators using the portal or scoped scripts.

**Where to look.** Sysmon 1, PowerShell 4104, Entra ID audit logs

**Detection logic.** `cmdline matches (azurehound|roadrecon|get-azuread|get-mguser).*-all|az\s+ad\s+(user|group)\s+list`

**False positives.** Legitimate administration from admin hosts. Scope by host role.

### EVD-DIS-013 - File and directory discovery with recursive search for documents

`Medium` | T1083 File and Directory Discovery | Windows

**What makes it malicious.** Before exfiltration, attackers inventory what is worth taking. A recursive sweep for document types across shares is the collection precursor.

**What to look for.** dir /s across a share root, Get-ChildItem -Recurse filtering on doc/xls/pdf/pst/kdbx, tree /f, or a process opening a very large number of documents in sequence.

**What normal looks like.** Users browse to the folder they need. Search indexing is performed by SearchIndexer.exe locally.

**Where to look.** Sysmon 1, Security 5145, file server access auditing

**Detection logic.** `cmdline matches (dir\s+/s|get-childitem.*-recurse.*-include.*(doc|xls|pdf|pst))`

**False positives.** Migration and DLP scanning tools. Allow-list their identities.

### EVD-DIS-014 - Password policy and account lockout policy queried

`Medium` | T1201 Password Policy Discovery | Windows

**What makes it malicious.** Reading the lockout threshold lets an attacker tune a spray to stay underneath it. The query is a small but telling preparatory step.

**What to look for.** net accounts /domain, Get-ADDefaultDomainPasswordPolicy, or LDAP reads of lockoutThreshold and minPwdLength from a non-administrative context.

**What normal looks like.** Password policy is reviewed by identity administrators through the management console.

**Where to look.** Sysmon 1, Security 4688, Security 4662

**Detection logic.** `cmdline matches net\s+accounts.*\/domain|get-addefaultdomainpasswordpolicy`

**False positives.** Compliance tooling reads policy on a schedule.

### EVD-DIS-016 - Query of installed patches and vulnerable software

`Medium` | T1518 Software Discovery | Windows

**What makes it malicious.** Enumerating hotfixes tells an attacker which local privilege escalation will work. Watson and similar tools automate exactly this.

**What to look for.** wmic qfe get, Get-HotFix, systeminfo parsed for KB numbers, or tools named Watson, Sherlock, PowerUp performing the same check.

**What normal looks like.** Patch state is reported by the patch management agent, not queried interactively.

**Where to look.** Sysmon 1, Security 4688

**Detection logic.** `cmdline matches (wmic\s+qfe|get-hotfix)|image matches (watson|sherlock)`

**False positives.** Patch compliance scripts. Identify the agent that runs them.

## Lateral Movement

### EVD-LAT-001 - PsExec-style remote service execution

`Critical` | T1570 Lateral Tool Transfer | Windows

**What makes it malicious.** Writing a binary to ADMIN$ and starting it as a service is the archetypal lateral movement pattern, and it is still used by both commodity and targeted intrusions.

**What to look for.** Security 5145 access to ADMIN$ or IPC$, a file written to \\host\ADMIN$, then System 7045 for a new service - often named PSEXESVC or a random eight-character string - and a SYSTEM process on the target.

**What normal looks like.** Software deployment reaches endpoints through SCCM/Intune agents, not through interactive admin-share writes from a workstation.

**Where to look.** Security 5140/5145, System 7045, Security 4624 Type 3, Sysmon 1/11

**Detection logic.** `5145 ShareName=ADMIN$ THEN 7045 within 5 minutes on the same host`

**False positives.** Legitimate administrative use of PsExec by IT. Baseline which admin hosts do this and to where.

### EVD-LAT-002 - Impacket exec-tool output redirection pattern

`Critical` | T1021.002 Remote Services: SMB/Windows Admin Shares | Windows

**What makes it malicious.** Impacket's wmiexec, smbexec and atexec all redirect command output to a file on an admin share with a distinctive naming convention, which survives obfuscation of the rest of the tooling.

**What to look for.** Command lines of the form cmd.exe /Q /c <command> 1> \\127.0.0.1\ADMIN$\__<epoch> 2>&1, or output files named __<timestamp> on ADMIN$ or C$.

**What normal looks like.** Nothing in normal administration redirects command output to an admin share on the loopback address.

**Where to look.** Sysmon 1 cmdline, Security 5145, Sysmon 11

**Detection logic.** `cmd.*\/q\s+\/c.*1>\s*\\\\.*\\(admin|c)\$\\__`

**False positives.** None. This is a high-confidence signature.

### EVD-LAT-007 - Admin share file write followed by remote execution

`Critical` | T1021.002 Remote Services: SMB/Windows Admin Shares | Windows

**What makes it malicious.** Copying a payload to C$ or ADMIN$ and running it is the plainest form of lateral movement and appears in nearly every hands-on-keyboard intrusion.

**What to look for.** Security 5145 with ShareName C$ or ADMIN$ and a write access mask, a new executable appearing in C:\Windows or C:\Users\Public on the target, then execution of that file within minutes.

**What normal looks like.** Admin shares are used by backup, patching and management agents from known servers, and by IT for occasional file placement.

**Where to look.** Security 5140/5145, Sysmon 11 on target, Sysmon 1

**Detection logic.** `5145 ShareName in (C$, ADMIN$) with write access THEN process create of that file within 10 min`

**False positives.** Legitimate IT file placement. Baseline the source hosts and accounts.

### EVD-LAT-009 - RDP session hijack via tscon

`Critical` | T1563.002 Remote Service Session Hijacking: RDP Hijacking | Windows

**What makes it malicious.** tscon run as SYSTEM attaches to another user's disconnected session without any credential, giving direct access to that user's desktop and tokens.

**What to look for.** tscon.exe with a session ID and /dest argument, particularly executed by a SYSTEM-context process or via a service created for the purpose. Also query user immediately beforehand.

**What normal looks like.** tscon is essentially unused in modern administration; reconnecting is done by the user through the RDP client.

**Where to look.** Sysmon 1, Security 4688, TerminalServices-LocalSessionManager 21/24/25

**Detection logic.** `tscon(\.exe)?\s+\d+\s+.*\/dest:`

**False positives.** None in practice.

### EVD-LAT-014 - Service created on a remote host

`Critical` | T1543.003 Create or Modify System Process: Windows Service | Windows

**What makes it malicious.** Remote service creation gives SYSTEM execution on the target and is the mechanism behind most remote-exec tooling, including ransomware deployment scripts.

**What to look for.** sc.exe \\host create / config, New-Service -ComputerName, or System 7045 on a target immediately following a Type 3 logon from another workstation.

**What normal looks like.** Services are installed by the software deployment platform, or locally by installers.

**Where to look.** Sysmon 1, System 7045 on target, Security 4697, Security 5145 (svcctl)

**Detection logic.** `sc(\.exe)?\s+\\\\\S+\s+(create|config)|7045 preceded by a network logon from a workstation`

**False positives.** Administrative deployment. Baseline by source host.

### EVD-LAT-015 - Domain-wide deployment via Group Policy or a management platform

`Critical` | T1072 Software Deployment Tools | Windows

**What makes it malicious.** Abusing the deployment platform turns one compromise into estate-wide execution, and it is the standard delivery method for large ransomware events.

**What to look for.** A new GPO scheduled task or startup script linked at the domain root, an SCCM package or script deployed to All Systems, or an RMM tool pushing a command to every endpoint - outside a change window or by an unusual identity.

**What normal looks like.** Deployments target defined collections, are authored by the platform's administrators, and follow a change record.

**Where to look.** SYSVOL file changes, Security 5136/5137, SCCM audit logs, RMM audit logs

**Detection logic.** `GPO or deployment targeting all systems AND author not in platform admin group`

**False positives.** Genuine mass deployments happen. The identity and the change record are what separate them.

### EVD-LAT-018 - Hypervisor or virtualisation management accessed from a compromised endpoint

`Critical` | T1021 Remote Services | Windows

**What makes it malicious.** Reaching vCenter or ESXi from a user endpoint gives an attacker the ability to encrypt or destroy whole estates at the datastore level, bypassing every in-guest control.

**What to look for.** SSH or HTTPS connections from a workstation to ESXi hosts or vCenter, ESXi shell access enabled, esxcli commands, or vSphere API calls with an account that is not a virtualisation administrator.

**What normal looks like.** Virtualisation management comes from dedicated admin hosts and jump servers, using named admin accounts.

**Where to look.** Sysmon 3, vCenter and ESXi audit logs, firewall logs

**Detection logic.** `connection to vCenter/ESXi management ports from a non-admin workstation`

**False positives.** Virtualisation administrators working from their own machines. Define the approved management hosts.

### EVD-LAT-003 - Remote WMI process creation

`High` | T1021 Remote Services | Windows

**What makes it malicious.** WMI remote execution needs no file written to the target and produces an unusual parent, which is why it is preferred over PsExec by more careful operators.

**What to look for.** wmic /node:<host> process call create, Invoke-WmiMethod / Invoke-CimMethod -ComputerName, or WmiPrvSE.exe spawning a shell on the target following a Type 3 logon from another host.

**What normal looks like.** WMI is widely used for reads (inventory, monitoring) and rarely for remote process creation outside SCCM.

**Where to look.** Sysmon 1 on target, Security 4624 Type 3, WMI-Activity 5857/5860/5861

**Detection logic.** `wmic.*\/node:|invoke-wmimethod.*-computername; OR parent=wmiprvse.exe AND child in (cmd|powershell).exe`

**False positives.** SCCM and some monitoring products. Allow-list their accounts and source hosts.

### EVD-LAT-004 - WinRM / PowerShell Remoting session to an unusual host

`High` | T1021.006 Remote Services: Windows Remote Management | Windows

**What makes it malicious.** PowerShell Remoting is an efficient, encrypted, natively available lateral movement channel, and wsmprovhost.exe as a parent is its fingerprint on the target.

**What to look for.** Enter-PSSession, Invoke-Command -ComputerName, New-PSSession, or winrs -r:, plus wsmprovhost.exe on the target spawning further processes. Connections on 5985/5986 between hosts that do not normally talk.

**What normal looks like.** WinRM is used from management servers to servers, by administrators, following a stable host-to-host pattern.

**Where to look.** Sysmon 1 (wsmprovhost lineage), Sysmon 3, WinRM/Operational 91/168, Security 4624 Type 3

**Detection logic.** `parent=wsmprovhost.exe; OR winrs.*-r:; OR invoke-command.*-computername from a workstation`

**False positives.** Legitimate remote administration. Alert on unusual source-destination pairs rather than on the protocol.

### EVD-LAT-005 - Remote scheduled task creation

`High` | T1053.005 Scheduled Task/Job: Scheduled Task | Windows

**What makes it malicious.** Creating a task on another machine executes code there with a legitimate-looking parent and without writing an obvious service, which makes it a quieter alternative to PsExec.

**What to look for.** schtasks /create /s <host>, or at.exe against a remote host, and Security 4698 on the target with a source that is not the management server. The corresponding ATSVC named pipe access appears as 5145.

**What normal looks like.** Scheduled tasks are deployed by Group Policy or the management platform, not created host-by-host from a shell.

**Where to look.** Sysmon 1, Security 4698 on target, Security 5145 with RelativeTargetName=atsvc

**Detection logic.** `schtasks.*\/s\s+\S+.*\/create|5145 with atsvc pipe`

**False positives.** Administrative scripting. Baseline which hosts do this.

### EVD-LAT-006 - DCOM-based remote execution

`High` | T1021.003 Remote Services: Distributed Component Object Model | Windows

**What makes it malicious.** DCOM lateral movement executes through a COM object on the target, so the resulting process is parented by a system service and evades PsExec-focused detection.

**What to look for.** MMC20.Application, ShellWindows, ShellBrowserWindow or Excel DDE invocation over DCOM; on the target, mmc.exe, explorer.exe or excel.exe spawning cmd or powershell following a network logon.

**What normal looks like.** DCOM is used by management applications between servers, not to launch shells.

**Where to look.** Sysmon 1 lineage on target, Security 4624 Type 3, Sysmon 3 on 135 plus high ports

**Detection logic.** `parent in (mmc|explorer|excel).exe AND child in (cmd|powershell).exe AND preceded by a Type 3 logon`

**False positives.** Rare legitimate use. Investigate hits individually.

### EVD-LAT-008 - RDP session to a host the account has never used

`High` | T1021.001 Remote Services: Remote Desktop Protocol | Windows

**What makes it malicious.** Interactive movement over RDP is how most ransomware operators reach the servers that matter. Account-to-host novelty is the strongest available signal.

**What to look for.** Security 4624 Type 10 (or 7 for reconnect) where the account has no prior logon history on that host, chains of RDP hops (A to B to C), or RDP from a server to another server.

**What normal looks like.** Users RDP to the same handful of hosts. Administrators use jump hosts, and the path is consistent.

**Where to look.** Security 4624/4778/4779, TerminalServices-LocalSessionManager 21/25, RemoteConnectionManager 1149

**Detection logic.** `4624 LogonType=10 AND (user, host) pair unseen in the last 30 days`

**False positives.** New projects and role changes create genuinely new pairs. Score novelty, do not block on it.

### EVD-LAT-010 - Pass-the-ticket or pass-the-hash lateral authentication

`High` | T1550 Use Alternate Authentication Material | Windows

**What makes it malicious.** Moving with stolen material produces authentication events with no preceding credential entry, and often from a host the account has never used.

**What to look for.** Type 3 logons for an administrative account across many hosts in a short window, NTLM where Kerberos is expected, or Kerberos tickets presented from a machine that never requested them.

**What normal looks like.** An administrator authenticates to a few servers per session, from their admin workstation, with consistent authentication packages.

**Where to look.** Security 4624/4768/4769/4776

**Detection logic.** `distinct destination hosts by user over 30 min > 8 AND LogonType=3 AND user is privileged`

**False positives.** Scanning, backup and monitoring accounts touch many hosts by design. Exclude them explicitly.

### EVD-LAT-011 - Tool transferred between internal hosts

`High` | T1570 Lateral Tool Transfer | Windows

**What makes it malicious.** Once an operator has a foothold they push their toolkit onward. Executables moving host-to-host over SMB is the observable.

**What to look for.** Executables, archives or scripts written over SMB from one workstation to another, copy commands referencing UNC paths, or robocopy/xcopy of binaries to remote admin shares.

**What normal looks like.** Software reaches endpoints from deployment servers, not from peer workstations.

**Where to look.** Security 5145, Sysmon 11, Sysmon 1 cmdline

**Detection logic.** `file write to \\\\host\\(C\$|ADMIN\$|share) with executable extension from a workstation source`

**False positives.** Legitimate peer file sharing exists in some estates. Focus on executables.

### EVD-LAT-012 - SMB or WMI connections from a workstation to many servers

`High` | T1021.002 Remote Services: SMB/Windows Admin Shares | Windows

**What makes it malicious.** Workstations are clients, not orchestrators. A workstation initiating administrative connections to many servers inverts the normal traffic direction.

**What to look for.** One workstation opening 445, 135 or 5985 connections to a large number of servers within a short window, especially with successful Type 3 logons using a privileged account.

**What normal looks like.** Workstations connect to file servers, print servers and domain controllers. Server-to-server administration comes from management hosts.

**Where to look.** Sysmon 3, Security 4624 Type 3, NetFlow

**Detection logic.** `distinct server destinations on (445,135,5985) by a workstation over 15 min > 10`

**False positives.** Some IT staff genuinely work this way. Define an admin-host allow-list.

### EVD-LAT-017 - Internal tunnelling or port forwarding established

`High` | T1090.001 Proxy: Internal Proxy | Windows

**What makes it malicious.** A tunnel collapses network segmentation, letting an attacker reach systems their foothold should not be able to touch.

**What to look for.** netsh interface portproxy add v4tov4, chisel, ngrok, frp, plink reverse forwards, or SSH -R from an internal host to an external one. Also a host suddenly relaying traffic between two segments.

**What normal looks like.** Segmented environments have defined, documented gateways. Endpoints do not forward traffic.

**Where to look.** Sysmon 1 cmdline, Sysmon 3, NetFlow, firewall logs

**Detection logic.** `netsh\s+interface\s+portproxy\s+add|image in (chisel|ngrok|frp|plink) with forwarding args`

**False positives.** Developer tunnelling for legitimate reasons. It is still a control failure worth raising.

### EVD-LAT-013 - Remote registry access to another host

`Medium` | T1112 Modify Registry | Windows

**What makes it malicious.** Remote registry is used to read configuration, disable protections and plant persistence across the estate without an interactive session.

**What to look for.** The RemoteRegistry service starting on a host that normally has it disabled, Security 5145 with winreg pipe access, or reg.exe with a \\host argument.

**What normal looks like.** RemoteRegistry is disabled by default on modern builds and is enabled only by specific management tooling.

**Where to look.** Security 5145 (winreg), System 7036, Sysmon 1

**Detection logic.** `reg(\.exe)?\s+\S+\s+\\\\\S+|5145 with RelativeTargetName=winreg`

**False positives.** Inventory tools use remote registry. Allow-list their accounts.

### EVD-LAT-016 - SSH or third-party remote shell used internally

`Medium` | T1021.004 Remote Services: SSH | Windows

**What makes it malicious.** SSH on Windows is increasingly available and less monitored than SMB or WinRM, which makes it an attractive movement channel.

**What to look for.** sshd.exe accepting connections on hosts where SSH is not a managed service, ssh.exe outbound to internal hosts from a workstation, or plink.exe with -R / -L port-forwarding arguments.

**What normal looks like.** SSH is used to manage network devices and Linux estate from specific admin hosts.

**Where to look.** Sysmon 1, Sysmon 3, OpenSSH/Operational

**Detection logic.** `sshd.exe on a non-managed host; OR plink.*(-R|-L|-D)\s+\d+`

**False positives.** Developer and network-admin usage. Scope by host role.

## Collection

### EVD-COL-001 - Bulk archive created in a staging directory

`High` | T1560.001 Archive Collected Data: Archive via Utility | Windows

**What makes it malicious.** Data is compressed before it leaves, both to reduce transfer time and to defeat content inspection. A large password-protected archive in a temp path is the clearest pre-exfiltration signal there is.

**What to look for.** rar.exe / 7z.exe / winrar with -hp (password), -v (volume split) or -m5, Compress-Archive over a large source tree, or an archive over a few hundred megabytes appearing in %TEMP%, ProgramData or C:\Users\Public. Renamed archive utilities are common.

**What normal looks like.** Users create small archives of documents in their own folders to email. Backup software writes to backup targets, not to temp directories.

**Where to look.** Sysmon 1 cmdline, Sysmon 11, EDR file telemetry

**Detection logic.** `cmdline matches (rar|7z|winrar|zip).*(-hp|-p[^ ]+|-v\d+|-m5)|archive created in temp path > 100MB`

**False positives.** Legitimate large archives for support cases or data transfer. Judge by destination and whether it is password protected.

### EVD-COL-002 - Mass file access across a file share by one account

`High` | T1039 Data from Network Shared Drive | Windows

**What makes it malicious.** Staging for exfiltration means reading far more files than a person could use. The volume and the breadth are the signal, not any single access.

**What to look for.** One account opening hundreds or thousands of distinct files across multiple directories within a short window, particularly document types, and particularly outside the account's usual folders.

**What normal looks like.** A user reads tens of files a day from a small set of directories relevant to their role.

**Where to look.** Security 5145, file server audit logs, DLP telemetry

**Detection logic.** `count(distinct files) by user over 1 hour > 500 AND directories outside baseline`

**False positives.** Backup, indexing, DLP scanning and migration tools do this by design. Exclude their accounts, then baseline per user.

### EVD-COL-005 - Audio or webcam capture initiated

`High` | T1123 Audio Capture | Windows

**What makes it malicious.** Microphone or camera access from a process with no communication function is surveillance, and it is a defining behaviour of stalkerware and espionage implants.

**What to look for.** Microphone or camera device access by a process that is not a conferencing, dictation or driver component, and audio files written to a temp path.

**What normal looks like.** Teams, Zoom, Slack, the dictation service and the camera app use these devices, with a visible indicator.

**Where to look.** EDR device-access telemetry, Sysmon 11, privacy-setting audit

**Detection logic.** `audio/video device handle opened by a process not in the communications allow-list`

**False positives.** Conferencing tools and their background helpers.

### EVD-COL-006 - Email mailbox exported or PST created

`High` | T1114.001 Email Collection: Local Email Collection | Windows

**What makes it malicious.** Mailboxes are a dense source of credentials, contracts and internal detail, so bulk export is a common objective in both espionage and fraud.

**What to look for.** New-MailboxExportRequest in Exchange, large .pst or .ost files created outside the normal Outlook data path, or copying an OST from a user profile to a staging directory.

**What normal looks like.** Outlook maintains one OST per profile in the local AppData path; PST creation is occasional and user-initiated for archiving.

**Where to look.** Exchange admin audit log, Sysmon 11, Unified Audit Log

**Detection logic.** `New-MailboxExportRequest; OR .pst created outside \\Outlook Files\\ or copied to a staging path`

**False positives.** Legitimate archiving and eDiscovery. Both should be traceable to a request.

### EVD-COL-007 - Mail forwarding rule created to an external address

`High` | T1114.003 Email Collection: Email Forwarding Rule | Windows

**What makes it malicious.** A forwarding rule quietly exfiltrates every future message and survives password resets, which makes it a favourite in business email compromise.

**What to look for.** New-InboxRule or Set-Mailbox with ForwardingSmtpAddress to an external domain, transport rules redirecting mail, or rules that forward and then delete.

**What normal looks like.** Users forward to colleagues internally, or set out-of-office. External auto-forwarding is usually blocked by policy.

**Where to look.** Unified Audit Log, Exchange admin audit, message trace

**Detection logic.** `forwarding target domain is external AND rule created by the mailbox owner or an admin outside process`

**False positives.** Genuine forwarding to a personal address, which is still a policy issue.

### EVD-COL-008 - Database or backup file copied from a server

`High` | T1005 Data from Local System | Windows

**What makes it malicious.** Copying a .bak, .mdf or .bacpac off a database server takes the whole dataset in one action, which is faster and quieter than querying it out.

**What to look for.** Large database or backup files read by a process that is not the database engine or backup agent, copied to a share, a removable drive, or an internet-facing path.

**What normal looks like.** Backups are written by the backup agent to the backup target on a schedule; database files are only touched by the engine.

**Where to look.** Sysmon 11, Security 5145, file server auditing

**Detection logic.** `read of (\.bak|\.mdf|\.bacpac|\.dmp) by a process not in (sqlservr, backup agent)`

**False positives.** DBA-led restores and migrations. These are planned and identifiable.

### EVD-COL-010 - Data staged in a single directory before transfer

`High` | T1074.001 Data Staged: Local Data Staging | Windows

**What makes it malicious.** Collection produces a pile. A directory that accumulates documents from many unrelated sources, then gets archived and deleted, is the exfiltration workflow in miniature.

**What to look for.** One directory receiving file copies from many different source paths within a short window, followed by archive creation and then deletion of the directory contents.

**What normal looks like.** Users assemble project folders gradually, from related sources, and keep them.

**Where to look.** Sysmon 11, EDR file telemetry

**Detection logic.** `single destination dir with writes sourced from > 10 distinct parent dirs in 1 hour THEN archive of that dir`

**False positives.** Genuine project assembly and migrations. The archive-then-delete tail is what distinguishes it.

### EVD-COL-003 - Screen capture by an unexpected process

`Medium` | T1113 Screen Capture | Windows

**What makes it malicious.** Screenshots capture what memory scraping cannot - rendered documents, MFA codes, session content - and are common in espionage-focused tooling.

**What to look for.** Repeated BitBlt / PrintWindow / GDI capture API calls from a process that is not a conferencing, support or screenshot tool, plus image files written on a timer to a temp path.

**What normal looks like.** Screen capture comes from Teams, Zoom, Snipping Tool, the remote support agent and the OS itself.

**Where to look.** EDR API telemetry, Sysmon 11 (periodic image writes)

**Detection logic.** `image files written on a regular interval by a non-graphics process`

**False positives.** Conferencing and monitoring software. Enumerate the approved set.

### EVD-COL-004 - Clipboard monitoring

`Medium` | T1115 Clipboard Data | Windows

**What makes it malicious.** Clipboard content includes passwords copied from managers and cryptocurrency addresses, which is why clipboard hijacking and monitoring are both common.

**What to look for.** Persistent clipboard listener registration by an unknown process, PowerShell Get-Clipboard in a loop, or clipboard content being modified immediately after a copy (address swapping).

**What normal looks like.** Clipboard managers and remote-desktop clients access the clipboard, and users know they are installed.

**Where to look.** EDR API telemetry, PowerShell 4104

**Detection logic.** `get-clipboard inside a loop; OR clipboard listener registered by an unsigned process`

**False positives.** Clipboard manager utilities. Identify them.

### EVD-COL-009 - Removable media used to copy large volumes of data

`Medium` | T1052.001 Exfiltration Over Physical Medium: Exfiltration over USB | Windows

**What makes it malicious.** USB remains the simplest way to move data past every network control, and insider cases still hinge on it.

**What to look for.** A newly attached mass-storage device followed by a large volume of file writes to it, especially documents or archives, and especially outside working hours.

**What normal looks like.** Users copy the occasional file to a stick. Bulk transfers are unusual and often prohibited by policy.

**Where to look.** Security 6416, DriverFrameworks 2003/2102, Sysmon 11, DLP

**Detection logic.** `removable device attached THEN write volume to that drive > threshold within the session`

**False positives.** Legitimate media handling in some roles - design, print, field engineering.

## Command and Control

### EVD-C2-011 - Reverse tunnel or exposure service running

`Critical` | T1572 Protocol Tunneling | Windows

**What makes it malicious.** ngrok, cloudflared and similar publish an internal host to the internet through an outbound connection, defeating inbound firewall controls entirely.

**What to look for.** Processes named ngrok, cloudflared, frpc, chisel, localtunnel or bore, connections to *.ngrok.io, *.trycloudflare.com, or an SSH -R session to an external host.

**What normal looks like.** Inbound access is provided by the VPN and the published application estate, through documented gateways.

**Where to look.** Sysmon 1, Sysmon 3, DNS and proxy logs

**Detection logic.** `process in tunneling_tools OR destination matches (ngrok\.io|trycloudflare\.com|loca\.lt)`

**False positives.** Developers demoing work. It is still an exposure worth knowing about.

### EVD-C2-012 - Web shell or C2 traffic to an internet-facing server

`Critical` | T1071.001 Application Layer Protocol: Web Protocols | Windows

**What makes it malicious.** Interaction with a planted web shell shows up as an unusual client repeatedly POSTing to one page and receiving command output.

**What to look for.** Repeated POSTs to a single URI on a web server from one external source, with a non-browser user agent, unusual response sizes, and no referer chain. Correlate with recent file creation in the web root.

**What normal looks like.** Legitimate application traffic hits many endpoints, carries browser user agents, and follows navigation patterns.

**Where to look.** IIS/Apache access logs, WAF logs, Sysmon 3

**Detection logic.** `single URI POST count from one source IP high AND user agent rare AND URI recently created`

**False positives.** Application APIs receive machine traffic legitimately. Correlate with the file creation date of the target page.

### EVD-C2-001 - Regular-interval beaconing to an external host

`High` | T1071.001 Application Layer Protocol: Web Protocols | Windows

**What makes it malicious.** Implants check in on a timer. Low-variance intervals over hours are a machine talking to a machine, and no human browsing pattern looks like that.

**What to look for.** Repeated outbound connections to the same destination at a near-constant interval, with low jitter, similar payload sizes, and continuing outside working hours and while the user is idle.

**What normal looks like.** Human browsing is bursty and irregular. Legitimate polling (update checks, telemetry) is to known vendor endpoints and usually on longer intervals.

**Where to look.** Sysmon 3, proxy logs, NetFlow, Zeek conn logs

**Detection logic.** `stddev(inter-connection interval) / mean < 0.1 over >= 20 connections to one destination`

**False positives.** Software update checks, monitoring agents and SaaS clients beacon legitimately. Allow-list by destination and process.

### EVD-C2-002 - LOLBin or script host making an external connection

`High` | T1071 Application Layer Protocol | Windows

**What makes it malicious.** rundll32, regsvr32, mshta, certutil and wscript have no business talking to the internet. Network activity from them is one of the highest-value signals on the endpoint.

**What to look for.** Sysmon 3 events where the image is rundll32.exe, regsvr32.exe, mshta.exe, certutil.exe, wscript.exe, cscript.exe, msbuild.exe, installutil.exe or powershell.exe, with an external destination.

**What normal looks like.** These binaries operate locally. PowerShell reaches internal endpoints and, on some estates, package repositories.

**Where to look.** Sysmon 3, proxy logs, firewall logs

**Detection logic.** `network connection AND image in lolbin_list AND destination is external`

**False positives.** PowerShell legitimately reaches package registries and vendor APIs. Handle it separately from the rest.

### EVD-C2-003 - DNS tunnelling

`High` | T1071.004 Application Layer Protocol: DNS | Windows

**What makes it malicious.** DNS is almost always permitted outbound, so encoding a channel into query names gives reliable egress from segments where nothing else is allowed.

**What to look for.** High volumes of queries to subdomains of a single parent domain, long or high-entropy labels, unusual record types (TXT, NULL, CNAME chains) in volume, and query rates far above the host's norm.

**What normal looks like.** Normal DNS resolves a moderate number of short, dictionary-like names, mostly A and AAAA records, with heavy cache reuse.

**Where to look.** Sysmon 22, DNS server analytic logs, Zeek dns logs

**Detection logic.** `count(distinct subdomains) per parent domain per host > 100/hour OR mean label entropy above threshold`

**False positives.** Some CDNs, antivirus reputation services and telemetry products use DNS heavily with long labels. Baseline them.

### EVD-C2-007 - TLS certificate or JA3/JA4 fingerprint not seen elsewhere in the estate

`High` | T1573 Encrypted Channel | Windows

**What makes it malicious.** C2 frameworks have distinctive TLS stacks and often use self-signed or default certificates, so fingerprint rarity finds them without decryption.

**What to look for.** Self-signed certificates, default framework certificate subjects, very short validity periods, or a JA3/JA4 client hash appearing on only one host in the estate.

**What normal looks like.** Clients present a small number of TLS fingerprints matching the browsers and runtimes deployed. Server certificates chain to public CAs.

**Where to look.** Zeek ssl logs, TLS inspection, Suricata

**Detection logic.** `JA3 hash rare across fleet (< 3 hosts) AND destination external`

**False positives.** New software and updates introduce new fingerprints legitimately. Track rarity over time, not absolutely.

### EVD-C2-009 - C2 over a legitimate collaboration or cloud service

`High` | T1102.002 Web Service: Bidirectional Communication | Windows

**What makes it malicious.** Using Slack, Discord, Telegram, Google Drive or GitHub as the transport means the destination is allow-listed, the TLS is valid and the traffic looks entirely normal.

**What to look for.** Non-browser processes making regular API calls to these services, especially to bot or gist endpoints, and especially from hosts where the service is not otherwise used.

**What normal looks like.** These services are reached by their official desktop clients and by browsers, driven by user interaction.

**Where to look.** Sysmon 3, proxy logs with URL detail

**Detection logic.** `destination in (discord|telegram|slack|pastebin|gist.github|dropbox) API endpoints AND process not a sanctioned client`

**False positives.** Legitimate use of these platforms is widespread. The process making the call is the discriminator.

### EVD-C2-010 - Tor, I2P or anonymising proxy usage

`High` | T1090.003 Proxy: Multi-hop Proxy | Windows

**What makes it malicious.** Anonymising networks exist to hide the destination. On a corporate endpoint that is either policy violation or active compromise.

**What to look for.** Connections to known Tor entry nodes, the Tor default ports, tor.exe or the Tor Browser bundle running from a user path, or traffic patterns matching Tor's TLS fingerprint.

**What normal looks like.** Corporate traffic goes through the corporate proxy or VPN.

**Where to look.** Sysmon 3, Sysmon 1, proxy and firewall logs, threat intelligence feeds

**Detection logic.** `destination IP in tor node list OR process name matches (tor\.exe|torbrowser)`

**False positives.** Research and privacy testing in security teams. Should be on a known host.

### EVD-C2-013 - Remote access tool connecting outbound to an unknown broker

`High` | T1219 Remote Access Software | Windows

**What makes it malicious.** RMM and remote-support agents phone home to a vendor cloud. When the tool is not sanctioned, that outbound session is an attacker's inbound channel.

**What to look for.** AnyDesk, ScreenConnect, Atera, Splashtop or NetSupport processes making outbound connections, especially portable builds from a temp path, or a sanctioned tool connecting to a non-corporate tenant.

**What normal looks like.** One sanctioned remote-support product, connecting to your own tenant endpoints.

**Where to look.** Sysmon 1, Sysmon 3, proxy logs

**Detection logic.** `rmm process outbound AND (product not sanctioned OR destination tenant != corporate tenant)`

**False positives.** Suppliers using their own tooling with permission. Record those exceptions.

### EVD-C2-004 - DNS over HTTPS from a non-browser process

`Medium` | T1572 Protocol Tunneling | Windows

**What makes it malicious.** DoH bypasses internal DNS logging and DNS-based blocking entirely, which is why implants adopt it and why a non-browser using it stands out.

**What to look for.** Connections to known DoH endpoints (cloudflare-dns.com, dns.google, doh.opendns.com and similar) from a process that is not a browser, or on a host where DoH is disabled by policy.

**What normal looks like.** Browsers may use DoH where policy permits; everything else uses the configured resolvers.

**Where to look.** Sysmon 3, proxy logs, DNS logs

**Detection logic.** `destination in doh_provider_list AND process not a sanctioned browser`

**False positives.** Browsers with DoH enabled. Disable it by policy so the exceptions are meaningful.

### EVD-C2-005 - Connection to a raw IP address with no preceding DNS lookup

`Medium` | T1071 Application Layer Protocol | Windows

**What makes it malicious.** Hard-coded addresses avoid DNS-based detection and blocking. The absence of a matching resolution is the tell.

**What to look for.** Outbound sessions to an external IP where no DNS query for that address occurred on the host in the preceding minutes, particularly from a non-browser process.

**What normal looks like.** Applications resolve names before connecting. Direct-IP traffic is largely limited to NTP, some telemetry and internal infrastructure.

**Where to look.** Sysmon 3 correlated with Sysmon 22, proxy and firewall logs

**Detection logic.** `outbound external connection with no matching DNS answer on the same host within 5 minutes`

**False positives.** CDN connection reuse and long DNS TTLs cause false positives. Widen the correlation window.

### EVD-C2-006 - Outbound connection on a non-standard port

`Medium` | T1571 Non-Standard Port | Windows

**What makes it malicious.** Using 8080, 4444, 8443, 1337 or a random high port avoids proxy inspection and is common in commodity implants and manual operator sessions.

**What to look for.** External connections on ports outside the sanctioned set, especially from endpoint workstations, and especially where the protocol does not match the port.

**What normal looks like.** Corporate egress is largely 80, 443 and a handful of documented application ports, usually through a proxy.

**Where to look.** Sysmon 3, firewall logs, NetFlow

**Detection logic.** `destination is external AND port not in allowed_egress_ports`

**False positives.** Legitimate SaaS and VPN products use unusual ports. Build the allowed set from a baseline period.

### EVD-C2-008 - Connection to a newly registered or rarely visited domain

`Medium` | T1071.001 Application Layer Protocol: Web Protocols | Windows

**What makes it malicious.** Attacker infrastructure is usually young and low-reputation. Domain age and estate-wide rarity are both cheap, powerful filters.

**What to look for.** Requests to domains registered in the last 30 days, domains resolved by only one host in the estate, or algorithmically generated names with high character entropy.

**What normal looks like.** Business traffic goes to established domains visited by many hosts.

**Where to look.** Proxy logs, DNS logs, Sysmon 22, threat intelligence enrichment

**Detection logic.** `domain age < 30 days OR domain seen on fewer than 3 hosts in 30 days`

**False positives.** Marketing campaign domains, CDN shards and new SaaS products are all young and rare. Use as a scoring input, not an alert.

### EVD-C2-014 - ICMP or other protocol tunnelling

`Medium` | T1095 Non-Application Layer Protocol | Windows

**What makes it malicious.** ICMP and raw protocols are often permitted and rarely inspected, making them a fallback channel when HTTP egress is blocked.

**What to look for.** ICMP echo requests with large or variable payloads, sustained ICMP volume to a single external host, or raw socket usage by a user-space process.

**What normal looks like.** Normal ICMP is low-volume, fixed small payloads, used for reachability checks.

**Where to look.** NetFlow, Zeek, firewall logs, Sysmon 3

**Detection logic.** `ICMP payload size > 64 bytes AND sustained volume to one external destination`

**False positives.** Some monitoring products use large pings for MTU discovery.

## Exfiltration

### EVD-EXF-003 - rclone, MEGAsync or a bulk sync tool executed

`Critical` | T1567.002 Exfiltration to Cloud Storage | Windows

**What makes it malicious.** rclone in particular has become the standard exfiltration tool for ransomware crews because it handles large volumes to any provider with one command.

**What to look for.** rclone.exe (often renamed) with copy / sync / config arguments, MEGAsync, FileZilla, WinSCP or a similar tool running on a server, especially with a remote name and a source path pointing at a file share.

**What normal looks like.** None of these belong on a typical server. Where they exist for a genuine purpose, it is one host and one documented workflow.

**Where to look.** Sysmon 1 cmdline, Sysmon 3, EDR

**Detection logic.** `cmdline matches (rclone|megasync|filezilla|winscp).*(copy|sync|--config|mega:|ftp://)`

**False positives.** Genuine data-transfer workflows. They should be enumerable.

### EVD-EXF-001 - Large outbound transfer from an endpoint

`High` | T1041 Exfiltration Over C2 Channel | Windows

**What makes it malicious.** Workstations consume far more than they send. A sustained upload that inverts that ratio is the plainest exfiltration signal available from network data alone.

**What to look for.** Outbound byte volume from a single host far above its own baseline and above its peers, sustained over minutes to hours, particularly to a single external destination and outside working hours.

**What normal looks like.** Endpoint egress is dominated by small requests and large downloads. Uploads are backups, mail attachments and file-sync deltas, all to known destinations.

**Where to look.** NetFlow, proxy logs, firewall logs, Sysmon 3 byte counts

**Detection logic.** `outbound bytes by host in 1 hour > (baseline mean + 4 * stddev) AND destination external`

**False positives.** Backup, file sync, video uploads and large legitimate transfers. Exclude sanctioned destinations first.

### EVD-EXF-002 - Upload to an unsanctioned cloud storage service

`High` | T1567.002 Exfiltration to Cloud Storage | Windows

**What makes it malicious.** Personal cloud storage moves data outside the organisation with valid TLS to a reputable destination, so only the destination policy and the volume distinguish it.

**What to look for.** POST or PUT volume to Mega, personal Dropbox, Google Drive, WeTransfer, pCloud, Box or file.io from a corporate endpoint, especially from a non-browser process.

**What normal looks like.** Corporate data goes to the sanctioned platform - normally OneDrive or SharePoint in a Microsoft estate - through its own client.

**Where to look.** Proxy logs with byte counts, CASB, Sysmon 3

**Detection logic.** `upload bytes to destination in unsanctioned_cloud_list > threshold`

**False positives.** Occasional legitimate use with suppliers. Policy should name the approved route.

### EVD-EXF-004 - Data transferred to an alternative protocol - FTP, SMTP, SSH

`High` | T1048 Exfiltration Over Alternative Protocol | Windows

**What makes it malicious.** Moving data over a protocol that is not the C2 channel splits the activity across monitoring boundaries and often lands on an uninspected path.

**What to look for.** Outbound FTP, SFTP, SCP or direct SMTP from an endpoint, or large PUT volumes over WebDAV. Direct SMTP from a workstation to an external server is especially telling.

**What normal looks like.** Mail leaves through the corporate mail platform. File transfer uses the sanctioned managed-file-transfer service.

**Where to look.** Firewall logs, Sysmon 3, proxy logs

**Detection logic.** `outbound connections on (21,22,25,990,989) from an endpoint to an external destination`

**False positives.** Legacy integrations use FTP. Enumerate and allow-list them by host and destination.

### EVD-EXF-006 - Exfiltration over DNS

`High` | T1048.003 Exfiltration Over Alternative Protocol: Unencrypted Non-C2 Protocol | Windows

**What makes it malicious.** Where every other egress path is blocked, DNS usually is not. Encoding data into query names is slow but reliable.

**What to look for.** Very high query volume to one domain, long base32 or hex-looking labels, and total query-name bytes far exceeding the host's normal DNS usage.

**What normal looks like.** Normal resolution reuses cached answers and involves short, human-readable names.

**Where to look.** Sysmon 22, DNS analytic logs, Zeek

**Detection logic.** `sum(query name length) per host per parent domain per hour above threshold`

**False positives.** Security and telemetry products that encode data into DNS. Baseline them explicitly.

### EVD-EXF-007 - Mailbox data forwarded or auto-exported externally

`High` | T1114.003 Email Collection: Email Forwarding Rule | Windows

**What makes it malicious.** Mail forwarding is exfiltration that continues indefinitely without any further attacker action, and it often outlives the incident response.

**What to look for.** External forwarding configured on a mailbox, transport rules redirecting to an external domain, or a large volume of messages sent to a single external recipient in a short window.

**What normal looks like.** Users forward individual messages to colleagues and partners. Bulk automatic forwarding externally is blocked by policy in most estates.

**Where to look.** Unified Audit Log, message trace, Exchange admin audit

**Detection logic.** `ForwardingSmtpAddress set to an external domain; OR message count to one external recipient in 1 hour > threshold`

**False positives.** Genuine partner integrations. They should be documented and use a service mailbox.

### EVD-EXF-009 - Exfiltration by a compromised service or web application

`High` | T1041 Exfiltration Over C2 Channel | Windows

**What makes it malicious.** When the data leaves through the compromised application itself, it blends with normal application traffic and never touches an endpoint.

**What to look for.** A web server responding with unusually large bodies to a single client, database query volumes far above normal from the application account, or a server process reading files outside the application's data paths.

**What normal looks like.** Application responses fall in a predictable size distribution; database access patterns are stable.

**Where to look.** IIS/Apache logs with response sizes, database audit logs, Sysmon 11

**Detection logic.** `response bytes to one client IP far above the 99th percentile for that endpoint`

**False positives.** Legitimate bulk report downloads and API exports. Identify those endpoints.

### EVD-EXF-010 - Exfiltration staged then deleted to hide the volume

`High` | T1074.001 Data Staged: Local Data Staging | Windows

**What makes it malicious.** The archive is the evidence, so it goes as soon as it has been sent. Creation followed by upload followed by deletion is the complete sequence.

**What to look for.** A large archive created, a matching outbound transfer of similar volume, then deletion of the archive - all within a short window, often overnight.

**What normal looks like.** Files created for legitimate transfer are usually kept, at least for a while.

**Where to look.** Sysmon 11, Sysmon 23/26, NetFlow, proxy logs

**Detection logic.** `archive created THEN outbound bytes ~= archive size THEN archive deleted within 6 hours`

**False positives.** Temporary export workflows. The overnight timing and the size correlation are what make this specific.

### EVD-EXF-005 - Exfiltration in fixed-size chunks

`Medium` | T1030 Data Transfer Size Limits | Windows

**What makes it malicious.** Splitting transfers into uniform chunks evades volume thresholds and is a deliberate design choice in exfiltration tooling.

**What to look for.** Repeated outbound transfers of nearly identical size to the same destination, or archive files split into numbered volumes (.part1, .r00, .z01) then uploaded sequentially.

**What normal looks like.** Real transfers vary in size. Chunking to a fixed boundary is a tool behaviour.

**Where to look.** NetFlow, proxy logs, Sysmon 11

**Detection logic.** `repeated transfers with size variance < 5% to one destination; OR split archive volumes created`

**False positives.** Some sync clients chunk uploads by design. Identify them.

### EVD-EXF-008 - Data copied to a removable device or personal phone

`Medium` | T1052.001 Exfiltration Over Physical Medium: Exfiltration over USB | Windows

**What makes it malicious.** Physical media defeats every network control. It remains the dominant channel in insider cases.

**What to look for.** Large write volume to a removable drive or an MTP device shortly after mass file access, particularly of documents and archives, and particularly around a resignation date.

**What normal looks like.** Occasional small transfers for legitimate work.

**Where to look.** Security 6416, DLP, Sysmon 11, DriverFrameworks events

**Detection logic.** `removable/MTP write volume in one session > threshold AND preceded by bulk file reads`

**False positives.** Field roles and media work. Baseline by department.

## Impact

### EVD-IMP-001 - Volume shadow copies deleted

`Critical` | T1490 Inhibit System Recovery | Windows

**What makes it malicious.** Destroying shadow copies removes the victim's fastest route to recovery and serves no administrative purpose. It is the single most reliable pre-encryption indicator on Windows.

**What to look for.** vssadmin delete shadows /all /quiet, wmic shadowcopy delete, Get-WmiObject Win32_Shadowcopy | Remove-WmiObject, vssadmin resize shadowstorage to a tiny value, or Sysmon 1 for any of these.

**What normal looks like.** Shadow copies are managed by the backup product and by System Restore, which prunes them by policy - not by an interactive command deleting all of them at once.

**Where to look.** Sysmon 1 cmdline, Security 4688, VSS 8224

**Detection logic.** `cmdline matches (vssadmin.*delete\s+shadows|wmic.*shadowcopy\s+delete|win32_shadowcopy.*(delete|remove))`

**False positives.** Almost none. Some backup maintenance scripts resize shadow storage; deletion of all copies is not maintenance.

### EVD-IMP-002 - Boot recovery options disabled via bcdedit

`Critical` | T1490 Inhibit System Recovery | Windows

**What makes it malicious.** Turning off automatic repair and ignoring boot failures stops the machine recovering itself after encryption, and pairs with shadow copy deletion in essentially every ransomware playbook.

**What to look for.** bcdedit /set {default} recoveryenabled no, bcdedit /set {default} bootstatuspolicy ignoreallfailures, or bcdedit /deletevalue safeboot.

**What normal looks like.** Boot configuration is set during build and imaging and does not change on a running production system.

**Where to look.** Sysmon 1 cmdline, Security 4688

**Detection logic.** `bcdedit.*(recoveryenabled\s+no|bootstatuspolicy\s+ignoreallfailures)`

**False positives.** Rare troubleshooting. Should be attributable to an engineer and a ticket.

### EVD-IMP-003 - Backup catalogue or backup files destroyed

`Critical` | T1490 Inhibit System Recovery | Windows

**What makes it malicious.** Attacking backups directly is what converts an outage into a payment decision. It is now a standard step before encryption, often days in advance.

**What to look for.** wbadmin delete catalog / delete systemstatebackup, deletion of .vbk/.vbm/.bkf files, Veeam or Commvault services stopped, repository shares emptied, or backup appliance credentials used from an unusual host.

**What normal looks like.** Backup retention prunes old backups through the backup application, on schedule, logged in the backup console.

**Where to look.** Sysmon 1, Sysmon 23/26, backup application logs, Security 5145

**Detection logic.** `cmdline matches wbadmin.*delete\s+(catalog|systemstatebackup); OR bulk deletion of backup file extensions`

**False positives.** Legitimate retention. It happens inside the backup product, not from a command shell.

### EVD-IMP-004 - Mass file rename or extension change

`Critical` | T1486 Data Encrypted for Impact | Windows

**What makes it malicious.** Encryption at scale produces an unmistakable pattern - thousands of files renamed to a common new extension in minutes, by a single process.

**What to look for.** One process renaming or writing to a very large number of files across many directories in a short window, with a common new extension, plus a marked increase in file entropy.

**What normal looks like.** Applications write to the files they own. Bulk rename operations by users involve tens of files, not thousands.

**Where to look.** Sysmon 11, EDR file telemetry, file server audit logs

**Detection logic.** `count(file modify/rename) by process over 5 min > 500 AND common new extension`

**False positives.** Backup, encryption-at-rest rollouts and migration tools. Exclude the specific products, then alert on everything else.

### EVD-IMP-005 - Ransom note dropped across many directories

`Critical` | T1486 Data Encrypted for Impact | Windows

**What makes it malicious.** The note has to be findable, so it is written everywhere. Identical small text or HTML files appearing in dozens of directories is definitive.

**What to look for.** The same filename (README.txt, HOW_TO_DECRYPT.html, RESTORE-FILES.txt and similar) created in many directories within minutes, and a desktop wallpaper change.

**What normal looks like.** No legitimate process writes the same file into every directory on a volume.

**Where to look.** Sysmon 11, file server auditing

**Detection logic.** `same filename created in > 20 distinct directories within 10 minutes`

**False positives.** None.

### EVD-IMP-006 - Encryption of network shares from a single host

`Critical` | T1486 Data Encrypted for Impact | Windows

**What makes it malicious.** One compromised host encrypting file servers over SMB is how a single foothold becomes an enterprise outage. The file server sees it before the endpoint does.

**What to look for.** Security 5145 write and delete access from one source to a very large number of files on a share, sustained, with new extensions appearing - often from a server or a workstation with unusual credentials.

**What normal looks like.** Users write to the files they are working on. Even heavy users touch a fraction of this volume.

**Where to look.** Security 5140/5145, file server auditing, storage telemetry

**Detection logic.** `count(distinct files written) by (user, src_host) on a share over 5 min > 300`

**False positives.** Migration and backup jobs. Exclude those service accounts explicitly.

### EVD-IMP-007 - Disk or MBR wiped

`Critical` | T1561.002 Disk Wipe: Disk Structure Wipe | Windows

**What makes it malicious.** Wipers destroy rather than extort. Raw writes to the physical drive or boot record are irreversible and are the defining action of destructive attacks.

**What to look for.** Raw writes to \\.\PhysicalDrive0, format commands against system volumes, diskpart clean scripts, or Sysmon 9 raw access to disk by a non-system process.

**What normal looks like.** Only disk management and imaging tools write directly to physical drives, during provisioning.

**Where to look.** Sysmon 9 (raw access read), Sysmon 1, EDR

**Detection logic.** `raw device write to \\\\\.\\PhysicalDrive; OR cmdline matches (format\s+[c-z]:|diskpart.*clean)`

**False positives.** Provisioning and imaging on build hosts.

### EVD-IMP-009 - Mass account lockout or password reset

`Critical` | T1531 Account Access Removal | Windows

**What makes it malicious.** Locking defenders out of their own environment buys the attacker time during the final stage of an intrusion.

**What to look for.** A burst of 4740 lockouts, 4724 password resets, or 4725 account disables across many accounts in a short window, particularly including administrative accounts, from one source.

**What normal looks like.** Password resets are individual, service-desk driven, and spread across the day.

**Where to look.** Security 4724/4725/4740/4726

**Detection logic.** `count(4724 or 4725 or 4740) by actor over 15 min > 10`

**False positives.** Bulk IAM operations during a migration. Those are planned.

### EVD-IMP-010 - Domain controller or hypervisor shut down or destroyed

`Critical` | T1529 System Shutdown/Reboot | Windows

**What makes it malicious.** Taking down the infrastructure that authentication and virtualisation depend on maximises disruption and hampers response.

**What to look for.** shutdown /r /f /t 0 issued to many hosts, mass reboot of virtual machines, ESXi hosts entering maintenance or being powered off, or datastore deletion from the hypervisor management plane.

**What normal looks like.** Reboots follow patching windows, are staged, and are logged with a reason code.

**Where to look.** System 1074/6006/6008, Sysmon 1, hypervisor audit logs

**Detection logic.** `shutdown/restart commands issued to > 5 hosts within 15 minutes`

**False positives.** Patching windows. Correlate with the change calendar.

### EVD-IMP-013 - Service or database stopped to unlock files for encryption

`Critical` | T1489 Service Stop | Windows

**What makes it malicious.** Ransomware stops databases, mail servers and backup services first, because open file handles would otherwise leave those files unencrypted.

**What to look for.** net stop or sc stop against SQL Server, Exchange, Veeam, Oracle or similar in rapid succession, taskkill against database processes, or a wrapper script iterating a list of service names.

**What normal looks like.** Services are stopped one at a time, during a maintenance window, by an administrator.

**Where to look.** System 7036/7040, Sysmon 1, Security 4688

**Detection logic.** `count(distinct services stopped) by process over 5 min > 5 AND services include database/backup/mail`

**False positives.** Maintenance scripts. Check the window and the identity.

### EVD-IMP-014 - Virtual machine files encrypted or deleted at the hypervisor

`Critical` | T1486 Data Encrypted for Impact | Windows

**What makes it malicious.** Encrypting at the datastore layer takes out every guest at once and bypasses all in-guest protection, which is why ESXi has become a primary ransomware target.

**What to look for.** ESXi shell or SSH enabled unexpectedly, esxcli vm process kill run in bulk, encryption binaries uploaded to /tmp on an ESXi host, or mass modification of .vmdk and .vmx files.

**What normal looks like.** Datastore changes come from vCenter operations - provisioning, snapshots, storage vMotion - performed by virtualisation administrators.

**Where to look.** ESXi shell and hostd logs, vCenter audit logs, storage telemetry

**Detection logic.** `esxcli vm process kill in bulk; OR mass .vmdk modification outside a vCenter operation`

**False positives.** Legitimate maintenance. It is performed through vCenter, not from the ESXi shell.

### EVD-IMP-008 - Secure deletion of free space or files

`High` | T1485 Data Destruction | Windows

**What makes it malicious.** Wiping free space destroys recoverable deleted data, defeating forensic recovery of the attacker's own tooling as well as the victim's files.

**What to look for.** cipher /w against a drive, sdelete usage, or a process performing sustained sequential writes across free space.

**What normal looks like.** Free-space wiping is a decommissioning activity performed on retired hardware.

**Where to look.** Sysmon 1 cmdline, disk I/O telemetry

**Detection logic.** `cmdline matches (cipher\s+/w|sdelete.*-[cz])`

**False positives.** Asset decommissioning. Should be on a known workflow.

### EVD-IMP-012 - Defacement or unauthorised content change on a public site

`High` | T1491.002 Defacement: External Defacement | Windows

**What makes it malicious.** Public content change is both impact and disclosure - it announces the compromise to customers before the organisation can respond.

**What to look for.** Modification of index files or served content outside a deployment window, new files in the web root, or content-hash changes detected by monitoring.

**What normal looks like.** Content changes come from the CMS or the deployment pipeline, with an audit trail.

**Where to look.** File integrity monitoring, web server logs, Sysmon 11

**Detection logic.** `web root content modified by a process other than the deployment identity`

**False positives.** Legitimate content updates. The identity making them is the discriminator.

### EVD-IMP-011 - Cryptomining on corporate hardware

`Medium` | T1496 Resource Hijacking | Windows

**What makes it malicious.** Mining is usually the visible symptom of an unpatched, internet-facing system already under someone else's control, so it matters beyond the wasted compute.

**What to look for.** Sustained maximum CPU or GPU usage by an unrecognised process, connections to mining pools on 3333/4444/5555/14444, stratum+tcp in command lines, or process names such as xmrig, nbminer, phoenixminer.

**What normal looks like.** Sustained full CPU comes from builds, rendering and analytics workloads on hosts provisioned for them.

**Where to look.** Sysmon 1, Sysmon 3, performance telemetry, DNS logs

**Detection logic.** `cmdline matches (xmrig|stratum\+tcp|--donate-level|nbminer|phoenixminer)|destination in mining_pool_list`

**False positives.** Legitimate compute-intensive work. The pool connections are the discriminator.
