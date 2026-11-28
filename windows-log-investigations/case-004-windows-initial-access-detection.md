# Case Study 004: Windows Event Log Investigation of Initial Access via RDP, Phishing, and USB

## 1. Case Overview

| Field | Details |
|---|---|
| Case ID | 004 |
| Investigation Type | Windows Event Log Analysis, Initial Access Detection |
| Analyst Role | SOC Level 1 Analyst |
| Environment | TryHackMe Windows Threat Detection 1 room, simulated activity |
| Tools Used | Windows Event Viewer with Windows Security logs and Sysmon logs on a dedicated lab Windows machine |
| Scenarios Reviewed | RDP brute force and breach, three phishing file cases, a phishing download and execution chain, and USB malware propagation |
| Final Classification | True Positive in every scenario |

## 2. Executive Summary

I investigated three common initial access techniques on a Windows host using only Windows event logs, the log source most SOC teams have available.

In the RDP scenario, the Administrator account was the most actively brute-forced user, and one external IP address successfully logged in over RDP. The logs also exposed the attacker's real workstation name. In the phishing scenarios, I examined three disguised files, traced a malicious shortcut to the URL it used to download a next stage payload, and reconstructed a full chain from a browser download to an archive extraction, process launch, and an attempted connection to a malicious domain. In the USB scenario, I followed a malicious executable run from a removable drive to the file it dropped on disk and the second USB drive it spread to.

Each scenario left clear evidence in the logs, which shows that careful event log review can detect initial access without any specialized tooling.

## 3. Evidence Details

**Note:** This case is based on a lab environment. All IP addresses, domains, and URLs are defanged.

### Initial Access via RDP

- **Most Brute-Forced Account:** Administrator
- **IP That Breached the Host (Logon Type 10):** `203[.]205[.]34[.]107`
- **Threat Actor Workstation Name:** DESKTOP-QNBC4UU

### Initial Access via Phishing

- **Case 1:** A file named `www.skype.com` that is actually an executable
- **Case 2:** A malicious LNK file that downloads its next stage from `hxxp://wp16[.]hqywlqpa[.]thm:8000/cgi-bin/f`
- **Case 3:** A double extension file named `best-cat.jpg.exe`
- **Downloaded File:** `C:\Users\Administrator\Downloads\top-cats.zip`
- **Extraction Folder:** `C:\Users\Administrator\Pictures`
- **Malware Process ID:** 5484
- **Malicious Domain Contacted:** `rjj[.]store`

### Initial Access via USB

- **File Launched by the User:** `E:\Open Sandisk 4GB USB.exe`
- **File Dropped by the Malware:** `C:\Users\Public\Documents\winupdate.exe`
- **Second USB Drive Infected:** `F:`

### Windows Event IDs Used

| Log Source | Event ID | Meaning | Use in these detections |
|---|---|---|---|
| Security | 4625 | An account failed to log on | Identifies brute force attempts and the targeted usernames |
| Security | 4624 | An account was successfully logged on | Shows successful logins; Logon Type 10 indicates an RDP session |
| Security | 4688 | A new process has been created | Shows which programs were executed and by which parent |
| Sysmon | 1 | Process creation | Detailed process launch information, including command line |
| Sysmon | 3 | Network connection | Outbound connections made by a process |
| Sysmon | 11 | File created | Files downloaded, extracted, or dropped to disk |
| Sysmon | 22 | DNS query | Domains a process attempted to resolve |

## 4. Indicators of Compromise (IOCs)

| Type | Indicator | Context |
|---|---|---|
| Account targeted | Administrator | Most actively brute-forced account |
| Attacker IP | `203[.]205[.]34[.]107` | Successfully logged in over RDP (Logon Type 10) |
| Attacker hostname | DESKTOP-QNBC4UU | Workstation name recorded in the logon event |
| Masquerading file | `www.skype.com` | Executable disguised with a URL-like name |
| Malicious URL | `hxxp://wp16[.]hqywlqpa[.]thm:8000/cgi-bin/f` | Next stage download location used by the malicious LNK |
| Double extension file | `best-cat.jpg.exe` | Executable disguised as an image |
| Downloaded archive | `C:\Users\Administrator\Downloads\top-cats.zip` | Delivery archive downloaded through the browser |
| Extraction path | `C:\Users\Administrator\Pictures` | Where the suspicious file was unarchived |
| Process ID | 5484 | Phishing malware process |
| Malicious domain | `rjj[.]store` | Domain the malware tried to connect to |
| USB executable | `E:\Open Sandisk 4GB USB.exe` | Malware launched from removable media |
| Dropped file | `C:\Users\Public\Documents\winupdate.exe` | Payload dropped to disk, named to resemble a Windows update |
| Infected drive | `F:` | Second USB drive the malware spread to |

## 5. Investigation Steps

### Step 1: Identify the Brute-Forced Account

I reviewed failed logon events (Security Event ID 4625) and counted the usernames being targeted.

**Finding:** The Administrator account was the most actively brute-forced user.

**Assessment:** Administrator is a default, well known account name, which makes it a primary target for automated password guessing by botnets scanning the internet for exposed RDP.

### Step 2: Find the Successful RDP Logon

I filtered successful logon events (Security Event ID 4624) for Logon Type 10, which represents a remote interactive session such as RDP.

**Finding:** The IP address `203[.]205[.]34[.]107` managed to log in over RDP.

**Assessment:** A successful remote logon from an external IP after heavy brute-force activity is a strong sign of a compromised account and initial access to the host.

### Step 3: Recover the Attacker's Workstation Name

I examined the details of the successful logon event.

**Finding:** The event recorded the workstation name DESKTOP-QNBC4UU.

**Assessment:** RDP clients can reveal the connecting machine's real hostname. The name follows the automatically generated pattern of a default Windows hostname, so it can be used to link other connection attempts from the same attacker even if the IP address changes.

### Step 4: Examine the Phishing Files

I took the role of an untrained user and opened the files in the three phishing case folders.

**Finding:** The `www.skype.com` file in Case 1 was actually an executable, and running it confirmed that. In Case 2, the malicious LNK file downloaded its next stage from `hxxp://wp16[.]hqywlqpa[.]thm:8000/cgi-bin/f`. In Case 3, the file was named `best-cat.jpg.exe`.

**Assessment:** All three rely on hiding what a file really is. The first uses a name that looks like a website address, the second uses a shortcut that quietly runs a download, and the third uses a double extension so the file appears to be an image. Windows hiding known file extensions makes these tricks more effective.

### Step 5: Reconstruct the Phishing Execution Chain

I reviewed the Security and Sysmon logs for a user who fell for the phishing attempt.

**Finding:** The user downloaded `C:\Users\Administrator\Downloads\top-cats.zip` through the web browser, unarchived it in `C:\Users\Administrator\Pictures`, and ran the file inside. The malware ran as process ID 5484 and tried to connect to `rjj[.]store`. File creation events (Sysmon Event ID 11) recorded the download and extraction, process creation events (Sysmon Event ID 1 and Security Event ID 4688) recorded the launch, and network and DNS events (Sysmon Event IDs 3 and 22) recorded the connection attempt.

**Assessment:** The logs show a complete chain from download to extraction, execution, and an outbound connection attempt. A process starting from a user-writable folder and immediately contacting an unknown domain is typical of malware beginning command and control.

### Step 6: Investigate the USB Infection

I reviewed process creation (Sysmon Event ID 1) and file creation (Sysmon Event ID 11) activity linked to removable drives.

**Finding:** The user launched `E:\Open Sandisk 4GB USB.exe`. The malware dropped `C:\Users\Public\Documents\winupdate.exe` and spread to the second USB drive, `F:`.

**Assessment:** The executable name mimics a prompt to open a drive, which encourages the user to run it. The dropped file is named to look like a Windows update and sits in a folder writable by all users. Copying itself to a second drive shows worm-like behavior that spreads through removable media.

### Step 7: Determine the Disposition

I correlated the RDP breach, the three phishing techniques and the execution chain, and the USB propagation.

**Decision:** Classify all three scenarios as true positive initial access, and recommend containment and remediation for each.

## 6. Analyst Verdict

**Classification:** True Positive for RDP compromise, phishing execution, and USB malware propagation.

**Severity Assessment:** High, because an external attacker gained access to an administrator account and malware both executed and spread.

**Justification:** The RDP logon from an external IP followed sustained brute forcing, the phishing malware executed and tried to reach a malicious domain, and the USB malware dropped a payload and replicated to another drive. Each had clear, independent evidence in the Windows event logs.

## 7. MITRE ATT&CK Mapping

| Tactic | Technique | Relevance to this case |
|---|---|---|
| Credential Access | T1110.001, Brute Force: Password Guessing | Botnet password guessing against the Administrator account |
| Initial Access | T1078, Valid Accounts | Successful logon with a guessed credential |
| Lateral Movement | T1021.001, Remote Services: Remote Desktop Protocol | RDP session from the external IP |
| Initial Access | T1566.001, Phishing: Spearphishing Attachment | Disguised files and archive delivered to the user |
| Execution | T1204.002, User Execution: Malicious File | User opened disguised executables and the LNK file |
| Defense Evasion | T1036.007, Masquerading: Double File Extension | `best-cat.jpg.exe` |
| Defense Evasion | T1036, Masquerading | `www.skype.com` and `winupdate.exe` use misleading names |
| Command and Control | T1105, Ingress Tool Transfer | LNK file downloads the next stage from a remote URL |
| Initial Access | T1091, Replication Through Removable Media | Malware copies itself to a second USB drive |

The mapping reflects the behavior observed in the logs and may be refined with further analysis.

## 8. Recommended Follow-up Actions

**RDP**
1. Block `203[.]205[.]34[.]107` and search logs for DESKTOP-QNBC4UU connecting from other IPs.
2. Reset the Administrator password and review the account for unauthorized changes.
3. Remove direct internet exposure of RDP, and require a VPN, multi-factor authentication, and Network Level Authentication.
4. Enforce account lockout and alert on repeated failed logons.

**Phishing**
5. Block `rjj[.]store` and the download URL at the proxy and DNS layers.
6. Isolate the affected host, terminate the malicious process, and remove the downloaded archive and extracted files.
7. Show file extensions by default so double extensions are visible to users.

**USB**
8. Remove `winupdate.exe` and scan both USB drives, then isolate the affected host.
9. Restrict or monitor removable media and disable autorun.

**General**
10. Preserve the logs and document the outcome.

## 9. Lessons Learned

Windows event logs alone are enough to detect and reconstruct several types of initial access. Each technique leaves different traces: failed and successful logon events for RDP, process creation and file activity for phishing and USB malware.

Knowing which event ID answers which question made the investigation much faster. Failed logons point to brute forcing, a successful logon with Logon Type 10 identifies an RDP session, and process and file events show what ran and what was dropped. Combining the Windows Security log with Sysmon gave a fuller picture, since Security events show who logged in while Sysmon shows which processes, files, and connections followed.

The cases also showed how much attackers rely on disguise, through hidden extensions, misleading names, and convincing file names. Checking what a file really is, and where it came from, is as important as reading its name.

## 10. Training Disclaimer

This case study documents a simulated educational exercise from a TryHackMe room. It does not represent a real-world incident or professional SOC employment experience.