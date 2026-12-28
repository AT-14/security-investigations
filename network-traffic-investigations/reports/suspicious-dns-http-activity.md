# Investigation Report #1 — Suspicious DNS/HTTP Activity

**Case:** January 22, 2025 Traffic Analysis Exercise  
**Category:** Network forensics / suspected malware infection  
**Tool:** Wireshark  
**Source:** [Malware-Traffic-Analysis.net](https://www.malware-traffic-analysis.net/2025/01/22/index.html)  
**Scope:** PCAP investigation and static analysis of scripts recovered from HTTP traffic

## 1. Investigation Summary

A Windows workstation communicated with a suspicious domain associated with suspected Google Authenticator impersonation and subsequently retrieved a VBScript payload from `5.252.153.241`. The VBScript contained instructions to launch hidden PowerShell and retrieve an obfuscated PowerShell script. The capture shows the follow-on HTTP download, repeated polling requests, delivery of a second-stage PowerShell script, and additional file transfers.

The second-stage code was designed to download files into `C:\ProgramData\huo` and create a Startup-folder shortcut to `TeamViewer.exe`. The client later sent an HTTP request reporting `startup shortcut created` and `status = success`.

**Assessment:** The evidence strongly supports malicious payload delivery and C2 activity, with client-reported Startup persistence. The PCAP does not independently prove that the shortcut remained on disk or that the executable later ran.

## 2. Affected Workstation

| Attribute | Value | Evidence |
|---|---|---|
| IP address | `10.1.17.215` | HTTP and other traffic |
| MAC address | `00:d0:b7:26:4a:74` | ARP association |
| Hostname | `DESKTOP-L8C5GSJ` | NBNS registration |
| Username | `shutchenson` | Reported during investigation; packet-level attribution not documented |
| Primary C2 address | `5.252.153.241` | HTTP payload delivery and polling |

ARP and NBNS support the IP/MAC/hostname association. The username should be treated as unverified until its evidence source is recorded.

![ARP IP-to-MAC association and NBNS workstation registration](../images/01-victim-identification.png)

*Figure 1 — Combined ARP and NBNS evidence identifying the workstation.*

## 3. Evidence Timeline

**Date:** January 22, 2025. **Time basis:** Wireshark-displayed capture timestamps; display time zone was not verified. Times below are rounded to seconds.

| Time | Packet | Observation |
|---|---:|---|
| 19:44:56 | 19 | NBNS registration for `DESKTOP-L8C5GSJ` from `10.1.17.215` |
| 19:45:35 | 2381 | TLS ClientHello to `82.221.136.26` with SNI `authenticatoor.org` |
| 19:45:56 | 5031 | HTTP GET for `/api/file/get-file/264872` to `5.252.153.241` |
| 19:45:56 | 5033 | HTTP 200 response delivering the initial script |
| 19:45:58 | 5063 | HTTP GET for `/api/file/get-file/29842.ps1` |
| 19:45:58 | 5071 | HTTP 200 response delivering obfuscated PowerShell |
| 19:45:58 | 5073 | HTTP request to `/1517096937` |
| 19:46:04 | 7299 | Repeated HTTP polling; associated responses include HTTP 404 |
| 19:47:01 | 8002 | HTTP GET for `/api/file/get-file/TeamViewer` |
| 19:59:46 | 19302 | TCP connection from victim to `45.125.66.32` |
| 20:00:13 | 23420 | TCP connection from victim to `45.125.66.252` |

A later HTTP response contained the second-stage script and the stream also contained a client status request reporting successful shortcut creation. Exact packet numbers and capture timestamps for those events have not been documented, so they are not assigned invented timeline entries.

## 4. Attack Analysis

### 4.1 Initial Script Delivery

The workstation requested `/api/file/get-file/264872` from `5.252.153.241`. The HTTP 200 response contained VBScript that uses `Wscript.Shell` to launch `cmd.exe` and PowerShell with `-NoProfile` and `-WindowStyle Hidden`. It also references the legitimate Azure website, potentially as a distraction.

The VBScript instructs PowerShell to retrieve `29842.ps1` using `System.Net.WebClient.DownloadString()` and execute the returned text with `Invoke-Expression` (`iex`). The later request for `29842.ps1` supports progression to this stage, although the PCAP is not direct process-execution telemetry.

![Initial VBScript delivered over HTTP](../images/02-initial-payload.png)

*Figure 2 — HTTP 200 response containing the VBScript downloader.*

### 4.2 Obfuscated PowerShell and C2 Polling

The HTTP response to `/api/file/get-file/29842.ps1` contained an obfuscated PowerShell script. It reconstructs strings by removing extra characters, decodes Base64 data as UTF-8, and passes the decoded text to `iex`.

Static inspection of the decoded logic indicated that it was designed to retrieve the C: drive serial number, append that identifier to a C2 URL path, repeatedly request instructions, and execute returned PowerShell code. The capture contains repeated HTTP requests to `5.252.153.241`, including HTTP 404 responses, at intervals broadly consistent with five-second polling.

![Obfuscated PowerShell in HTTP response](../images/03-obfuscated-powershell.png)

*Figure 3 — HTTP response containing the obfuscated first-stage PowerShell script.*

![Repeated HTTP polling requests and responses](../images/04-c2-communication.png)

*Figure 4 — Repeated C2 polling requests; some responses returned HTTP 404.*

### 4.3 Second-Stage Downloads and Startup Persistence

A later HTTP response contained PowerShell functions named `Download-Files`, `Create-Shortcut`, and `Invoke-Startup`. The code was designed to create `C:\ProgramData\huo`, download additional files, and create a shortcut in the current user's Startup folder.

| Filename | Intended location |
|---|---|
| `TeamViewer.exe` | `C:\ProgramData\huo` |
| `Teamviewer_Resource_fr.dll` | `C:\ProgramData\huo` |
| `TV.dll` | `C:\ProgramData\huo` |
| `pas.ps1` | `C:\ProgramData\huo` |

The shortcut `TeamViewer.lnk` was configured to point to `C:\ProgramData\huo\TeamViewer.exe`. This would allow Windows to attempt execution at user logon if the shortcut and target file were present. The HTTP stream showed successful responses for at least the `TeamViewer` and `Teamviewer_Resource_fr` downloads. The functionality of these binaries was not established.

![Second-stage PowerShell download and persistence functions](../images/05-second-stage-persistence.png)

*Figure 5 — Recovered PowerShell instructions for downloading files and creating Startup-folder persistence.*

### 4.4 Client Status Reporting

The recovered script includes a `Send-Log` function that appends a status string to a C2 URL using the `?k=` query parameter. The capture contains a request reporting:

`message = startup shortcut created; status = success;`

This is evidence that the client **reported** successful shortcut creation. It is not independent filesystem verification of persistence.

![Client status-reporting request in HTTP stream](../images/06-downloads-and-status.png)

*Figure 6 — Client-reported successful shortcut creation in the HTTP request.*

## 5. Network Indicators

| Indicator | Observed role | Confidence |
|---|---|---|
| `5.252.153.241` | Script delivery, HTTP polling, additional payload transfers | High |
| `authenticatoor.org` | Suspicious domain in TLS SNI | High for observed SNI |
| `82.221.136.26` | TLS destination associated with that SNI | High for observed association |
| `45.125.66.32` | Additional TLS communication with victim | Connection confirmed; role unknown |
| `45.125.66.252` | Additional TLS communication with victim | Connection confirmed; role unknown |
| `29842.ps1` | Obfuscated PowerShell payload | High |
| `TeamViewer.exe` | Additional downloaded executable referenced by persistence script | High for transfer and script reference |

The capture shows substantial traffic to `45.125.66.32` and later traffic to `45.125.66.252`, but does not independently prove attacker ownership or a C2 infrastructure change.

![TLS ClientHello with SNI authenticatoor.org](../images/07-suspicious-domain.png)

*Figure 7 — TLS ClientHello to `82.221.136.26` showing SNI `authenticatoor.org`.*

## 6. MITRE ATT&CK Mapping

| Technique | ID | Evidence and qualification |
|---|---|---|
| [User Execution: Malicious File](https://attack.mitre.org/techniques/T1204/002/) | T1204.002 | Suggested by the exercise scenario; user action not independently established by the PCAP |
| [Command and Scripting Interpreter: PowerShell](https://attack.mitre.org/techniques/T1059/001/) | T1059.001 | PowerShell execution instructions in recovered scripts; follow-on HTTP request observed |
| [Command and Scripting Interpreter: Visual Basic](https://attack.mitre.org/techniques/T1059/005/) | T1059.005 | Initial VBScript payload recovered from HTTP response |
| [Obfuscated Files or Information](https://attack.mitre.org/techniques/T1027/) | T1027 | Base64 and junk-character obfuscation in PowerShell |
| [Ingress Tool Transfer](https://attack.mitre.org/techniques/T1105/) | T1105 | HTTP delivery of scripts and additional payloads |
| [Application Layer Protocol: Web Protocols](https://attack.mitre.org/techniques/T1071/001/) | T1071.001 | Repeated HTTP polling and delivery of additional instructions |
| [Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder](https://attack.mitre.org/techniques/T1547/001/) | T1547.001 | Startup shortcut creation logic and client-reported success; endpoint confirmation unavailable |

These mappings describe observed traffic and recovered script behavior. They are not all independently validated as successful endpoint actions.

## 7. Findings and Limitations

**Supported findings:** The workstation retrieved the VBScript and PowerShell payloads; communicated repeatedly with the C2 server; received further PowerShell instructions; transferred additional files; and reported successful Startup shortcut creation.

**Limitations:** The PCAP does not independently confirm that every file was written to disk, that the shortcut remained present, that `TeamViewer.exe` ran, or what the downloaded executable and DLLs did. It also cannot establish whether the additional TLS destinations were malicious. Endpoint logs, EDR data, and filesystem evidence would be needed to determine full impact.

## 8. Recommended SOC Response

1. **Escalate** as a high-priority suspected endpoint compromise, based on the observed payload and C2 activity.
2. **Preserve evidence and seek authorized containment** of `DESKTOP-L8C5GSJ`, including isolation if appropriate under incident-response procedures.
3. **Check persistence locations:** `C:\ProgramData\huo` and the current user's Startup folder.
4. **Review endpoint telemetry:** PowerShell, process creation, file creation, and EDR records for execution and persistence confirmation.
5. **Scope other hosts** for connections to `5.252.153.241` and matching download/polling patterns; assess the other IPs before labeling them malicious.
6. **Block or monitor confirmed malicious infrastructure** according to organizational policy and document follow-up results.

## 9. Conclusion

The network evidence documents a multi-stage malicious delivery chain: suspicious website contact, VBScript delivery, obfuscated PowerShell retrieval, repeated C2 polling, additional payload transfers, and client-reported Startup persistence. The evidence strongly supports a likely endpoint compromise, but the actual filesystem state, subsequent executable execution, and full impact remain unverified without endpoint telemetry.

---

**Dataset:** [January 22, 2025 Traffic Analysis Exercise](https://www.malware-traffic-analysis.net/2025/01/22/index.html)  
**Investigation type:** Guided PCAP investigation  
**Publication note:** This report contains analysis of a public training capture. Screenshots document network evidence; no extracted executable payloads are included.
