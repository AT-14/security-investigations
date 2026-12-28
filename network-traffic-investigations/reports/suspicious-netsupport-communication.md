# Investigation Report #2 — Suspicious NetSupport-Related HTTP Communication

**Case:** February 28, 2026 Traffic Analysis Exercise  
**Category:** Network forensics / suspected command-and-control activity  
**Tool:** Wireshark  
**Source:** [Malware-Traffic-Analysis.net](https://www.malware-traffic-analysis.net/2026/02/28/index.html)  
**Scope:** Blind PCAP investigation of network traffic; no endpoint artifacts examined

## 1. Investigation Summary

A Windows workstation, `10.2.28.88`, exchanged repeated HTTP POST requests with `45.131.214.85` over TCP port 443. The traffic used the User-Agent `NetSupport Manager/1.3` and contained fields including `CMD=POLL`, `CMD=ENCD`, and `DATA`. The server also returned command-like fields and opaque data in HTTP responses.

The workstation made a separate HTTPS connection associated with `www.fmcsa.dot.gov` shortly before the first recorded POST request. Later, it received HTTP partial-content responses from another external address. Neither connection has been shown to cause or support the suspected C2 activity.

**Assessment:** The repeated NetSupport-related communication is consistent with suspected command-and-control activity. The PCAP does not establish the initial infection vector, the meaning of the opaque payloads, remote command execution, or data exfiltration.

## 2. Affected Workstation

| Attribute | Value | Evidence / qualification |
|---|---|---|
| IP address | `10.2.28.88` | Source of observed network requests |
| MAC address | `00:19:d1:b2:4d:ad` | Reported from packet inspection; retain supporting frame reference |
| Hostname | `DESKTOP-TEYQ2NR` | Reported from network analysis; exact attribution packet not recorded here |
| AD domain | `EASYAS123.TECH` | Kerberos realm and DNS/LDAP context |
| Kerberos client principal | `BROLF` | Client principal observed in Kerberos fields; full name unknown |
| Directory server | `10.2.28.2` | DNS, LDAP, and Kerberos traffic consistent with AD services |
| Suspected C2 destination | `45.131.214.85:443` | Repeated HTTP POST and server-response traffic |

The hostname and MAC association remain provisional because supporting packet references were not recorded. `EASYAS123.TECH` is the domain, not the user's full name.

## 3. Evidence Timeline

**Dates:** February 28–March 1, 2026. **Time basis:** Wireshark-displayed timestamps; time zone not verified. Times below are rounded to seconds.

| Time | Packet | Observation |
|---|---:|---|
| Feb 28, 19:55:50 | 1354–1356 | DNS queries and response for `www.fmcsa.dot.gov`, resolving through CDN aliases to `23.64.147.24` |
| Feb 28, 19:55:50 | 1357 | TCP SYN from `10.2.28.88` to `23.64.147.24:443` |
| Feb 28, 19:55:51 | 1365 | TLS ClientHello with SNI `www.fmcsa.dot.gov` |
| Feb 28, 19:55:51 | 1383–1388 | TLS application data exchanged with `23.64.147.24` |
| Feb 28, 19:55:51 | 2636 | SYN-ACK from `45.131.214.85:443` to workstation |
| Feb 28, 19:55:51 | 2638 | First recorded HTTP POST to `45.131.214.85/fakeurl.htm`, containing `CMD=POLL`, `INFO=1`, `ACK=1` |
| Feb 28, 19:55:51 | 2639 | HTTP 200 response from `45.131.214.85`; inspected stream includes `CMD=ENCD`, `ES=1`, and opaque `DATA` |
| Feb 28, 19:55:51 onward | 2640 and later | Further HTTP POST requests with command-like fields and changing opaque data |
| Feb 28, 23:18:22 | 12963 | First noted packet in separate HTTP partial-content transfer involving `23.218.232.148:80` |
| Feb 28, 23:20:12 | 14181 | Last noted packet in that transfer |
| Mar 1, 00:16:28 | 15500 | Last noted packet associated with the suspected C2 communication |

The HTTPS and C2 connections occurred close together, but the PCAP evidence reviewed does not show that one caused the other. The timestamp of the first C2 POST should not be interpreted as the beginning of the infection.

## 4. Attack Analysis

### 4.1 HTTPS Connection to `www.fmcsa.dot.gov`

The workstation resolved `www.fmcsa.dot.gov` and connected to `23.64.147.24:443`. Wireshark shows a TLS ClientHello with that SNI and later encrypted application data. The content of this HTTPS exchange was not recovered or identified.

The domain is associated with a legitimate U.S. government website and uses CDN infrastructure. Its appearance in the capture is not, by itself, evidence of malicious activity or an infection source.

![Figure 1 — HTTPS connection to 23.64.147.24](../images/01-https-connection.png)

*Figure 1 — DNS, TCP, and TLS evidence for the connection to `23.64.147.24`.*

### 4.2 NetSupport-Related HTTP Communication

The workstation sent HTTP POST requests to `hxxp://45.131.214.85/fakeurl.htm` over TCP port 443. The traffic was HTTP despite using a port commonly associated with HTTPS. The observed User-Agent was `NetSupport Manager/1.3`.

The first inspected POST included:

```text
CMD=POLL
INFO=1
ACK=1
```

The server returned HTTP 200 responses with fields such as:

```text
CMD=ENCD
ES=1
DATA=<opaque data>
```

Later requests repeated similar structures while the `DATA` contents varied. These observations support automated, bidirectional communication consistent with NetSupport-related remote-control or C2 behavior. They do not reveal the specific instructions or prove that commands were executed. The encryption algorithm, including whether DES was used, was not established.

A SYN-ACK is visible before the first POST. This is part of a separate TCP connection to `45.131.214.85`, not a continuation of the HTTPS connection to `23.64.147.24`.

![Figure 2 — TCP SYN-ACK and initial HTTP POST exchange](../images/02-tcp-connection-analysis.png)

*Figure 2 — TCP handshake and first HTTP POST exchange with `45.131.214.85`.*


![Figure 3 — Repeated NetSupport C2 communication](../images/03-c2-communication.png)


*Figure 3 — Repeated NetSupport-related HTTP POST requests and opaque payload data.*

### 4.3 Separate HTTP Partial-Content Transfer

Between 23:18:22 and 23:20:12, the workstation communicated with `23.218.232.148:80`. The inspected HTTP stream included `206 Partial Content` responses to ranged requests, a `Microsoft BITS/7.8` User-Agent, and a Microsoft-associated delivery hostname. One response identified its content type as `application/x-chrome-extension`.

This supports a partial resource transfer, not a conclusion that a malicious payload was delivered. No connection to the suspected C2 activity has been demonstrated.

![Figure 4 — HTTP partial-content transfer](../images/04-http-partial-content.png)


*Figure 4 — HTTP requests and partial-content transfer.*

![Figure 5 — Additional HTTP transfer and response details](../images/05-http-transfer-response.png)

*Figure 5 — Additional HTTP transfer evidence and response details.*

### 4.4 Active Directory Traffic

The capture also includes LDAP discovery activity and a Kerberos service-ticket request associated with client principal `BROLF` in realm `EASYAS123.TECH`. The requested service principal was `ldap/easyas123-dc.easyas123.tech`. The observed LDAP RootDSE queries requested directory-service configuration attributes rather than a user's full name.

This is consistent with routine domain activity. The available evidence does not connect it to the suspected C2 traffic.

## 5. Network Indicators

| Indicator | Observed role | Qualification |
|---|---|---|
| `45.131.214.85` | Repeated NetSupport-related HTTP communication | Strong suspected C2 lead; malicious reputation reported from VirusTotal but not independently documented in report |
| `hxxp://45.131.214.85/fakeurl.htm` | HTTP POST destination | Observed in packet capture |
| `NetSupport Manager/1.3` | HTTP User-Agent | Observed; User-Agent alone does not verify installed software |
| `23.64.147.24` | HTTPS destination | SNI `www.fmcsa.dot.gov`; malicious role not established |
| `www.fmcsa.dot.gov` | TLS SNI and DNS lookup | Not established as malicious |
| `23.218.232.148` | HTTP partial-content transfer | Malicious role not established |
| `msedge.b.tlu.dl.delivery.mp.microsoft.com` | HTTP Host header in inspected ranged transfer | Microsoft-associated delivery hostname; role beyond transfer unverified |

Other Microsoft-related domains seen during triage were not shown to be part of the suspicious communication and are not classified as malicious indicators.

## 6. MITRE ATT&CK Mapping

| Technique | ID | Evidence and qualification |
|---|---|---|
| [Application Layer Protocol: Web Protocols](https://attack.mitre.org/techniques/T1071/001/) | T1071.001 | Repeated HTTP POST polling and bidirectional command-like messages; consistent with suspected C2 |
| [Remote Access Software](https://attack.mitre.org/techniques/T1219/) | T1219 | NetSupport-related User-Agent and protocol fields suggest remote-access tooling; actual installation or unauthorized use not confirmed |

No exfiltration or execution technique is mapped as confirmed because the necessary evidence was not observed.

## 7. Findings and Limitations

**Supported findings:** The workstation exchanged repeated HTTP requests and responses with `45.131.214.85`, using NetSupport-related identifiers and opaque data. It also made an separate HTTPS connection with no established link and a later HTTP partial-content transfer. Kerberos and LDAP traffic supports normal directory interaction.

**Limitations:** The initial infection vector is unknown. The opaque payloads were not decoded, and their encryption method is unverified. The PCAP does not prove command execution, data theft, or persistence. Endpoint process logs, file evidence, EDR telemetry, and authorized-software records would be needed to assess host impact. Wireshark display time zone and some workstation-attribution packet references remain unverified.

## 8. Recommended SOC Response

1. **Escalate** the NetSupport-related traffic as a high-priority suspected C2 case for investigation.
2. **Check authorization:** Determine whether NetSupport Manager is approved on `DESKTOP-TEYQ2NR` and identify the process responsible for the traffic.
3. **Review endpoint evidence:** Correlate process creation, network connections, files, scheduled tasks, services, and EDR alerts around the observed period.
4. **Scope exposure:** Search DNS, proxy, firewall, and EDR logs for other hosts communicating with `45.131.214.85` or using the same HTTP pattern.
5. **Consider containment** through the approved incident-response process if endpoint evidence or risk assessment supports it; preserve relevant evidence first.
6. **Document uncertainty:** Do not label the HTTPS or partial-content transfers malicious without additional evidence.

## 9. Conclusion

The main finding is sustained HTTP communication between `10.2.28.88` and `45.131.214.85`, using NetSupport-related identifiers, polling fields, and changing opaque payloads. This is consistent with suspected command-and-control activity and warrants escalation. The capture does not establish how the activity began or whether commands were executed or data was exfiltrated.

---

**Dataset:** [February 28, 2026 Traffic Analysis Exercise](https://www.malware-traffic-analysis.net/2026/02/28/index.html)  
**Investigation type:** Blind PCAP investigation  
**Publication note:** This report reflects the independent investigation before reviewing the exercise background or answers. Supporting screenshots are included; attribution and capture time-zone limitations are retained.
