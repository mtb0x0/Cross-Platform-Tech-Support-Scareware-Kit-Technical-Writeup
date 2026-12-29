# Cross-Platform Tech Support Scareware Kit: Technical Write-up

Threat intelligence case study of a browser-based technical support scam that impersonates Apple and Microsoft, with related captures across eight cloud hosting categories.

| Report metadata | Detail |
| --- | --- |
| Report ID | CTI-2026-1218 |
| Analysis dates | 18–19 December 2026; detection engineering 29 December 2026 |
| Archived sighting range | 26 December 2025–18 December 2026 |
| Evidence | Archived urlscan results, supplied script bodies, a sandbox report and packet capture, VirusTotal screenshots, and researcher-reported initial exposure and antivirus screening of the original visitor’s device |
| Status date | Infrastructure observations as of 19 December 2026; not a current availability assessment |
| Time convention | UTC scanner timestamps unless stated otherwise |

**Handling note.** This is a sanitized public write-up. It omits callback phone numbers, the full private hostname register, account identifiers, victim details and private reporting receipts. The [public detections](detections/) include only the previously published archive-backed hostname subset. [Public IOC exports](iocs/) are available in CSV, STIX 2.1 and MISP formats, restricted to historical hunting indicators; formal platform validation remains pending. The toolkit code analysis used captured response bodies; no callback calls were made. Do not visit live suspect pages, execute captured code or call callback numbers.

Companion article on Medium: [One Fake Apple Alert, Eight Hosting Services: Inside a Cross-Platform Tech Support Scareware Kit](https://medium.com/@mtb0/one-fake-apple-alert-eight-hosting-services-inside-a-cross-platform-tech-support-scareware-kit-2826bacdf529).

## Table of contents

- [Summary](#summary)
- [Encounters](#encounters)
  - [Apple variant](#apple-variant)
  - [Initial exposure and endpoint screening](#initial-exposure-and-endpoint-screening)
  - [Windows variant](#windows-variant)
- [Technical analysis](#technical-analysis)
  - [MITRE ATT&CK (assessed)](#mitre-attck-assessed)
- [What was not found](#what-was-not-found)
- [Campaign scope and clusters](#campaign-scope-and-clusters)
- [Infrastructure and takedown status](#infrastructure-and-takedown-status)
- [Indicators](#indicators)
  - [Machine-readable IOC exports](#machine-readable-ioc-exports)
  - [Script hashes (SHA-256 of archived responses)](#script-hashes-sha-256-of-archived-responses)
  - [Image leads (discovery pivots only)](#image-leads-discovery-pivots-only)
  - [Page and URL patterns](#page-and-url-patterns)
  - [Do not block](#do-not-block)
  - [Leads, not indicators](#leads-not-indicators)
- [Detection and hunting guidance](#detection-and-hunting-guidance)
  - [Detection rules for defenders](#detection-rules-for-defenders)
  - [Offline detection validation](#offline-detection-validation--29-december-2026)
  - [Hunting and triage](#hunting-and-triage)
- [Response guidance](#response-guidance)
- [Confidence, limitations and open questions](#confidence-limitations-and-open-questions)
- [Timeline](#timeline)
- [Source discrepancies reconciled](#source-discrepancies-reconciled)
- [Contributing and contact](#contributing-and-contact)
- [License](#license)

## Summary

**Assessment:** The evidence supports a browser-based social engineering toolkit reused across multiple hosting environments. It supports code-lineage and infrastructure observations, not a single-operator attribution. No native malware, persistence, command and control or data theft was identified in the reviewed evidence; this does not establish the absence of unobserved activity.

**Defensive priority:** correlate the historical web indicators with follow-on activity before assessing compromise. Avoid blocking shared cloud infrastructure or general-purpose providers on the strength of a shared artifact.

| Judgment | Confidence |
| --- | --- |
| The original page impersonated Apple support and urged the visitor to call a toll-free number | High |
| The same kit is reused across Laravel Cloud, Azure Container Apps, Laravel Forge and Vultr (Cluster A) | High for code reuse |
| Microsoft-themed variants share code and tracking settings across Workers, Front Door, Pages, Blob Storage and Forge (Cluster B) | High for code reuse |
| A common operator controls the related sites | Not established |
| Native malware, persistence, C2 or data theft | No evidence observed |
| Compromise of the original visitor's device | No detections in reported quick antivirus scans; compromise remains undetermined |
| Delivery route | Accidental link navigation reported; originating URL, referral mechanism and redirect chain unverified |

**Evidence scope:** 22 archived captures analyzed (21 scored malicious, 1 non-malicious comparison), 19 landing hostnames, 21 distinct effective URLs and eight hosting categories. The 357-day span is the first-to-last archived sighting, not continuous operation. These are sample counts, not a campaign-wide estimate.

## Encounters

### Apple variant

A full-screen page styled as the "Apple Smart Protection Center" claimed access was blocked, named two disk images (system-log.dmg, activities-logs.dmg) as text, and told the user to call a number supplied in a URL parameter. The browser's full-screen notice revealed a Laravel Cloud hostname.

- urlscan (18 Dec, 16:08:10 UTC): malicious, score 100, category phishing, brand "consumer tech support scam". 18 final requests, all to one host, one Cloudflare challenge POST, one partial audio response.
- VirusTotal, exact URL: 0/93 at 15:54 UTC, 1/93 (Netcraft) by 18:09 UTC.
- Sandbox (Windows 10 build 19044, Edge 133, 60 s): same host, path and parameter reproduced.

### Initial exposure and endpoint screening

**Researcher clarification, 29 December 2026.** The visitor inadvertently followed a link while browsing and reached the original scareware page. The originating URL and complete redirect chain were not captured. The visitor did not call the displayed number or grant remote access; they handed the device to the researcher for remediation. The researcher reports running quick scans with Malwarebytes and AVG Antivirus, both with no detections. Original scan logs and comprehensive forensic evidence are not available for review, and the device is unavailable for further examination. The precise scan time and settings were not recorded. These results are limited endpoint screening, not proof that the device was free of malware or persistence. Original endpoint compromise remains undetermined.

### Windows variant

Two Cloudflare Workers hosts displayed a Microsoft 365 "Safety Services" dialog claiming track(2).dll was unsafe and listing supposed loss of credentials and files. The callback field showed only a plus sign (parameter missing). A 21.6 s recording includes a voice urging a call and warning against shutdown.

## Technical analysis

The code findings in this section come from static review of captured response bodies. No captured script was executed as part of that static review. The Apple mainContent.js, custom.js and javascriptfile2.js bodies were authenticated by matching their SHA-256 to the recorded urlscan response digests.

| Behavior | Mechanism | Limit |
| --- | --- | --- |
| Callback number | mainContent.js reads bcda with URLSearchParams and writes it as text into three elements sharing one class. javascriptfile2.js stores the same value in a global and targets a different class with no match in the supplied markup | Display path verified; second script has no visible effect here |
| Fake alert | Disk-image names and block claim are fixed strings. Buttons link to page fragments | No local scan |
| Full screen and audio | custom.js registers one click listener on window. It never checks the target. Any click requests full screen on the document root and calls play() on an audio element (alert-en.mp3). ended triggers another play() | Photo shows full screen but not the triggering click |
| Keyboard | Requests keyboard lock for Escape and Space where supported; a listener tries to cancel keydown defaults | Success not measured |
| Exit handler (Apple) | beforeunload in mainContent.js calls a hidden routine before requesting the leave prompt. Decoded Base64 yields a 161-byte worker and a 1,748-byte launcher that repeatedly creates background workers; each runs a continuous arithmetic loop and posts progress messages | Attempt only. No upload, installer or remote access action in the decoded text |
| Exit handler (Windows) | beforeunload and unload handlers in javascriptfile1.js reopen the page, schedule navigation and create workers from in-memory scripts. Both loops have a nominal ceiling of one trillion | Code constant; execution not measured |
| OS routing | A Laravel root reads the user agent, stores bcda, forwards macOS, Android and iOS to distinct paths. Windows, Linux and unknown share a fallback. A missing parameter can make trim() fail before navigation | Delivery not verified |
| Cloudflare challenge frame | Inline code creates a hidden one-pixel iframe loading Cloudflare's challenge script (43,503 bytes, SHA-256 6091f5bbb47a36e4ee369a1d200f6408e80e8f46486dc2d8187cb3aeeb7d8b73) | Benign; exclude from clustering |
| jQuery | Obfuscated 3.7.1. 437,209 bytes in the matching paste (437,207 in scan metadata). 25,723 _0x identifiers occupy 230,950 bytes (52.8%). 2,552-entry string table | No scam behavior found; upstream equivalence unverified |
| Bootstrap | Reports 5.0.2; 201,941 bytes; differs from the official file. 1,656-entry string table, 12 recognizable components | No scam behavior found |

### MITRE ATT&CK (assessed)

- Observed: [Impersonation (T1656)](https://attack.mitre.org/techniques/T1656/) through Apple and Microsoft support branding, and [Obfuscated Files or Information (T1027)](https://attack.mitre.org/techniques/T1027/) in captured JavaScript. The mapping describes the observed techniques; the purpose of the obfuscated library code remains unverified.
- Assessed attempt: [Endpoint Denial of Service (T1499)](https://attack.mitre.org/techniques/T1499/) through CPU-intensive workers. Impact was not measured.
- Hypothesis only: [Malvertising (T1583.008)](https://attack.mitre.org/techniques/T1583/008/), based on advertising identifiers on other clusters.
- Not established: [Drive-by Compromise (T1189)](https://attack.mitre.org/techniques/T1189/), [User Execution: Malicious File (T1204.002)](https://attack.mitre.org/techniques/T1204/002/), C2, exfiltration. Do not tag these on the basis of a scam page or ordinary telemetry.

## What was not found

| Question | Result |
| --- | --- |
| Download or installer | None in the urlscan result; no Content-Disposition on the page's final responses; meta.processors.download absent. Scan button behavior not tested live |
| Sandbox drops | 166 dropped-file rows, all attributed to Edge; 156 under scoped extension install directories. None end in .exe, .dll, .msi or .dmg |
| One-byte temp file | A single ASCII period (0x2E), SHA-256 cdb4ee2aea69cc6a83331bbe96dc2caa9a299d21329efb0336fc02a82e1839a8, found twice under different names. Offline test against all 256 single-byte values. Exclude from IOCs |
| Sandbox process tree | No shell, installer or malicious child process. 28 HTTP rows to the suspect host all came from an Edge network utility process |
| Sandbox verdict labels | "No threats" does not negate the scam. A T1204.002 label is a sandbox tag without a malicious file behind it |
| Network | Packet capture: 6 TCP connections to the shared Cloudflare IP with matching TLS server name. No evidence of periodic beaconing. Encrypted content not visible |
| Exfiltration | Only target-origin POST is a Cloudflare challenge call with a 200 and zero-byte response. Body not supplied |
| Windows lab capture | No displayed packet ties a download to Scan. Edge History not examined |
| Original device | Researcher-reported Malwarebytes and AVG quick scans returned no detections; no call or remote access reported. No comprehensive forensic examination; compromise remains undetermined |

## Campaign scope and clusters

Pivoting on response hashes in urlscan archives:

| Cluster | Services | Shared evidence | Notes |
| --- | --- | --- | --- |
| A | Laravel Cloud, Azure Container Apps, Laravel Forge, Vultr Object Storage | custom.js, javascriptfile2.js, two images (8 captures share both script hashes) | mainContent.js differs per service; lineage rather than identical sites |
| B | Workers, Front Door, Pages, Azure Blob, Forge | custom.js (8 captures share the exact hash), five images, analytics and chat settings | Earliest 26 Dec 2025. Subgroups: B-1 historical Microsoft Security code and media; B-2 "Website-Services" variant (59 indexed records); B-3 three Workers hosts sharing a namespace, custom JS, one third-party tracking script, four GA IDs and one Ads ID |
| C | Azure Blob | One shared image; different scripts | Low confidence |

Additional notes:

- Two separate Workers namespaces appear. Three hosts in one namespace share account-level naming and, for two of them, a callback value (moderate confidence, same account). Three hosts in another namespace form B-3. The two namespaces are not linked.
- A shared Plausible analytics script and configured domain appears on Front Door, Pages and one Forge capture. The Forge script differs. The configured domain also belongs to an apparently ordinary online store; its involvement is unverified, and it should not be blocked or accused.
- A shared chat widget (4 captures, 3 hosts) appeared between 7 Apr and 10 May. No human chat was observed.
- Azure Container Apps environment: 157 scans across 150 hostnames between 8 and 31 Oct, 41 naming families consistent with batch provisioning. 130 pages were unavailable and only 23 had support-themed titles, so unavailability does not prove prior malicious content.
- Search counts: Cluster B custom.js search 189 indexed (analytics union 102 records, 70 distinct domains, 29 Apr to 16 Dec, 231 days). Image searches indexed 2,268 and 2,378 but returned 100 each. These are search metadata and discovery pivots, not verified sites.

Shared code is not shared ownership. Templates can be copied or distributed.

## Infrastructure and takedown status

Historical status of the 24-entry host register on 19 December 2026 (UTC), based on 20 observations:

| Provider | Hosts | Observation |
| --- | --- | --- |
| Laravel Cloud | 3 | Original host disabled per Laravel; others: 404 at root, blank root with routing code |
| Cloudflare Workers | 6 | Four show a Cloudflare phishing warning; two still rendered the Microsoft scareware |
| Laravel Forge | 5 | SmartScreen warning, a 451 screen, TLS error 525, DNS lookup failures without a final answer |
| Azure Blob Storage | 3 | DNS lookup failures without a final answer |
| Azure Container Apps | 4 | Unverified; only the parent environment was checked |
| Azure Front Door | 1 | Configuration unavailable at root |
| Cloudflare Pages | 1 | DNS lookup failure without a final answer |
| Vultr Object Storage | 1 | NoSuchBucket; scope blocks to the bucket and path, not the shared hostname |

A root 404, a DNS error or a TLS failure each describe one observation and do not prove permanent removal. They cannot establish a campaign-wide takedown rate.

Reports were submitted on 18 Dec to hosting, analytics and chat providers, Apple and the FBI IC3. Laravel replied that it disabled the reported domain; Tawk.to confirmed action without naming assets. Other replies were not recorded at time of writing.

Reputation check (VirusTotal, 18 hostnames plus one exact URL, mixed age, selected sample): 9 hostnames and the URL had at least one detection; 9 hostnames had none. Zero detections are not a clean verdict.

## Indicators

Historical, evidence-backed starting points. Validate before enforcement.

### Machine-readable IOC exports

The [IOC export directory](iocs/) contains 28 historical hunting indicators: 18 exact hostnames matching the public detection list and 10 SHA-256 digests of archived web responses. Download [CSV](iocs/indicators.csv), [STIX 2.1](iocs/stix-2.1.json), or [MISP JSON](iocs/misp-event.json). All three formats passed offline structure and cross-format reconciliation checks. The MISP event is unpublished with IDS flags disabled. Official STIX validation and MISP import testing remain pending. These are not current blocklist entries; the shared infrastructure, private leads and weak correlation artifacts are intentionally excluded. See the [export README](iocs/README.md) for provenance and handling.

### Script hashes (SHA-256 of archived responses)

| Resource | SHA-256 |
| --- | --- |
| mainContent.js Apple, Laravel | `dee89a25fa8125279f48a30baf900a173b5d7779a9e59a3d5cd147c14f6745ed` |
| mainContent.js Apple, Azure | `2464bca30dd17b10862a7e1d7c8ccfbe30206a98af50602b2e8762e3113ea61e` |
| mainContent.js Windows, Azure | `9997abfa61f3b6db3b95ae167d37ccdacba0df8741c61341dd6833cd9d704cfb` |
| mainContent.js Forge | `8697f99e4ab0e977649f0a8cc46806af77d46c5f18f37cc14c7a820ec1e4ddbe` |
| mainContent.js Vultr | `bea47ab69eed63099be7d03b102c2e5f38bc204dd40b55dec93a8d910b7f396e` |
| custom.js Cluster A | `8695825588bcfe42efc5ec5fe9ebc21fd96f40d8008f3a48d29c476927761919` |
| javascriptfile2.js Cluster A | `5973749fe22e6fb0265d04f08612276a1645c8a42fa677ff1f01504097229f5e` |
| custom.js Cluster B | `298deae4484ebe1f2cf64669197a880d08f1c25852317d16e0feb9880a7b83fb` |
| custom CSS Cluster B (Front Door and Pages) | `735daf181a5b84f429b01e4976e0969cff9d035514b2d9549553f091022c32b8` |
| custom.js Workers | `6933b674683c0c1874055a6a608a025d7807152a3ba0d686f1fb55774780b948` |
| Third-party tracking script, Workers | `df9690fea031319de38a437cb6d393026c4aae70642ed394c4254ed64f035b26` |
| custom.js Cluster C | `6226e1d314e5663e3a941d33cc608c6324aacadcd60d1f6bb671a598c1d07d01` |

### Image leads (discovery pivots only)

| Resource | SHA-256 |
| --- | --- |
| okji.png / lul.png | `3821ef20f5904fdb993e34d87ff8fb9c5786a382efb0eeee8b4f00c91428b701` |
| nono.jpg | `3b531d403dc8ce7cbb0efb1a0c307cfb2bbaaf21feaff9f3546f13bebda71887` |

### Page and URL patterns

- Paths: /mtrwut/index.html?bcda=, /wcdbcd/index.html?bcda= (value is a phone number); Cluster B also uses paths such as /secDir/dec.html and /win01help01/index.html
- Titles: "MacBook Security & Protection", "Microsoft Security"
- Resources: alert-en.mp3, js/mainContent.js, custom.js, javascriptfile1.js, javascriptfile2.js
- Body ID elementToFullscreen
- Hosting patterns (use only with the above): *.laravel.cloud, *.on-forge.com, *.workers.dev, *.pages.dev, *.azurecontainerapps.io, *.azurefd.net, *.web.core.windows.net, Vultr object storage

### Do not block

Shared Cloudflare IPs (AS209242), the laravel.cloud wildcard certificate, whole provider domains and shared Azure or Vultr hostnames, jQuery and Bootstrap, the Cloudflare challenge script above, the one-byte file hash above, the empty-response digest (matches any empty file), and general analytics or chat providers.

### Leads, not indicators

Analytics script identifiers and configured domains, tracking domains, chat property identifiers, image hashes and callback numbers. They support investigation and provider reports but are too broad to block on.

## Detection and hunting guidance

### Detection rules for defenders

The [detections directory](detections/) provides experimental **Sigma rules** and companion network and SIEM detections for defenders investigating historical exposure to this scareware kit. The public hostname rules are scoped to 18 archive-backed hostnames already published in the companion research. They are hunting indicators, not a current blocklist or proof of compromise.

| Detection | What to look for | Available rule or query |
| --- | --- | --- |
| DNS hostname | Exact historical hostname in Windows DNS or visible network DNS queries | [Sigma DNS](detections/sigma/scareware_dns.yml), [CrowdStrike Falcon / LogScale](detections/crowdstrike/scareware_dns.cql), [Suricata](detections/suricata/scareware.rules) |
| Proxy hostname | Exact historical destination hostname in web proxy telemetry | [Sigma proxy host](detections/sigma/scareware_host.yml), [Splunk CIM](detections/splunk/scareware_host.spl) |
| TLS SNI | Exact historical hostname in a visible TLS ClientHello | [Suricata](detections/suricata/scareware.rules) |
| URL characteristics | Documented path combined with the callback parameter name, without matching a specific callback value | [Sigma proxy pattern](detections/sigma/scareware_pattern.yml), [Splunk URL pattern](detections/splunk/scareware_pattern.spl) |

The Suricata rules are alert-only. DNS and TLS use the same exact-hostname dataset; the URL pattern is a separate hunting hypothesis requiring full URL or normalized path/query telemetry. See the [detection README](detections/README.md) for setup, limitations and data-source requirements.

### Offline detection validation — 29 December 2026

The original, broader private rule set was exercised using Suricata 8.0.9 against six synthetic offline PCAPs. The original synthetic captures, EVE events and engine logs were subsequently reconciled against the expected individual test cases.

| Original signature | Positive alerts / cases | Negative alerts / cases |
| --- | ---: | ---: |
| DNS | 23/23 | 0/6 |
| TLS SNI | 23/23 | 0/6 |
| Scoped HTTP | 2/2 | 0/4 |
| **Total** | **48/48** | **0/16** |

All 64 designed synthetic cases met their expected outcomes. The DNS and TLS positives reuse the same 23-host watchlist, so these are not 46 distinct malicious hosts. No original incident PCAP was available for replay. Original Sigma validation and conversions to Splunk CIM and CrowdStrike Falcon/LogScale succeeded in the research environment; neither backend was runtime-tested.

**Public release limitations:** the published subset removes five private hostname entries and omits the shared-storage host/path and its HTTP signature. The public rules passed offline content consistency checks, but the sanitized versions require fresh Sigma CLI validation, backend conversion, Suricata syntax checks and replay, and platform-specific runtime validation. The original synthetic results do not establish real-world sensitivity or false-positive rates, nor do they establish a new test result for the public subset. See the [validation record](detections/validation.md).

### Hunting and triage

- Normalize hostnames and compare exact values in DNS, proxy and EDR network events. Do not block entire provider domains or shared IP addresses.
- Use the path-plus-parameter pattern with appropriate URL telemetry. A parameter name on its own is too broad; passive TLS inspection does not reveal encrypted URL paths. Encrypted DNS and encrypted ClientHello can reduce hostname visibility.
- In sandbox or secure web gateway logs, compare the [archived script response hashes](#script-hashes-sha-256-of-archived-responses). These are web response hashes, not necessarily endpoint file hashes.
- Correlate device, user, browser process and timestamp. Look for follow-on activity such as downloads, remote access tools, browser child processes, shells, persistence or credential entry.
- Treat a historical hostname match as a triage lead: legitimate research, automated reputation checks and repurposed infrastructure may also match. A frozen browser tab alone is not a compromise.
- Validate field mappings and benign matches before deployment. Scope any noise suppression to these rules, not global allowlists. Review temporary blocks after seven days.

## Response guidance

- If a user reports the page: preserve the URL, time and time zone, referring page, browser, OS and screenshot.
- Page viewed and closed: check downloads and endpoint alerts; record exposure.
- File downloaded: preserve name, source, timestamp and SHA-256 without opening it. Check for mounts, process starts or installer events.
- Call, command or remote session: capture instructions and tools used, escalate, isolate if unexpected execution or remote control occurred, and reset secrets from a trusted device.
- Report verified pages to the host provider with the exact URL, scan ID, UTC time, behavior and any provider correlation identifiers (for example Cloudflare Ray ID). Ask for review and preservation through lawful channels, not disclosure of subscriber data.
- Do not call callback numbers, contact operators or visit live pages to test.

## Confidence, limitations and open questions

- High: scam behavior, template reuse across clusters A and B.
- Moderate: shared account for three Workers hosts in one namespace.
- Low or none: operator identity, call center, victim count, advertising chain, current availability.
- Open: exact originating URL, referral mechanism and redirect chain; original endpoint compromise beyond limited antivirus screening; whether non-Apple Cluster B variants implement the same click and exit behavior; campaign-wide removal rate. The researcher confirmed the visitor did not call or grant remote access.

Toolkit code analysis was static. Original-device evidence is limited to the researcher-reported exposure and quick antivirus screening described above; the device is no longer available and no comprehensive forensic examination was performed. Production telemetry testing, fresh engine validation of the sanitized detection rules, formal STIX schema/pattern validation and live MISP import testing remain open. The public export files have passed offline structural and cross-format consistency checks.

## Timeline

| Date (UTC) | Event |
| --- | --- |
| 26 Dec 2025 | Earliest exact Cluster B custom.js capture (Azure Blob) |
| 29 Apr 2026 | Earliest indexed Cluster B JS match |
| 8-31 Oct 2026 | Azure Container Apps environment observed: 157 scans |
| 9, 16, 22 Oct | Archived Azure Apple and Windows captures |
| 17-18 Dec | Seven archived scans of the original script on three Laravel Cloud hosts |
| 18 Dec 15:53-15:54 | Sandbox run; VirusTotal URL 0/93 |
| 18 Dec 16:08:10 | urlscan capture of the original Apple page |
| 18 Dec 18:09 | VirusTotal URL 1/93 |
| 18 Dec | Reports submitted (user-confirmed, local date) |
| 19 Dec | Laravel reports disabling one domain; Tawk.to confirms action |
| 29 Dec | Original private detection suite meets all 64 synthetic test expectations; sanitized defender rules published as experimental |
| 29 Dec | Researcher clarified accidental link navigation, no call or remote access, and two negative quick antivirus scans; prior device-examination wording corrected |

## Source discrepancies reconciled

The investigation went through several revisions. Where earlier working counts differ, the reconciled audit and latest summary govern the figures in this report.

- Seven scans (not six) across three Laravel Cloud hosts. Aggregate for six representative captures is 123 GET plus 15 POST (138), not 139 GET.
- jQuery: 437,209 bytes in the hash-matching paste against 437,207 in scan metadata (unexplained). mainContent.js: 14,841 against 14,415 bytes, a 426-byte gap (unexplained). The hash was verified; both sizes are recorded.
- Sandbox HTTP counts differ by export scope (19 filtered, 28 to the suspect host in the full report, 18 final urlscan requests).
- Windows mainContent.js and the Laravel Apple mainContent.js differ; this indicates toolkit lineage rather than identical deployments.

## Contributing and contact

If you operate affected infrastructure, or you see matching activity, please share sanitized findings with the relevant provider abuse team. Corrections and additional archived-scan evidence are welcome via issues.

## License

The original research and writeup in this repository are licensed under [Creative Commons Attribution 4.0 International (CC BY 4.0)](https://creativecommons.org/licenses/by/4.0/). See [LICENSE](LICENSE) for details. Please credit the author and cite report CTI-2026-1218 when reusing this work. Third-party material retains its respective rights.
