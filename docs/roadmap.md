# Roadmap

What is built, what comes next, and ideas for extending the project. The ideas are not commitments; the order is by value for effort. Current status is in the [README](../README.md).

## Phase 1: finish the pipeline

Done: `soc-siem` with Splunk and Logstash, the victim's auditd logs shipped through Filebeat, the Discovery and Masquerading detections, the Splunk alert action posting to the bot, and the web console reading live incidents and running hunts against Splunk ([live-lab.md](live-lab.md)).

Still to do:

1. ~~Create the `responder` user on the victim, restrict its SSH key with a forced command, and test isolation~~ **Done**: the key is limited to two exact commands (`restrict`, `from=` the SIEM, forced `soc-gate`), and the Isolate button and `/unisolate` were proven on a real card from Discord, with both actions in the audit channel. The firewall blocks TCP from the attacker while the SIEM can still reach the host. Ping still gets through an isolated host (UFW accepts ICMP echo by default); close that if it matters.
2. ~~Add a retry path for the alert action~~ **Done**: the alert action retries a temporary failure (bot down, restarting, 429 or 5xx) four times with a short wait, never retries a rejection (400, 401, 403), and queues what it still cannot deliver in `local/spool` on soc-siem. The queue is re-sent, oldest first, the next time any alert fires and also every two minutes by a scripted input (`soc_bot_resend.py`), capped at 50 files and 24 hours. A queued card is late rather than lost ([soc_bot_alert](../infra/siem/splunk/soc_bot_alert/README.md)).
3. Record a short demo: attack, alert in Discord, triage, isolation.

## Phase 2: make it look like real SOC work

| Idea | Why it matters |
|---|---|
| ~~Tag each detection with its MITRE ATT&CK technique and keep a coverage table~~ **Done**: techniques travel with each incident, and the console has a Coverage page with a Navigator export. Rules for cron, new user, sudo, SSH brute force and history clearing are built and each fired a real card | Real teams track detection coverage; it also shows the gaps |
| A detection test script: run a Caldera operation, wait, and check the expected alert reached the bot | Proves each rule works ("detection as code") |
| More scenarios, each with a write-up and a detection: SSH brute force, persistence through cron or a new user, privilege escalation attempt | A small library beats one demo |
| Alert noise control: ~~merge repeated alerts into one incident~~ **Done** (repeats fold into the open incident for an hour; `close-stale` sweeps untouched incidents after 24 hours, see [detections.md](detections.md#keeping-the-noise-down-three-layers)). Still open: suppress known-benign activity, raise severity on repetition | False positives are the everyday problem in a SOC; show alert counts before and after |
| Metrics from the incident store: time to detect and time to respond, shown in a `/stats` command or a dashboard | Managers ask for these numbers |
| ~~A heartbeat alert: a scheduled search that fires when a host stops sending~~ **Done**: a cron heartbeat on the victim and a Splunk search that fires after 15 silent minutes, proven by stopping Filebeat for 15 minutes and getting card #105 ([detections.md](detections.md), section 4). The console shows it live as a floating pulse widget ([web-console.md](web-console.md)) | A stalled Filebeat or Logstash looks the same as a quiet host, so silent pipeline failures go unnoticed |

## Phase 3: automation and reporting

| Idea | Why it matters |
|---|---|
| ~~A one-button demo: start the lab, run the attack and follow it to the alert~~ **Done**: the console's Demo page (`-Demo`) starts the three VMs' services, creates a fresh Caldera agent, runs the six-attack operation and lists the incidents it raised, with the Discord cards in order ([demo-mode.md](demo-mode.md)). | The project can be shown in an interview without typing in five SSH windows. |
| ~~Automatic first response: on a high-severity alert, the bot runs `/hunt` and `/enrich` and attaches the results to the incident before an analyst opens it~~ **Done**: a new High or Medium incident gets the host and source-IP hunts (last hour) and the IP enrichment, posted under the alert and added as a comment (`FIRST_RESPONSE_SEVERITIES`) | This is the "automation" in the project name |
| A Splunk dashboard: alerts over time, top hosts, open versus closed incidents. **Alerts over time by attack type, next to raw log activity, is done** as the console's Timeline tab ([web-console.md](web-console.md)); the Dashboard now also has cards for alerts per hour, open by severity, where incidents stand, vulnerabilities, top techniques and host health (restyle, 2026-12-14); a per-host alert count and a 7-day option for the alerts chart are still open | Quick to build and good for screenshots |
| `/report`: a markdown summary of an incident (alert, actions, who did what, outcome) | Mirrors the post-incident reports real teams write |
| ~~Forward the bot's and the console's audit logs to Splunk (`index=soc_audit`) as one tamper-resistant copy~~ **Done**: both processes forward every entry through HEC; verified live with `/enrich` from Discord and with login, incident list, timeline and Enrich from the console (`channel=web`). Not copied: entries from before forwarding and `adduser` changes (`channel=cli`) | Analysts see every action in one place |
| Show only the buttons that fit each alert type (a heartbeat card should not offer Isolate) | Fewer wrong clicks |
| Match source IPs and file hashes against a free threat-intel feed | Raises severity automatically on a hit |
| ~~CVE lookup (`/cve CVE-2024-XXXX`, plus a box on the console's Enrich tab)~~ **Done**: NVD (description, CVSS, CISA exploited flag) and FIRST EPSS, cached for an hour, audited like `/enrich`; a failed source shows as Incomplete, never as Low | Vulnerability context without leaving Discord, and a second kind of enrichment next to IP reputation |
| ~~CVE context on first responses~~ **Done** for CVE IDs named in the alert's rule, description or hunt rows (up to three), always labelled as context. **Still open**: suggesting CVEs for a detection with a solid link (for example sudo privilege escalation), never as a finding | The card gains context without ever claiming a host is vulnerable |
| Add a network sensor (NDR): Suricata or Zeek on `soc-siem` or a small sensor VM watching the lab network (192.168.56.0/24), shipped to Splunk as a `network` index. Start with three detections that match the Caldera scenarios: SSH brute force seen as many connections to port 22, agent beaconing to Caldera (192.168.56.30:8888), and a port scan from `soc-attacker`. Then correlate by IP with the host logs, so the first-response card can show network activity next to the host commands | Adds a second data source next to the endpoint logs, sees what an attacker cannot hide on a host, and turns the project from a mini EDR into an EDR plus NDR pipeline with correlation |
| ~~Add OpenCTI as a threat-intelligence source~~ **Partly done**: OpenCTI runs on its own VM (`soc-cti`) with MITRE ATT&CK loaded, and `/intel` plus a Threat intel box on the console's Enrich page look up IPs, domains, hashes and CVEs through a read-only service account; proven live (No match, and Likely malicious for a test observable). See [opencti.md](opencti.md). **Still open**: the CISA exploited list and a community feed (AlienVault OTX), running `/intel` live from `soc-siem`, and adding what OpenCTI knows to the first-response card | Moves enrichment from "is this address reported" to "who is behind it and what else do we know", and is the natural companion to the network sensor |

## Phase 4: larger extensions (only if the rest is done)

- A Windows victim with Sysmon, since most enterprise attacks target Windows.
- Network telemetry with Suricata or Zeek on the host-only network, to see the command-and-control traffic.
- A runbook per alert type: what an analyst checks and when to isolate.
- ~~A vulnerability scan of the lab VMs~~ **Done for `soc-victim`** (Trivy nightly, shipped to Splunk index `vulns`, `/vulns <host>`, a line on first-response cards). The web console has a Vulnerabilities page too. `soc-siem` can be scanned too (Logstash reads its scan file; see `infra/vuln/README.md`); `soc-attacker` is left out on purpose. **Still open**: marking which fixable CVEs are on the CISA exploited list.
- Running the bot as a service is **done for the lab** (`soc-bot-lab.service`, see [lab-operations.md](lab-operations.md)); still open: database backups, token rotation, TLS between Splunk and the bot, and moving the secrets from `.env` to the credential files of the hardened unit.

## Known gaps to close along the way

Listed in [security-review.md](security-review.md), under "Still open". The bot has not yet run against a live Splunk or a real isolation, and the auditd rule covers 64-bit `execve` only.
