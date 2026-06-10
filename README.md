# Network Intrusion Detection System (NIDS)

> A Python-based intrusion detection engine that simulates Snort/Suricata-style packet inspection, detects real-world attack patterns, and responds automatically — with a live HTML security dashboard.

---

## Why I Built This

Cyber threats don’t wait for manual review. Security teams need systems that can **inspect traffic**, **detect suspicious behaviour**, and **respond in real time**.

This project is a hands-on NIDS prototype that brings those ideas together in one runnable pipeline:

- Rule-based packet inspection
- Automated threat scoring and blocking
- Session reports with charts and alert logs

It’s designed for learning, demos, and portfolio showcases — especially for anyone interested in **cybersecurity**, **SOC workflows**, or **defensive security engineering**.

---

## What It Does

The NIDS engine generates simulated network traffic (benign + malicious), inspects every packet against a custom ruleset, raises severity-tagged alerts, and takes automated response actions such as rate limiting, blocking, and quarantine.

At the end of each session, it produces a **live HTML dashboard** with KPIs, charts, top triggered rules, blocked IPs, and a full alert log.

```
Traffic Simulation → Rule Engine → Alert Manager → Response Engine → HTML Report
```

---

## Key Features

| Capability | Description |
|---|---|
| **15 detection rules** | Covers DoS, reconnaissance, brute force, web attacks, DNS exfiltration, malware/C2, and more |
| **Severity classification** | CRITICAL · HIGH · MEDIUM · LOW · INFO |
| **Automated response** | Block, quarantine, or rate-limit based on alert severity and per-IP threat score |
| **Live session reset** | Each run starts fresh — no stale alerts or cached state |
| **JSONL alert logging** | Structured alerts for analysis and integration |
| **HTML dashboard** | Traffic breakdown, category charts, severity distribution, and alert table |
| **Terminal launcher** | One-command session start via `start_session.sh` |

---

## Attack Types Detected

- TCP SYN flood / DoS
- Port scanning on well-known services
- SSH & RDP brute-force attempts
- SQL injection & XSS payloads
- ICMP ping sweeps
- DNS tunnelling / data exfiltration
- Anonymous FTP & Telnet (insecure protocols)
- Reverse shell / C2 beacon patterns
- SMTP spam relay activity
- Command injection & CVE-style exploit patterns

---

## Tech Stack

- **Python 3** — core engine, rule matching, alert pipeline
- **JSON / JSONL** — rules, alerts, session reports
- **Chart.js** — interactive dashboard visualisations
- **Bash** — terminal session launcher

---

## Project Structure

```
├── nids_engine.py       # Core NIDS engine
├── generate_report.py   # HTML dashboard generator
├── start_session.sh     # One-command live session launcher
├── custom.rules         # 15-rule detection ruleset (JSON)
├── nids.conf            # Engine configuration
├── alerts/              # Per-session alert log (JSONL)
├── logs/                # Engine & response action logs
└── reports/             # Session JSON + HTML report
```

---

## Quick Start

**Requirements:** Python 3.8+

```bash
cd /path/to/nids-project
./start_session.sh
```

**Custom session:**

```bash
./start_session.sh 500        # 500 packets
./start_session.sh 500 0.40   # 500 packets, 40% malicious traffic
```

**View the report:**

```bash
open nids_report.html
```

---

## Sample Session Output

```
NIDS SESSION COMPLETE
  Packets inspected : 300
  Clean packets     : 70
  Malicious packets : 162
  Total alerts      : 162
  Blocked IPs       : 8
  Top Threat IPs    : 172.16.0.200 (27), 185.220.101.5 (24) ...
```

**Alert breakdown (example session):**
- Reconnaissance — 121
- DoS — 36
- Malware / C2 — 3
- Data Exfiltration — 2

---

## How the Response Engine Works

Each alert contributes to a per-IP **threat score**:

| Severity | Score Weight |
|---|---|
| CRITICAL | +10 |
| HIGH | +5 |
| MEDIUM | +3 |
| LOW | +1 |

**Automated actions:**
- **CRITICAL** alerts → immediate IP block
- Threat score ≥ 20 → block
- Threat score ≥ 50 → quarantine
- **HIGH** alerts → rate limit

---

## LinkedIn Post — Copy & Paste

Use this as your post caption:

---

**Built a Network Intrusion Detection System (NIDS) in Python**

Just wrapped a hands-on cybersecurity project — a rule-based intrusion detection engine inspired by Snort and Suricata.

What it does:
- Inspects simulated network traffic in real time
- Detects 15+ attack types (DoS, port scans, SQLi, XSS, reverse shells, DNS exfiltration, and more)
- Scores threats per IP and auto-blocks malicious sources
- Generates a live HTML security dashboard with charts and alert logs

Tech: Python · JSON rules engine · Chart.js · automated response pipeline

This was a great way to practice SOC-style workflows — detection, alerting, and automated response — in a single runnable system.

If you're into cybersecurity, blue teaming, or defensive security engineering, I'd love to hear your thoughts.

#CyberSecurity #InfoSec #BlueTeam #SOC #NetworkSecurity #Python #IntrusionDetection #NIDS #SecurityEngineering #ThreatDetection #Homelab #TechProjects

---

## Screenshots to Include on LinkedIn

For the strongest post, attach:

1. **HTML dashboard** — KPI cards + traffic breakdown chart (`nids_report.html`)
2. **Terminal output** — live alerts with severity icons during a session
3. **Blocked IPs table** — from the dashboard showing automated response in action

---

## Future Enhancements

- Live packet capture with Scapy / tcpdump
- Syslog and email alerting for CRITICAL events
- iptables / pf integration for real network blocking
- Web-based real-time dashboard
- Machine learning anomaly detection layer

---

## License

Educational / portfolio use. Feel free to fork, learn, and adapt.

---

**Built with a focus on practical defensive security — detect fast, respond faster.**
