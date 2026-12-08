# Network & Login Security Monitor

Scans SSH authentication logs and network packet captures (PCAP) for 8 threat types, maps each to MITRE ATT&CK, and tracks the resulting incidents in a React + PostgreSQL dashboard with SHA-256 evidence hashing and exportable reports.

**Stack:** Python · FastAPI · PostgreSQL (SQLAlchemy 2) · React (Vite)

## Detections

| # | Rule | Input | Trigger (defaults) | MITRE ATT&CK |
|---|---|---|---|---|
| 1 | SSH brute force | auth.log | ≥10 failures from one IP in 5 min, ≤3 usernames | T1110.001 Password Guessing |
| 2 | SSH password spray | auth.log | ≥5 distinct valid accounts failed from one IP in 30 min | T1110.003 Password Spraying |
| 3 | SSH user enumeration | auth.log | ≥8 distinct invalid usernames from one IP in 10 min | T1087 Account Discovery |
| 4 | Login after failures | auth.log | Successful login after ≥5 failures from same IP in 15 min | T1078 Valid Accounts |
| 5 | Port scan | PCAP | SYNs to ≥20 distinct ports on one host in 60 s | T1046 Network Service Discovery |
| 6 | Ping sweep | PCAP | ICMP echo to ≥10 hosts in 60 s | T1018 Remote System Discovery |
| 7 | DNS tunneling | PCAP | ≥5 long high-entropy subdomains (or ≥50 unique) under one domain in 5 min | T1071.004 DNS |
| 8 | Data exfiltration | PCAP | ≥5 MiB internal → one external host in 10 min | T1048 Exfiltration Over Alt. Protocol |

Thresholds live in `RuleConfig` (`backend/app/detection/rules.py`), which also supports an IP allowlist.

### How the time-window rules work
Each rule groups events by key (source IP, or src→dst pair), slides a window across them, and fires when the window meets its condition. After firing, the burst keeps absorbing events that arrive within one window of the last, so a two-hour attack produces **one** incident rather than hundreds.

### Custom PCAP parser
`backend/app/detection/pcap_parser.py` is dependency-free (`struct` only). It reads classic libpcap in both byte orders with µs or ns timestamps; Ethernet (with 802.1Q/QinQ VLAN tags), Linux SLL and raw-IP link types; IPv4 with TCP flags, UDP, ICMP and DNS query names. Truncated or malformed packets are skipped. pcapng is rejected with a conversion hint (`editcap -F pcap in.pcapng out.pcap`).

### Evidence hashing
- **File hash:** SHA-256 of every uploaded file, stored on the scan.
- **Evidence hash:** SHA-256 of a canonical JSON record of each incident (rule, IPs, time window, evidence lines, source-file hash).
- `GET /api/incidents/{id}/verify` recomputes the evidence hash; any edit to the stored evidence is reported as a mismatch.

## Run it

```bash
docker compose up --build
# dashboard: http://localhost:5173   API docs: http://localhost:8000/docs
```

Then upload the demo files (together they trigger all 8 rules):

```bash
python samples/generate_samples.py    # regenerate samples/auth.log and samples/attack.pcap
```

### Without Docker
```bash
cd backend && python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
export DATABASE_URL=postgresql+psycopg://netsec:netsec@localhost:5432/netsec   # or sqlite:///./netsec.db
uvicorn app.main:app --reload

cd ../frontend && npm install && npm run dev
```

## Tests
```bash
cd backend && pytest -q
```
58 tests: SSH parser (syslog + ISO timestamps, IPv6, sshd-session, duplicate-line handling), PCAP parser (endianness, ns timestamps, VLAN, raw IP, truncation, pcapng rejection, DNS), each rule's firing and non-firing cases, burst merging, hashing, and the API (upload, tamper detection, status updates, reports). The API tests run against SQLite and skip if FastAPI isn't installed.

## API
| Method | Path | Purpose |
|---|---|---|
| POST | `/api/scans?year=2026` | Upload auth log or PCAP (type auto-detected) |
| GET | `/api/scans` · DELETE `/api/scans/{id}` | List / remove scans |
| GET | `/api/incidents?severity=&status=&q=` | Filter incidents |
| GET / PATCH | `/api/incidents/{id}` | Detail / set status & analyst notes |
| GET | `/api/incidents/{id}/verify` | Evidence integrity check |
| GET | `/api/stats` | Dashboard aggregates |
| GET | `/api/reports?format=md\|csv\|json` | Download incident report |
| GET | `/api/rules` | Rule → MITRE mapping |

## Layout
```
backend/app/detection/   engine, rules, ssh_parser, pcap_parser, pcap_writer, mitre
backend/app/             FastAPI app, models, evidence hashing, reports
backend/tests/           pytest suite
frontend/src/            React dashboard
samples/                 demo auth.log + attack.pcap and their generator
```
