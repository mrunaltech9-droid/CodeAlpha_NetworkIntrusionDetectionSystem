# CodeAlpha_NetworkIntrusionDetectionSystem

**CodeAlpha Cyber Security Internship - Task 4**
Author: Bhaumik Manish Bisht

A rule-based Network Intrusion Detection System (NIDS) in Python using
Scapy, with matching Snort-style rules. It monitors network traffic,
detects suspicious/malicious activity, raises alerts, logs them, prepares
a recommended firewall blocklist (response mechanism) and generates an
HTML dashboard with an alerts-by-rule chart.

## Detection rules
| Rule | Trigger | Severity |
|---|---|---|
| Port scan | 10+ distinct ports from one IP | High |
| SYN flood | 20+ SYN packets from one IP | Critical |
| ICMP flood | 20+ ICMP packets from one IP | High |
| Suspicious port | Telnet 23, SMB 445, RDP 3389, 4444, 31337 | Medium |
| Malicious payload | SQLi / XSS / path-traversal signatures | High |

## Run it
```bash
pip install -r requirements.txt
python nids.py --demo                  # simulated attack traffic, no admin needed
sudo python nids.py --live --count 200 # live monitoring (own network only)
python test_nids.py                    # verifies every rule fires
```

## Output files (from the demo run)
- `nids_alerts.json` / `nids_alerts.csv` - alert log (6 alerts in demo)
- `nids_dashboard.html` - visual dashboard with chart and alert table
- `blocklist.txt` - IPs recommended for firewall blocking (review first;
  the tool never changes firewall rules by itself)
- `snort_rules.rules` - equivalent Snort/Suricata rules

Note: `--demo` uses simulated traffic built in code (normal + attack
packets) so detection can be shown safely; `--live` monitors real traffic
on your own network.
