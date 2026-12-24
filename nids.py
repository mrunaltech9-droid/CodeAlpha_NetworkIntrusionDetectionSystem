#!/usr/bin/env python3
"""
CodeAlpha Task 4: Network Intrusion Detection System (NIDS)
Author: Bhaumik Manish Bisht

Rule-based network IDS in Python (Snort-style rules are also provided in
snort_rules.rules). It monitors packets, matches them against detection
rules, raises alerts, logs them, maintains a recommended blocklist
(response mechanism) and generates an HTML dashboard with a chart.

Modes:
    python nids.py --demo              # simulated attack traffic, no admin needed
    sudo python nids.py --live --count 200   # live capture on your own network

Only monitor networks you own or have permission to monitor. The response
mechanism writes blocklist.txt for an admin/firewall to apply; it does not
change firewall rules by itself.
"""
import argparse
import csv
import json
import sys
from collections import Counter, defaultdict
from datetime import datetime

try:
    from scapy.all import IP, TCP, UDP, ICMP, Raw, sniff
except ImportError:
    sys.exit("Scapy is not installed. Run: pip install -r requirements.txt")

# --- Detection rules (thresholds are configurable here) -------------------
PORT_SCAN_THRESHOLD = 10      # distinct ports from one IP  -> port scan
SYN_FLOOD_THRESHOLD = 20     # SYN packets from one IP     -> SYN flood
ICMP_FLOOD_THRESHOLD = 20    # ICMP packets from one IP    -> ping flood
SUSPICIOUS_PORTS = {23: "Telnet", 445: "SMB", 3389: "RDP", 4444: "Metasploit default", 31337: "Back Orifice"}
PAYLOAD_SIGNATURES = ["union select", "' or 1=1", "<script>", "../", "/etc/passwd", "cmd.exe"]


class NIDS:
    def __init__(self):
        self.alerts = []
        self.ports_by_ip = defaultdict(set)
        self.syn_by_ip = Counter()
        self.icmp_by_ip = Counter()
        self._alerted = set()   # avoid repeating the same threshold alert

    def alert(self, severity, rule, src, dst, detail):
        entry = {"time": datetime.now().strftime("%H:%M:%S"), "severity": severity,
                 "rule": rule, "src_ip": src, "dst_ip": dst, "detail": detail}
        self.alerts.append(entry)
        print(f"[ALERT][{severity}] {rule}: {src} -> {dst} | {detail}")

    def inspect(self, packet):
        if not packet.haslayer(IP):
            return
        src, dst = packet[IP].src, packet[IP].dst
        payload = bytes(packet[Raw].load).decode(errors="ignore").lower() if packet.haslayer(Raw) else ""

        if packet.haslayer(TCP):
            dport = packet[TCP].dport
            self.ports_by_ip[src].add(dport)
            if packet[TCP].flags.S and not packet[TCP].flags.A:
                self.syn_by_ip[src] += 1
            if dport in SUSPICIOUS_PORTS:
                self.alert("Medium", "Suspicious port", src, dst,
                           f"connection to port {dport} ({SUSPICIOUS_PORTS[dport]})")
        if packet.haslayer(ICMP):
            self.icmp_by_ip[src] += 1
        for signature in PAYLOAD_SIGNATURES:
            if signature in payload:
                self.alert("High", "Malicious payload signature", src, dst,
                           f"payload contains '{signature}'")

        # Threshold rules fire once per source IP
        if len(self.ports_by_ip[src]) >= PORT_SCAN_THRESHOLD and ("scan", src) not in self._alerted:
            self._alerted.add(("scan", src))
            self.alert("High", "Port scan detected", src, dst,
                       f"{len(self.ports_by_ip[src])} distinct ports probed")
        if self.syn_by_ip[src] >= SYN_FLOOD_THRESHOLD and ("syn", src) not in self._alerted:
            self._alerted.add(("syn", src))
            self.alert("Critical", "Possible SYN flood", src, dst,
                       f"{self.syn_by_ip[src]} SYN packets")
        if self.icmp_by_ip[src] >= ICMP_FLOOD_THRESHOLD and ("icmp", src) not in self._alerted:
            self._alerted.add(("icmp", src))
            self.alert("High", "ICMP flood detected", src, dst,
                       f"{self.icmp_by_ip[src]} ICMP packets")

    # --- Response + reporting ---------------------------------------------
    def blocklist(self):
        """IPs with High/Critical alerts, recommended for firewall blocking."""
        return sorted({a["src_ip"] for a in self.alerts if a["severity"] in ("High", "Critical")})

    def save_reports(self, prefix="nids"):
        with open(f"{prefix}_alerts.json", "w", encoding="utf-8") as f:
            json.dump(self.alerts, f, indent=2)
        with open(f"{prefix}_alerts.csv", "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=["time", "severity", "rule", "src_ip", "dst_ip", "detail"])
            writer.writeheader(); writer.writerows(self.alerts)
        with open("blocklist.txt", "w", encoding="utf-8") as f:
            f.write("# Recommended firewall blocklist (review before applying)\n")
            f.write("\n".join(self.blocklist()) + "\n")
        self._dashboard(f"{prefix}_dashboard.html")
        print(f"\n{len(self.alerts)} alert(s). Saved {prefix}_alerts.json/.csv, "
              f"blocklist.txt and {prefix}_dashboard.html")

    def _dashboard(self, path):
        by_rule = Counter(a["rule"] for a in self.alerts)
        max_count = max(by_rule.values(), default=1)
        bars = "".join(
            f'<div class="row"><span>{rule}</span><div class="bar" style="width:{count/max_count*100:.0f}%"></div><b>{count}</b></div>'
            for rule, count in by_rule.most_common())
        rows = "".join(
            f"<tr><td>{a['time']}</td><td>{a['severity']}</td><td>{a['rule']}</td>"
            f"<td>{a['src_ip']}</td><td>{a['dst_ip']}</td><td>{a['detail']}</td></tr>"
            for a in self.alerts)
        html = f"""<!DOCTYPE html><html><head><meta charset="utf-8">
<title>NIDS Dashboard - Bhaumik Bisht</title>
<style>body{{font-family:Arial,sans-serif;margin:32px;background:#0f172a;color:#e2e8f0}}
.bar{{background:#38bdf8;height:18px;border-radius:4px;min-width:8px}}
.row{{display:flex;gap:12px;align-items:center;margin:8px 0}}.row span{{width:260px}}
table{{border-collapse:collapse;width:100%;margin-top:20px}}
td,th{{border:1px solid #334155;padding:8px;text-align:left}}</style></head><body>
<h1>Network Intrusion Detection Dashboard</h1>
<p>Total alerts: <b>{len(self.alerts)}</b> | Recommended blocklist: {", ".join(self.blocklist()) or "none"}</p>
<h2>Alerts by rule</h2>{bars or "<p>No alerts.</p>"}
<h2>Alert log</h2><table><tr><th>Time</th><th>Severity</th><th>Rule</th><th>Source</th><th>Destination</th><th>Detail</th></tr>{rows}</table>
</body></html>"""
        with open(path, "w", encoding="utf-8") as f:
            f.write(html)


def demo_traffic():
    """Simulated traffic: normal packets + a port scan, SYN flood, ping
    flood, suspicious port and SQL-injection payload. Sample data built in
    code for demonstration, not captured live traffic."""
    packets = [
        IP(src="192.168.1.10", dst="142.250.193.78") / TCP(sport=51000, dport=443, flags="A") / Raw(b"GET / HTTP/1.1"),
        IP(src="192.168.1.10", dst="8.8.8.8") / UDP(sport=5353, dport=53) / Raw(b"DNS query"),
    ]
    attacker, victim = "203.0.113.66", "192.168.1.50"
    packets += [IP(src=attacker, dst=victim) / TCP(sport=40000 + p, dport=p, flags="S")
                for p in range(20, 35)]                                   # port scan
    packets += [IP(src=attacker, dst=victim) / TCP(sport=50000 + i, dport=80, flags="S")
                for i in range(25)]                                       # SYN flood
    packets += [IP(src="198.51.100.23", dst=victim) / ICMP() for _ in range(25)]  # ping flood
    packets += [IP(src=attacker, dst=victim) / TCP(sport=44444, dport=4444, flags="A")]
    packets += [IP(src=attacker, dst=victim) / TCP(sport=44445, dport=80, flags="A")
                / Raw(b"GET /login?u=' OR 1=1 -- HTTP/1.1")]             # SQLi payload
    return packets


def main():
    parser = argparse.ArgumentParser(description="Network Intrusion Detection System (CodeAlpha Task 4)")
    parser.add_argument("--demo", action="store_true", help="run on simulated attack traffic")
    parser.add_argument("--live", action="store_true", help="monitor live traffic (admin/root, own network only)")
    parser.add_argument("--count", type=int, default=200, help="live packets to monitor")
    parser.add_argument("--interface", default=None)
    args = parser.parse_args()

    ids = NIDS()
    if args.live:
        print(f"Monitoring {args.count} live packets...")
        sniff(count=args.count, iface=args.interface, prn=ids.inspect, store=False)
    else:
        print("Running demo on simulated traffic (normal + attack packets)...")
        for packet in demo_traffic():
            ids.inspect(packet)
    ids.save_reports()


if __name__ == "__main__":
    main()
