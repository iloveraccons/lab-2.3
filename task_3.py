import json
from collections import defaultdict
from datetime import datetime

LOGFILE = "sample_auth_small.log"

def parse_auth_line(line):
    """
    Parse an auth log line and return (timestamp, ip, event_type)
    Example auth line:
    Mar 10 13:58:01 host1 sshd[1023]: Failed password for invalid user admin from 203.0.113.45 port 52344 ssh2
    We will:
     - parse timestamp (assume year 2025)
     - extract IP (token after 'from')
     - event_type: 'failed' if 'Failed password', 'accepted' if 'Accepted password', else 'other'
    """
    parts = line.split()
    # timestamp: first 3 tokens 'Mar 10 13:58:01'
    ts_str = " ".join(parts[0:3])
    try:
        ts = datetime.strptime(f"2025 {ts_str}", "%Y %b %d %H:%M:%S")
    except Exception:
        print(f"failed to parse timestamp from line: {line.strip()}")
        ts = None
    ip = None
    event_type = "other"
    if "Failed password" in line:
        event_type = "failed"
    elif "Accepted password" in line or "Accepted publickey" in line:
        event_type = "accepted"
    if " from " in line:
        try:
            idx = parts.index("from")
            ip = parts[idx+1]
        except (ValueError, IndexError):
            ip = None
    return ts, ip, event_type

if __name__ == "__main__":
    per_ip_timestamps = defaultdict(list)
    with open(LOGFILE) as f:
        for line in f:
            ts, ip, event = parse_auth_line(line)
            if ts and ip and event == "failed":
                per_ip_timestamps[ip].append(ts)
    for ip in per_ip_timestamps:
        per_ip_timestamps[ip].sort()

    # Brute-force detection logic
    from datetime import timedelta

    incidents = []
    window = timedelta(minutes=10)
    for ip, times in per_ip_timestamps.items():
        n = len(times)
        i = 0
        while i < n:
            j = i
            while j + 1 < n and (times[j+1] - times[i]) <= window:
                j += 1
            count = j - i + 1
            if count >= 5:
                incidents.append({
                    "ip": ip,
                    "count": count,
                    "first": times[i].isoformat(),
                    "last": times[j].isoformat()
                })
                i = j + 1
            else:
                i += 1

    print(f"Detected {len(incidents)} brute-force incidents")
    for incident in incidents[:5]:
        print(incident)

    # Save incidents to bruteforce_incidents.txt
    with open("bruteforce_incidents.txt", "w") as f:
        f.write(json.dumps(incidents, indent=2))

    # Generate summary of top offending IPs
    ip_failed_counts = {ip: len(times) for ip, times in per_ip_timestamps.items()}
    top_ips = sorted(ip_failed_counts.items(), key=lambda x: x[1], reverse=True)[:10]

    with open("top_attackers_report.txt", "w") as f:
        f.write("Top attacker IPs (by failed attempts):\n")
        for ip, count in top_ips:
            f.write(f"{ip}: {count}\n")

    # Optional: plot bar chart of top 10 attacker IPs
    try:
        import matplotlib.pyplot as plt
        ips = [ip for ip, _ in top_ips]
        counts = [count for _, count in top_ips]
        plt.figure(figsize=(8,4))
        plt.bar(ips, counts)
        plt.title("Top attacker IPs")
        plt.xlabel("IP")
        plt.ylabel("Failed attempts")
        plt.tight_layout()
        plt.savefig("top_attackers.png")
        plt.show()
    except ImportError:
        print("matplotlib not installed, skipping chart.")