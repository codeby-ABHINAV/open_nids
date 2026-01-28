# detection/portscan.py

import time
from collections import defaultdict

# Track scanned ports per source IP
scan_tracker = defaultdict(dict)

PORT_THRESHOLD = 3        # 🔥 LOWERED for lab testing
TIME_WINDOW = 30          # seconds
COOLDOWN = 60             # prevent alert spam


def detect_port_scan(src_ip, dst_port):
    now = time.time()

    # Initialize structure
    if "ports" not in scan_tracker[src_ip]:
        scan_tracker[src_ip] = {
            "ports": set(),
            "last_alert": 0
        }

    # Record port
    scan_tracker[src_ip]["ports"].add(dst_port)

    # Check threshold
    if len(scan_tracker[src_ip]["ports"]) >= PORT_THRESHOLD:

        # Cooldown check
        if now - scan_tracker[src_ip]["last_alert"] >= COOLDOWN:
            scan_tracker[src_ip]["last_alert"] = now
            scan_tracker[src_ip]["ports"].clear()  # reset after alert
            return True

    return False
