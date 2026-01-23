# detection/icmp_ping_sweep.py
import time
from collections import defaultdict

# src_ip -> list of (dst_ip, timestamp)
ping_tracker = defaultdict(list)

THRESHOLD = 5
TIME_WINDOW = 60  # seconds

def detect_ping_sweep(src_ip, dst_ip, icmp_type):
    # Only count Echo Requests (type 8)
    if icmp_type != 8:
        return False

    now = time.time()

    ping_tracker[src_ip].append((dst_ip, now))

    # Keep only recent pings
    ping_tracker[src_ip] = [
        (d, t) for d, t in ping_tracker[src_ip]
        if now - t <= TIME_WINDOW
    ]

    unique_dsts = set(d for d, _ in ping_tracker[src_ip])

    if len(unique_dsts) >= THRESHOLD:
        return True

    return False
