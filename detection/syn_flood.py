# detection/syn_flood.py

import time
from collections import defaultdict, deque

# Track SYN packets per source IP
syn_tracker = defaultdict(deque)

# Thresholds
SYN_LIMIT = 100        # packets
TIME_WINDOW = 10       # seconds


def detect_syn_flood(src_ip):
    now = time.time()
    dq = syn_tracker[src_ip]

    # Add current SYN timestamp
    dq.append(now)

    # Remove old timestamps
    while dq and now - dq[0] > TIME_WINDOW:
        dq.popleft()

    # Detection condition
    if len(dq) >= SYN_LIMIT:
        dq.clear()  # prevent alert spam
        return True

    return False
