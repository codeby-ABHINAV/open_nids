# detection/attack_correlation.py

import time
from collections import defaultdict

attack_history = defaultdict(dict)

TIME_WINDOW = 300   # 5 minutes
MIN_ATTACKS = 2     # different attack types


def check_attack_correlation(src_ip, alert_type):
    if alert_type == "Correlated Attack Detected":
        return False

    now = time.time()

    attack_history[src_ip][alert_type] = now

    expired = []
    for a_type, ts in attack_history[src_ip].items():
        if now - ts > TIME_WINDOW:
            expired.append(a_type)

    for a_type in expired:
        del attack_history[src_ip][a_type]

    if len(attack_history[src_ip]) >= MIN_ATTACKS:
        attack_history[src_ip].clear()
        return True

    return False
