# alerts/alert_manager.py

from datetime import datetime
from colorama import Fore, Style
import sqlite3

from detection.attack_correlation import check_attack_correlation

DB_PATH = "database/nids.db"


def insert_alert(alert_type, src_ip, details, severity, timestamp):
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute("""
        INSERT INTO alerts (alert_type, src_ip, details, severity, timestamp)
        VALUES (?, ?, ?, ?, ?)
    """, (alert_type, src_ip, details, severity, timestamp))
    conn.commit()
    conn.close()


def raise_alert(alert_type, src_ip, details, severity="Medium"):
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    print(
        f"{Fore.RED}[ALERT]{Style.RESET_ALL} "
        f"{timestamp} | {alert_type} | "
        f"Source: {src_ip} | {details}"
    )

    # 🔥 CHECK CORRELATION FIRST
    correlated = check_attack_correlation(src_ip, alert_type)

    # Insert original alert
    insert_alert(alert_type, src_ip, details, severity, timestamp)

    # Insert correlated alert if needed
    if correlated:
        print(
            f"{Fore.MAGENTA}[CORRELATED ATTACK]{Style.RESET_ALL} "
            f"Multiple attack types detected from {src_ip}"
        )

        insert_alert(
            "Correlated Attack Detected",
            src_ip,
            "Multiple different attack vectors detected from same source",
            "Critical",
            timestamp
        )
