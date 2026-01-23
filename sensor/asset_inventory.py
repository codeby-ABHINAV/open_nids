# sensor/asset_inventory.py
import sqlite3
from datetime import datetime
import os

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DB_PATH = os.path.join(BASE_DIR, "database", "nids.db")

def update_asset(parsed_packet):
    ip = parsed_packet.get("dst_ip")
    port = parsed_packet.get("dst_port")
    protocol = parsed_packet.get("protocol_name")

    # Only log TCP / UDP services
    if not ip or not port or not protocol:
        return

    try:
        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()

        cursor.execute("""
            INSERT OR IGNORE INTO assets
            (ip_address, port, protocol, first_seen)
            VALUES (?, ?, ?, ?)
        """, (
            ip,
            port,
            protocol,
            datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        ))

        conn.commit()
        conn.close()
    except Exception as e:
        print("[Asset Inventory Error]", e)
