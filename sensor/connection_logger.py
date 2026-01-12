# sensor/connection_logger.py
import sqlite3
from datetime import datetime
import os

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DB_PATH = os.path.join(BASE_DIR, "database", "nids.db")

def log_connection(parsed_packet):
    try:
        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()

        cursor.execute("""
            INSERT INTO connections
            (timestamp, src_ip, dst_ip, protocol, src_port, dst_port)
            VALUES (?, ?, ?, ?, ?, ?)
        """, (
            datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            parsed_packet.get("src_ip"),
            parsed_packet.get("dst_ip"),
            parsed_packet.get("protocol_name"),
            parsed_packet.get("src_port"),
            parsed_packet.get("dst_port")
        ))

        conn.commit()
        conn.close()
    except Exception as e:
        print("[Connection Logger Error]", e)
