# web/models.py
import sqlite3
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
DB_PATH = BASE_DIR / "database" / "nids.db"


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def get_top_source_talkers(limit=5):
    db = get_db()
    rows = db.execute("""
        SELECT src_ip, COUNT(*) as total
        FROM connections
        GROUP BY src_ip
        ORDER BY total DESC
        LIMIT ?
    """, (limit,)).fetchall()
    db.close()
    return rows


def get_top_destination_talkers(limit=5):
    db = get_db()
    rows = db.execute("""
        SELECT dst_ip, COUNT(*) as total
        FROM connections
        GROUP BY dst_ip
        ORDER BY total DESC
        LIMIT ?
    """, (limit,)).fetchall()
    db.close()
    return rows


def get_alerts():
    db = get_db()
    rows = db.execute("""
        SELECT alert_type, src_ip, severity, timestamp
        FROM alerts
        ORDER BY timestamp DESC
    """).fetchall()
    db.close()
    return rows


def get_assets():
    db = get_db()
    rows = db.execute("""
        SELECT ip_address, port, protocol, first_seen
        FROM assets
        ORDER BY first_seen DESC
    """).fetchall()
    db.close()
    return rows

# -------------------------------------------------
# SMART ALERT CLEANUP (ADMIN ONLY)
# Keeps latest 20 alerts
# -------------------------------------------------
def smart_clear_alerts(keep=20):
    db = get_db()
    db.execute("""
        DELETE FROM alerts
        WHERE id NOT IN (
            SELECT id FROM alerts
            ORDER BY timestamp DESC
            LIMIT ?
        )
    """, (keep,))
    db.commit()
    db.close()

# -------------------------------------------------
# EVENT TIMELINE QUERIES
# -------------------------------------------------
def get_recent_events(limit=20):
    db = get_db()
    cursor = db.cursor()
    cursor.execute("""
        SELECT alert_type, src_ip, severity, timestamp
        FROM alerts
        ORDER BY timestamp DESC
        LIMIT ?
    """, (limit,))
    rows = cursor.fetchall()
    db.close()
    return rows


def get_events_by_ip(src_ip):
    db = get_db()
    cursor = db.cursor()
    cursor.execute("""
        SELECT alert_type, severity, timestamp
        FROM alerts
        WHERE src_ip = ?
        ORDER BY timestamp ASC
    """, (src_ip,))
    rows = cursor.fetchall()
    db.close()
    return rows
