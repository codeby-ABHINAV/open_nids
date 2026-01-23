# analysis/top_talkers.py
import sqlite3

DB_PATH = "database/nids.db"

def get_top_source_talkers(limit=10):
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()

    cursor.execute("""
        SELECT src_ip, COUNT(*) as total
        FROM connections
        GROUP BY src_ip
        ORDER BY total DESC
        LIMIT ?
    """, (limit,))

    results = cursor.fetchall()
    conn.close()
    return results


def get_top_destination_talkers(limit=10):
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()

    cursor.execute("""
        SELECT dst_ip, COUNT(*) as total
        FROM connections
        GROUP BY dst_ip
        ORDER BY total DESC
        LIMIT ?
    """, (limit,))

    results = cursor.fetchall()
    conn.close()
    return results
