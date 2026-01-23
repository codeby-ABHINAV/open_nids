import sqlite3
import os

DB_PATH = "database/nids.db"
os.makedirs("database", exist_ok=True)

conn = sqlite3.connect(DB_PATH)
cursor = conn.cursor()

# Alerts table
cursor.execute("""
CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT,
    alert_type TEXT,
    src_ip TEXT,
    details TEXT,
    severity TEXT,
    status TEXT
)
""")

# Users table
cursor.execute("""
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE,
    password TEXT,
    role TEXT
)
""")

# Active users table
cursor.execute("""
CREATE TABLE IF NOT EXISTS active_users (
    username TEXT PRIMARY KEY,
    role TEXT,
    login_time TEXT
)
""")

# Default users
cursor.execute("""
INSERT OR IGNORE INTO users (username, password, role)
VALUES
('admin', 'admin123', 'admin'),
('analyst', 'analyst123', 'analyst')
""")

# Connection logs table
cursor.execute("""
CREATE TABLE IF NOT EXISTS connections (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT,
    src_ip TEXT,
    dst_ip TEXT,
    protocol TEXT,
    src_port INTEGER,
    dst_port INTEGER
)
""")

# Known devices table
cursor.execute("""
CREATE TABLE IF NOT EXISTS known_devices (
    ip_address TEXT PRIMARY KEY,
    first_seen TEXT
)
""")

# Asset inventory table
cursor.execute("""
CREATE TABLE IF NOT EXISTS assets (
    ip_address TEXT,
    port INTEGER,
    protocol TEXT,
    first_seen TEXT,
    PRIMARY KEY (ip_address, port, protocol)
)
""")


conn.commit()
conn.close()

print("[+] Database initialized with users")
