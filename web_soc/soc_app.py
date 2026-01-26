from flask import Flask, render_template
import sqlite3
from collections import Counter

DB = "database/nids.db"

app = Flask(__name__, template_folder="templates", static_folder="static")

def query(sql, args=()):
    conn = sqlite3.connect(DB)
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()
    cur.execute(sql, args)
    rows = cur.fetchall()
    conn.close()
    return rows

@app.route("/")
def dashboard():
    alerts = query("SELECT alert_type, src_ip, severity FROM alerts")

    total_alerts = len(alerts)
    critical = sum(1 for a in alerts if a["severity"] == "Critical")

    top_attackers = Counter(a["src_ip"] for a in alerts).most_common(5)
    attack_types = Counter(a["alert_type"] for a in alerts).most_common(5)

    return render_template(
        "dashboard.html",
        total_alerts=total_alerts,
        critical=critical,
        top_attackers=top_attackers,
        attack_types=attack_types
    )

if __name__ == "__main__":
    app.run(debug=True)
