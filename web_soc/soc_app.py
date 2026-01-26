from flask import Flask, render_template, request, redirect, url_for, session
import sqlite3
from collections import Counter

# ================== CONFIG ==================
DB = "database/nids.db"

app = Flask(
    __name__,
    template_folder="templates",
    static_folder="static"
)
app.secret_key = "open-nids-secret-key"

# ================== DB HELPER ==================
def query(sql, args=()):
    conn = sqlite3.connect(DB)
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()
    cur.execute(sql, args)
    rows = cur.fetchall()
    conn.close()
    return rows

# ================== INSIGHTS ENGINE ==================
def generate_insights(alerts):
    insights = []

    if not alerts:
        insights.append({
            "title": "No Active Threats",
            "message": "No security alerts are currently present.",
            "recommendation": "Continue routine monitoring of the network."
        })
        return insights

    attack_counts = Counter(a["alert_type"] for a in alerts)
    ip_counts = Counter(a["src_ip"] for a in alerts)
    critical_count = sum(1 for a in alerts if a["severity"] == "Critical")

    # Insight 1: Dominant attack type
    top_attack, top_attack_count = attack_counts.most_common(1)[0]
    insights.append({
        "title": "Dominant Attack Pattern",
        "message": f"{top_attack} is the most frequently detected attack.",
        "recommendation": "Review firewall rules and strengthen controls related to this attack type."
    })

    # Insight 2: Repeated attacker
    top_ip, ip_count = ip_counts.most_common(1)[0]
    if ip_count >= 3:
        insights.append({
            "title": "Repeated Attack Source",
            "message": f"Source IP {top_ip} generated multiple alerts.",
            "recommendation": "Consider blocking or rate-limiting this IP at the network perimeter."
        })

    # Insight 3: Critical threats
    if critical_count > 0:
        insights.append({
            "title": "Critical Severity Threats",
            "message": f"{critical_count} critical severity alerts detected.",
            "recommendation": "Immediate investigation and incident response is recommended."
        })

    # Insight 4: Multiple attack types
    if len(attack_counts) >= 3:
        insights.append({
            "title": "Multi-Vector Attack Activity",
            "message": "Multiple different attack types have been detected.",
            "recommendation": "Review IDS correlation rules and assess coordinated attack risks."
        })

    return insights

# ================== AUTH ROUTES ==================
@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username")
        password = request.form.get("password")

        # Demo credentials (acceptable for academic SOC)
        if username == "admin" and password == "admin":
            session["role"] = "admin"
            return redirect(url_for("dashboard"))

        if username == "analyst" and password == "analyst":
            session["role"] = "analyst"
            return redirect(url_for("dashboard"))

        return render_template("auth/login.html", error="Invalid username or password")

    return render_template("auth/login.html")

@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))

# ================== SOC DASHBOARD ==================
@app.route("/")
def dashboard():
    if "role" not in session:
        return redirect(url_for("login"))

    alerts = query("""
        SELECT alert_type, src_ip, severity, timestamp
        FROM alerts
        ORDER BY timestamp DESC
        LIMIT 50
    """)

    total_alerts = len(alerts)
    critical = sum(1 for a in alerts if a["severity"] == "Critical")

    # Exclude any non-operational labels if present
    EXCLUDED_TYPES = ["Controlled Attack"]

    top_attackers = Counter(
        a["src_ip"] for a in alerts
    ).most_common(5)

    attack_types = Counter(
        a["alert_type"]
        for a in alerts
        if a["alert_type"] not in EXCLUDED_TYPES
    ).most_common(5)

    insights = generate_insights(alerts)

    return render_template(
        "dashboard.html",
        role=session["role"],
        alerts=alerts,
        total_alerts=total_alerts,
        critical=critical,
        top_attackers=top_attackers,
        attack_types=attack_types,
        insights=insights
    )

# ================== RUN ==================
if __name__ == "__main__":
    app.run(debug=True)
