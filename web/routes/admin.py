# web/routes/admin.py

from flask import Blueprint, render_template, request, redirect
from web.models import get_alerts, smart_clear_alerts

admin_bp = Blueprint("admin", __name__)


@admin_bp.route("/dashboard")
def dashboard():
    alerts = get_alerts()
    return render_template(
        "admin/dashboard.html",
        alerts=alerts
    )


# -------------------------------------------------
# ADMIN: SMART CLEAR ALERTS (ONE CLICK)
# -------------------------------------------------
@admin_bp.route("/clear-alerts", methods=["POST"])
def smart_clear():
    smart_clear_alerts()
    return redirect("/admin/dashboard")
