# web/routes/analyst.py
from flask import Blueprint, render_template
from web.models import (
    get_top_source_talkers,
    get_top_destination_talkers,
    get_alerts,
    get_assets
)

analyst_bp = Blueprint("analyst", __name__)


@analyst_bp.route("/dashboard")
def dashboard():
    return render_template(
        "analyst/dashboard.html",
        top_sources=get_top_source_talkers(),
        top_destinations=get_top_destination_talkers(),
        alerts=get_alerts(),
        assets=get_assets()
    )
