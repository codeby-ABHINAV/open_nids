# web/routes/auth.py
from flask import Blueprint, render_template, request, redirect, session

auth_bp = Blueprint("auth", __name__)


@auth_bp.route("/", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        role = request.form.get("role")
        session["role"] = role
        if role == "admin":
            return redirect("/admin/dashboard")
        return redirect("/analyst/dashboard")

    return render_template("auth/login.html")
