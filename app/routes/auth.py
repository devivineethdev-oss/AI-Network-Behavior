from flask import Blueprint, flash, redirect, render_template, request, session, url_for

from app.config import DEFAULT_USER_SEEDS, SEED_DEFAULT_USERS
from app.services.auth_service import authenticate, current_user
from app.services.database_service import ROLES
from app.services.logging_service import log_security_event


auth_bp = Blueprint("auth", __name__)


@auth_bp.route("/login", methods=["GET", "POST"])
def login():
    if current_user():
        return redirect(url_for("monitor.dashboard"))
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        user = authenticate(username, password)
        if user:
            session["user_id"] = user["id"]
            flash(f"Signed in as {ROLES[user['role']]}.", "success")
            return redirect(url_for("monitor.dashboard"))
        flash("Invalid username or password.", "danger")
    return render_template(
        "login.html",
        seeded_users=DEFAULT_USER_SEEDS if SEED_DEFAULT_USERS else (),
    )


@auth_bp.route("/logout")
def logout():
    user = current_user()
    if user:
        log_security_event(f"logout username={user['username']} role={user['role']}")
    session.clear()
    flash("Signed out.", "success")
    return redirect(url_for("auth.login"))
