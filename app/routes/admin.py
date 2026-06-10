from flask import Blueprint, flash, redirect, render_template, request, url_for

from app.services.auth_service import permission_required
from app.services.database_service import (
    AdminConstraintError,
    DuplicateUserError,
    ROLES,
    admin_exists,
    create_or_update_settings,
    create_user,
    delete_user as delete_user_record,
    fetch_user_by_id,
    fetch_users,
)


admin_bp = Blueprint("admin", __name__)


@admin_bp.route("/settings", methods=["GET", "POST"])
@permission_required("settings")
def settings():
    if request.method == "POST":
        try:
            confidence_threshold = min(max(float(request.form.get("confidence_threshold", "0.60")), 0.0), 1.0)
            anomaly_score_threshold = min(max(float(request.form.get("anomaly_score_threshold", "0.55")), 0.0), 1.0)
        except ValueError:
            flash("Threshold values must be numeric.", "danger")
            return redirect(url_for("admin.settings"))
        create_or_update_settings(confidence_threshold, anomaly_score_threshold)
        flash("Alert thresholds updated.", "success")
        return redirect(url_for("admin.settings"))
    return render_template("settings.html")


@admin_bp.route("/users", methods=["GET", "POST"])
@permission_required("users")
def users():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip()
        password = request.form.get("password", "")
        role = request.form.get("role", "")
        if not username or not email or not password or role not in ROLES:
            flash("Provide username, email, password, and a valid role.", "danger")
            return redirect(url_for("admin.users"))
        if role == "admin" and admin_exists():
            flash("Only one admin account is allowed. Change the code to replace it.", "danger")
            return redirect(url_for("admin.users"))
        try:
            create_user(username, email, password, role)
        except AdminConstraintError:
            flash("Only one admin account is allowed. Change the code to replace it.", "danger")
            return redirect(url_for("admin.users"))
        except DuplicateUserError:
            flash("That username or email already exists.", "danger")
            return redirect(url_for("admin.users"))
        flash("User created.", "success")
        return redirect(url_for("admin.users"))
    return render_template(
        "users.html",
        users=fetch_users(),
        assignable_roles={key: label for key, label in ROLES.items() if key != "admin"},
    )


@admin_bp.route("/users/<int:user_id>/delete", methods=["POST"])
@permission_required("users")
def delete_user(user_id: int):
    target_user = fetch_user_by_id(user_id)
    if target_user is None:
        flash("User not found.", "danger")
        return redirect(url_for("admin.users"))
    if target_user["role"] == "admin":
        flash("Admin users cannot be deleted from the application. Change the code to remove them.", "danger")
        return redirect(url_for("admin.users"))
    try:
        delete_user_record(user_id)
    except AdminConstraintError:
        flash("Admin users cannot be deleted from the application. Change the code to remove them.", "danger")
        return redirect(url_for("admin.users"))
    flash("User removed.", "success")
    return redirect(url_for("admin.users"))
