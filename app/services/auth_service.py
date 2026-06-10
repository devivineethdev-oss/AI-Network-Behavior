from functools import wraps

from flask import flash, redirect, session, url_for
from werkzeug.security import check_password_hash

from app.services.database_service import ROLES, fetch_user_by_id, fetch_user_by_username
from app.services.logging_service import log_security_event


ROLE_PERMISSIONS = {
    "admin": {"dashboard", "alerts", "events", "analytics", "ingest", "simulate", "retrain", "settings", "users", "export"},
    "analyst": {"dashboard", "alerts", "events", "analytics", "export"},
    "viewer": {"dashboard", "alerts", "events", "analytics"},
}


def current_user():
    if "user_id" not in session:
        return None
    return fetch_user_by_id(session["user_id"])


def authenticate(username: str, password: str):
    user = fetch_user_by_username(username, include_password=True)
    if user and check_password_hash(user["password_hash"], password):
        log_security_event(f"login_success username={username} role={user['role']}")
        return user
    log_security_event(f"login_failure username={username}")
    return None


def has_permission(permission: str) -> bool:
    user = current_user()
    return bool(user and permission in ROLE_PERMISSIONS.get(user["role"], set()))


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if not current_user():
            return redirect(url_for("auth.login"))
        return view(*args, **kwargs)

    return wrapped


def permission_required(permission: str):
    def decorator(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            user = current_user()
            if not user:
                return redirect(url_for("auth.login"))
            if permission not in ROLE_PERMISSIONS.get(user["role"], set()):
                log_security_event(
                    f"permission_denied username={user['username']} role={user['role']} permission={permission}"
                )
                flash("Your role does not allow that action.", "danger")
                return redirect(url_for("monitor.dashboard"))
            return view(*args, **kwargs)

        return wrapped

    return decorator
