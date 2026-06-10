from datetime import datetime

from flask import Flask, abort, jsonify, request

from app.config import BOOTSTRAP_DEMO_DATA, FLASK_DEBUG, SECRET_KEY, SESSION_COOKIE_SECURE, STATIC_DIR, TEMPLATES_DIR, ensure_directories
from app.routes.admin import admin_bp
from app.routes.auth import auth_bp
from app.routes.monitor import monitor_bp
from app.services.ai_engine import RAW_COLUMNS, load_artifacts
from app.services.auth_service import current_user, has_permission
from app.services.database_service import ROLES, init_db, seed_defaults, settings_row
from app.services.logging_service import log_request_event, log_security_event
from app.services.monitoring_service import bootstrap_demo_data
from app.utils.rate_limit import InMemoryRateLimiter
from app.utils.security import client_ip, is_static_request


def create_app():
    ensure_directories()
    app = Flask(__name__, template_folder=str(TEMPLATES_DIR), static_folder=str(STATIC_DIR))
    app.secret_key = SECRET_KEY
    app.config["SESSION_COOKIE_HTTPONLY"] = True
    app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
    app.config["SESSION_COOKIE_SECURE"] = SESSION_COOKIE_SECURE
    app.config["DEBUG"] = FLASK_DEBUG
    load_artifacts()
    init_db()
    seed_defaults()
    if BOOTSTRAP_DEMO_DATA:
        bootstrap_demo_data()

    request_limiter = InMemoryRateLimiter(max_requests=180, window_seconds=60)
    auth_limiter = InMemoryRateLimiter(max_requests=12, window_seconds=60)

    app.register_blueprint(auth_bp)
    app.register_blueprint(monitor_bp)
    app.register_blueprint(admin_bp)

    @app.get("/healthz")
    def healthcheck():
        return jsonify({"status": "ok"}), 200

    @app.before_request
    def guard_requests():
        if is_static_request():
            return None
        ip = client_ip()
        endpoint = request.endpoint or "unknown"
        limiter = auth_limiter if endpoint == "auth.login" else request_limiter
        if not limiter.allow(f"{ip}:{endpoint}"):
            log_security_event(f"rate_limited ip={ip} endpoint={endpoint}")
            abort(429)
        return None

    @app.after_request
    def apply_security_headers(response):
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Cache-Control"] = "no-store"
        log_request_event(
            f"method={request.method} path={request.path} status={response.status_code} ip={client_ip()}"
        )
        return response

    @app.context_processor
    def inject_globals():
        _, _, _, report = load_artifacts()
        return {
            "current_year": datetime.now().year,
            "model_report": report,
            "raw_columns": RAW_COLUMNS,
            "current_user": current_user(),
            "role_labels": ROLES,
            "can": lambda permission: has_permission(permission),
            "system_settings": settings_row(),
        }

    return app


app = create_app()
