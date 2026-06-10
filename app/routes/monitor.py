from datetime import datetime

from flask import Blueprint, flash, redirect, render_template, request, send_file, url_for
from werkzeug.utils import secure_filename

from app.config import ALLOWED_EXTENSIONS, UPLOADS_DIR
from app.services.ai_engine import RAW_COLUMNS, generate_synthetic_traffic, generate_synthetic_traffic_exact, score_traffic, sort_by_severity, train_model
from app.services.auth_service import login_required, permission_required
from app.services.monitoring_service import export_events_csv, fetch_alerts, fetch_analytics, fetch_dashboard_snapshot, fetch_events, persist_batch, persist_uploaded_csv


monitor_bp = Blueprint("monitor", __name__)


def allowed_file(filename: str) -> bool:
    return "." in filename and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS


@monitor_bp.route("/")
@permission_required("dashboard")
def dashboard():
    return render_template("dashboard.html", snapshot=fetch_dashboard_snapshot())


@monitor_bp.route("/alerts")
@permission_required("alerts")
def alerts():
    return render_template("alerts.html", alerts=fetch_alerts())


@monitor_bp.route("/events")
@permission_required("events")
def events():
    preview_rows = sort_by_severity(score_traffic(generate_synthetic_traffic(samples_per_class=2, seed=303)))
    return render_template("events.html", events=fetch_events(), live_preview=preview_rows[:6])


@monitor_bp.route("/analytics")
@permission_required("analytics")
def analytics():
    return render_template("analytics.html", analytics=fetch_analytics())


@monitor_bp.route("/ingest", methods=["POST"])
@permission_required("ingest")
def ingest():
    file = request.files.get("traffic_file")
    if not file or not file.filename:
        flash("Choose a CSV file with network flow records.", "warning")
        return redirect(url_for("monitor.dashboard"))
    if not allowed_file(file.filename):
        flash("Only CSV uploads are supported in this implementation.", "danger")
        return redirect(url_for("monitor.dashboard"))
    path = UPLOADS_DIR / secure_filename(file.filename)
    file.save(path)
    try:
        stats = persist_uploaded_csv(path)
    except Exception as exc:
        flash(f"Upload failed: {exc}", "danger")
        return redirect(url_for("monitor.dashboard"))
    message = f"Ingested {stats['flow_count']} flows. Raised {stats['anomaly_count']} alerts."
    if stats["schema"] == "cicids-adapted":
        message += " CICIDS-style columns were adapted into the app schema automatically."
    if stats["chunk_count"] > 1:
        message += f" Processed the full upload in {stats['chunk_count']} chunks."
    flash(message, "success")
    return redirect(url_for("monitor.dashboard"))


@monitor_bp.route("/simulate", methods=["POST"])
@permission_required("simulate")
def simulate():
    try:
        sample_count = max(30, min(int(request.form.get("sample_count", "120")), 600))
    except ValueError:
        sample_count = 120
    stats = persist_batch(
        generate_synthetic_traffic_exact(total_samples=sample_count, seed=int(datetime.utcnow().timestamp()) % 100000),
        "synthetic-batch",
    )
    flash(f"Generated {stats['flow_count']} synthetic flows. Raised {stats['anomaly_count']} alerts.", "success")
    return redirect(url_for("monitor.dashboard"))


@monitor_bp.route("/retrain", methods=["POST"])
@permission_required("retrain")
def retrain():
    report = train_model()
    flash(f"Detection engine retrained. Macro F1: {report['ai_model']['macro_f1']:.3f}.", "success")
    return redirect(url_for("monitor.dashboard"))


@monitor_bp.route("/export/events")
@permission_required("export")
def export_events():
    return send_file(export_events_csv(), as_attachment=True, download_name="network-traffic-report.csv", mimetype="text/csv")


@monitor_bp.route("/sample-template")
@login_required
def sample_template():
    sample_path = UPLOADS_DIR / "network_flow_template.csv"
    generate_synthetic_traffic(samples_per_class=1, seed=7)[RAW_COLUMNS].to_csv(sample_path, index=False)
    return send_file(sample_path, as_attachment=True, download_name="network_flow_template.csv")
