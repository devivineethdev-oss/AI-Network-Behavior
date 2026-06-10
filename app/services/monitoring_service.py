import csv
import io
from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path

import pandas as pd
from pymongo import ReturnDocument

from app.services.ai_engine import (
    FEATURE_COLUMNS,
    UPLOAD_CHUNK_SIZE,
    generate_synthetic_traffic,
    prepare_uploaded_traffic,
    score_traffic,
)
from app.services.database_service import (
    alerts_collection,
    fetch_users as fetch_all_users,
    get_db,
    settings_row,
    traffic_collection,
)
from app.services.deep_learning_service import deep_learning_status
from app.services.geolocation_service import geolocate_ip
from app.services.stream_service import publish_event, recent_stream_events, stream_status
from app.services.threat_intel_service import compare_flow


def should_raise_alert(result, thresholds) -> bool:
    return result.binary_label in {"suspicious", "attack"} and (
        result.confidence >= thresholds["confidence_threshold"] or result.anomaly_score >= thresholds["anomaly_score_threshold"]
    )


def _next_sequence(name: str) -> int:
    counter = get_db()["counters"].find_one_and_update(
        {"_id": name},
        {"$inc": {"value": 1}},
        upsert=True,
        return_document=ReturnDocument.AFTER,
    )
    return int(counter["value"])


def _group_count(documents, field: str, limit: int | None = None):
    counter = Counter(doc.get(field) for doc in documents if doc.get(field) is not None)
    rows = [{field: key, "total": total} for key, total in counter.most_common(limit)]
    return rows


def _safe_percentage(value: int, total: int) -> float:
    if total <= 0:
        return 0.0
    return round((value / total) * 100, 1)


def _behavior_summary(traffic_docs):
    total = len(traffic_docs)
    regular_docs = [doc for doc in traffic_docs if doc.get("label") == "normal"]
    irregular_docs = [doc for doc in traffic_docs if doc.get("label") in {"suspicious", "attack"}]

    regular_protocols = Counter(doc.get("protocol", "Unknown") for doc in regular_docs)
    irregular_labels = Counter(doc.get("predicted_label", "unknown") for doc in irregular_docs)

    regular_avg_confidence = (
        round(sum(float(doc.get("confidence", 0.0)) for doc in regular_docs) / len(regular_docs), 3)
        if regular_docs
        else 0.0
    )
    irregular_avg_confidence = (
        round(sum(float(doc.get("confidence", 0.0)) for doc in irregular_docs) / len(irregular_docs), 3)
        if irregular_docs
        else 0.0
    )

    return {
        "regular_events": len(regular_docs),
        "irregular_events": len(irregular_docs),
        "regularity_index": _safe_percentage(len(regular_docs), total),
        "irregularity_index": _safe_percentage(len(irregular_docs), total),
        "regular_protocols": [{"protocol": key, "total": total} for key, total in regular_protocols.most_common(4)],
        "irregular_patterns": [{"label": key, "total": total} for key, total in irregular_labels.most_common(4)],
        "regular_avg_confidence": regular_avg_confidence,
        "irregular_avg_confidence": irregular_avg_confidence,
    }


def persist_batch(df: pd.DataFrame, source_name: str):
    results = score_traffic(df)
    thresholds = settings_row()
    if thresholds is None:
        raise RuntimeError("System settings are unavailable. Reinitialize the application and try again.")

    traffic = traffic_collection()
    alerts = alerts_collection()
    created_at = datetime.utcnow().isoformat()
    alert_count = 0
    critical_count = 0

    for result in results:
        feature_payload = dict(result.features)
        feature_payload["packet_size"] = result.features.get("packet_size_mean", 0.0)
        source_geo = geolocate_ip(result.src_ip)
        destination_geo = geolocate_ip(result.dst_ip)
        intel = compare_flow(result.src_ip, result.dst_ip)
        explainability = list(result.rule_hits)
        if result.features.get("packets_per_second", 0) > 100:
            explainability.append("High packet rate detected")
        if result.features.get("destination_port", 0) not in {53, 80, 123, 443, 8080}:
            explainability.append("Unusual destination port")
        if intel["matched"]:
            explainability.append("Threat intelligence match found")

        traffic_id = _next_sequence("network_traffic")
        traffic.insert_one(
            {
                "id": traffic_id,
                "timestamp": result.timestamp,
                "source_ip": result.src_ip,
                "destination_ip": result.dst_ip,
                "protocol": result.protocol,
                "packet_size": float(feature_payload.get("packet_size_mean", 0.0)),
                "flow_duration": float(feature_payload.get("flow_duration", 0.0)),
                "label": result.binary_label,
                "predicted_label": result.predicted_label,
                "confidence": result.confidence,
                "anomaly_score": result.anomaly_score,
                "severity": result.severity,
                "reason": result.reason,
                "recommended_action": result.recommended_action,
                "ingestion_source": source_name,
                "features": feature_payload,
                "metadata": {
                    "rule_hits": result.rule_hits,
                    "explainability": explainability[:4],
                    "source_geo": source_geo,
                    "destination_geo": destination_geo,
                    "threat_intel": intel,
                },
            }
        )

        publish_event(
            {
                "traffic_id": traffic_id,
                "source_ip": result.src_ip,
                "destination_ip": result.dst_ip,
                "label": result.binary_label,
                "predicted_label": result.predicted_label,
            }
        )

        if should_raise_alert(result, thresholds):
            alert_count += 1
            if result.severity == "critical":
                critical_count += 1
            alerts.insert_one(
                {
                    "id": _next_sequence("alerts"),
                    "alert_type": f"{result.binary_label.title()} {result.predicted_label.replace('_', ' ').title()}",
                    "source_ip": result.src_ip,
                    "destination_ip": result.dst_ip,
                    "confidence_score": result.confidence,
                    "timestamp": created_at,
                    "status": "open",
                    "severity": result.severity,
                    "traffic_id": traffic_id,
                    "analyst_note": result.recommended_action,
                }
            )

    return {"flow_count": len(results), "anomaly_count": alert_count, "critical_count": critical_count}


def persist_uploaded_csv(path: str | Path, chunk_size: int = UPLOAD_CHUNK_SIZE):
    source_path = Path(path)
    aggregated = {
        "flow_count": 0,
        "anomaly_count": 0,
        "critical_count": 0,
        "input_rows": 0,
        "processed_rows": 0,
        "chunk_count": 0,
        "truncated": False,
        "schema": None,
    }

    for chunk in pd.read_csv(source_path, chunksize=chunk_size):
        prepared_df, ingest_meta = prepare_uploaded_traffic(chunk, max_rows=None)
        stats = persist_batch(prepared_df, source_path.name)
        aggregated["flow_count"] += stats["flow_count"]
        aggregated["anomaly_count"] += stats["anomaly_count"]
        aggregated["critical_count"] += stats["critical_count"]
        aggregated["input_rows"] += ingest_meta["input_rows"]
        aggregated["processed_rows"] += ingest_meta["processed_rows"]
        aggregated["chunk_count"] += 1
        aggregated["schema"] = ingest_meta["schema"]

    return aggregated


def bootstrap_demo_data():
    if traffic_collection().count_documents({}) == 0:
        df = generate_synthetic_traffic(samples_per_class=24, seed=101)
        persist_batch(df, "synthetic-bootstrap")


def fetch_dashboard_snapshot():
    traffic_docs = list(traffic_collection().find({}, {"_id": 0}))
    alert_docs = list(alerts_collection().find({}, {"_id": 0}))
    traffic_by_id = {doc["id"]: doc for doc in traffic_docs}
    behavior_summary = _behavior_summary(traffic_docs)

    overview = {
        "total_events": len(traffic_docs),
        "attacks": sum(1 for doc in traffic_docs if doc["label"] == "attack"),
        "suspicious": sum(1 for doc in traffic_docs if doc["label"] == "suspicious"),
        "critical_alerts": sum(1 for doc in traffic_docs if doc["severity"] == "critical"),
        "suspicious_ips": len({doc["source_ip"] for doc in traffic_docs if doc["label"] in {"suspicious", "attack"}}),
    }
    alert_overview = {
        "total_alerts": len(alert_docs),
        "open_alerts": sum(1 for doc in alert_docs if doc["status"] == "open"),
    }

    recent_alerts = []
    for alert in sorted(alert_docs, key=lambda item: item["id"], reverse=True)[:8]:
        traffic = traffic_by_id.get(alert["traffic_id"], {})
        recent_alerts.append(
            {
                "alert_title": alert["alert_type"],
                "src_ip": alert["source_ip"],
                "dst_ip": alert["destination_ip"],
                "severity": alert["severity"],
                "status": alert["status"],
                "confidence_score": alert["confidence_score"],
                "predicted_label": traffic.get("predicted_label", "unknown"),
            }
        )

    recent_events = []
    for event in sorted(traffic_docs, key=lambda item: item["id"], reverse=True)[:10]:
        recent_events.append(
            {
                "flow_id": f"flow-{event['id']:06d}",
                "observed_at": event["timestamp"],
                "src_ip": event["source_ip"],
                "dst_ip": event["destination_ip"],
                "protocol": event["protocol"],
                "predicted_label": event["predicted_label"],
                "binary_label": event["label"],
                "severity": event["severity"],
                "confidence": event["confidence"],
                "anomaly_score": event["anomaly_score"],
                "reason": event["reason"],
            }
        )

    by_label = [{"predicted_label": row["predicted_label"], "total": row["total"]} for row in _group_count(traffic_docs, "predicted_label")]
    by_protocol = [{"protocol": row["protocol"], "total": row["total"]} for row in _group_count(traffic_docs, "protocol")]

    targeted_counter = Counter(doc["destination_ip"] for doc in traffic_docs if doc["label"] in {"suspicious", "attack"})
    targeted_assets = [{"dst_ip": key, "total": total} for key, total in targeted_counter.most_common(5)]

    port_counter = Counter()
    for doc in traffic_docs:
        destination_port = doc.get("features", {}).get("destination_port")
        if destination_port is not None:
            port_counter[int(destination_port)] += 1
    top_ports = [{"destination_port": key, "total": total} for key, total in port_counter.most_common(8)]

    ingestion_map = defaultdict(lambda: {"flow_count": 0, "anomaly_count": 0, "created_at": ""})
    for doc in traffic_docs:
        ingestion = ingestion_map[doc["ingestion_source"]]
        ingestion["flow_count"] += 1
        if doc["label"] in {"suspicious", "attack"}:
            ingestion["anomaly_count"] += 1
        ingestion["created_at"] = max(ingestion["created_at"], doc["timestamp"])
    ingestions = [
        {
            "source_name": source_name,
            "source_type": "batch",
            "flow_count": values["flow_count"],
            "anomaly_count": values["anomaly_count"],
            "created_at": values["created_at"],
        }
        for source_name, values in sorted(ingestion_map.items(), key=lambda item: item[1]["created_at"], reverse=True)[:6]
    ]

    return {
        "overview": overview,
        "behavior_summary": behavior_summary,
        "alert_overview": alert_overview,
        "recent_alerts": recent_alerts,
        "recent_events": recent_events,
        "by_label": by_label,
        "by_protocol": by_protocol,
        "targeted_assets": targeted_assets,
        "top_ports": top_ports,
        "ingestions": ingestions,
        "stream_status": stream_status(),
        "stream_events": recent_stream_events(),
    }


def fetch_alerts():
    traffic_by_id = {doc["id"]: doc for doc in traffic_collection().find({}, {"_id": 0, "id": 1, "predicted_label": 1, "reason": 1})}
    rows = []
    for alert in alerts_collection().find({}, {"_id": 0}).sort("id", -1):
        traffic = traffic_by_id.get(alert["traffic_id"], {})
        item = {
            "alert_title": alert["alert_type"],
            "src_ip": alert["source_ip"],
            "dst_ip": alert["destination_ip"],
            "confidence": alert["confidence_score"],
            "severity": alert["severity"],
            "status": alert["status"],
            "analyst_note": alert.get("analyst_note", ""),
            "predicted_label": traffic.get("predicted_label", "unknown"),
            "reason": traffic.get("reason", "No explanation available."),
        }
        item["intel"] = compare_flow(item["src_ip"], item["dst_ip"])
        item["source_geo"] = geolocate_ip(item["src_ip"])
        item["destination_geo"] = geolocate_ip(item["dst_ip"])
        rows.append(item)
    return rows


def fetch_events(limit: int = 80):
    parsed = []
    for event in traffic_collection().find({}, {"_id": 0}).sort("id", -1).limit(limit):
        item = {
            "id": event["id"],
            "flow_id": f"flow-{event['id']:06d}",
            "observed_at": event["timestamp"],
            "src_ip": event["source_ip"],
            "dst_ip": event["destination_ip"],
            "protocol": event["protocol"],
            "predicted_label": event["predicted_label"],
            "binary_label": event["label"],
            "severity": event["severity"],
            "confidence": event["confidence"],
            "anomaly_score": event["anomaly_score"],
            "reason": event["reason"],
            "recommended_action": event["recommended_action"],
            "features": event.get("features", {}),
            "rule_hits": event.get("metadata", {}).get("rule_hits", []),
            "explainability": event.get("metadata", {}).get("explainability", []),
            "source_geo": event.get("metadata", {}).get("source_geo", {}),
            "destination_geo": event.get("metadata", {}).get("destination_geo", {}),
            "threat_intel": event.get("metadata", {}).get("threat_intel", {"matched": False}),
        }
        parsed.append(item)
    return parsed


def fetch_analytics():
    traffic_docs = list(traffic_collection().find({}, {"_id": 0}))
    behavior_summary = _behavior_summary(traffic_docs)
    severity_rows = [{"severity": row["severity"], "total": row["total"]} for row in _group_count(traffic_docs, "severity")]
    detection_rows = [{"binary_label": row["label"], "total": row["total"]} for row in _group_count(traffic_docs, "label")]
    protocol_rows = [{"protocol": row["protocol"], "total": row["total"]} for row in _group_count(traffic_docs, "protocol")]

    attack_groups = defaultdict(lambda: {"confidence_total": 0.0, "total": 0})
    for doc in traffic_docs:
        if doc["label"] in {"suspicious", "attack"}:
            group = attack_groups[doc["predicted_label"]]
            group["confidence_total"] += float(doc["confidence"])
            group["total"] += 1
    anomaly_rows = sorted(
        [
            {
                "predicted_label": label,
                "avg_confidence": values["confidence_total"] / values["total"],
                "total": values["total"],
            }
            for label, values in attack_groups.items()
            if values["total"] > 0
        ],
        key=lambda item: item["total"],
        reverse=True,
    )

    users = []
    user_role_counts = Counter(user["role"] for user in fetch_all_users())
    for role, total in sorted(user_role_counts.items()):
        users.append({"role": role, "total": total})

    events = fetch_events(limit=250)
    numeric_summary = {feature: {"avg": 0.0, "max": 0.0} for feature in FEATURE_COLUMNS}
    if events:
        frame = pd.DataFrame([event["features"] for event in events])
        for feature in FEATURE_COLUMNS:
            if feature in frame:
                numeric_summary[feature] = {"avg": float(frame[feature].mean()), "max": float(frame[feature].max())}

    return {
        "behavior_summary": behavior_summary,
        "severity_rows": severity_rows,
        "anomaly_rows": anomaly_rows,
        "detection_rows": detection_rows,
        "protocol_rows": protocol_rows,
        "users": users,
        "numeric_summary": numeric_summary,
        "ingestion_rows": fetch_dashboard_snapshot()["ingestions"],
        "stream_status": stream_status(),
        "deep_learning": deep_learning_status(),
    }


def fetch_users():
    return fetch_all_users()


def export_events_csv():
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["id", "timestamp", "source_ip", "destination_ip", "protocol", "label", "predicted_label", "confidence", "anomaly_score", "severity"])
    rows = traffic_collection().find(
        {},
        {
            "_id": 0,
            "id": 1,
            "timestamp": 1,
            "source_ip": 1,
            "destination_ip": 1,
            "protocol": 1,
            "label": 1,
            "predicted_label": 1,
            "confidence": 1,
            "anomaly_score": 1,
            "severity": 1,
        },
    ).sort("id", -1).limit(500)
    for row in rows:
        writer.writerow(
            [
                row["id"],
                row["timestamp"],
                row["source_ip"],
                row["destination_ip"],
                row["protocol"],
                row["label"],
                row["predicted_label"],
                row["confidence"],
                row["anomaly_score"],
                row["severity"],
            ]
        )
    payload = io.BytesIO(output.getvalue().encode("utf-8"))
    payload.seek(0)
    return payload
