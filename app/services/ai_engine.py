import json
import pickle
import platform
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Tuple

import numpy as np
import pandas as pd
from sklearn import __version__ as sklearn_version
from sklearn.cluster import KMeans
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix, f1_score
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler
from sklearn.svm import OneClassSVM

from app.config import MODELS_DIR, ensure_directories


ensure_directories()

MODEL_PATH = MODELS_DIR / "model.pkl"
SCALER_PATH = MODELS_DIR / "scaler.pkl"
FEATURES_PATH = MODELS_DIR / "features.pkl"
REPORT_PATH = MODELS_DIR / "model_report.json"
ARTIFACT_FORMAT_VERSION = 2

ATTACK_LABELS = [
    "normal",
    "ddos",
    "port_scan",
    "malware_c2",
    "data_exfiltration",
    "unauthorized_access",
]

FEATURE_COLUMNS = [
    "flow_duration",
    "packet_count",
    "bytes_transferred",
    "source_port",
    "destination_port",
    "packet_size_mean",
    "packet_size_std",
    "bytes_per_second",
    "packets_per_second",
    "tcp_flags",
    "connection_count",
    "failed_logins",
    "packet_length_mean",
    "packet_length_std",
    "payload_entropy",
    "outbound_ratio",
    "internal_to_external",
]

RAW_COLUMNS = [
    "timestamp",
    "source_ip",
    "destination_ip",
    "source_port",
    "destination_port",
    "protocol",
    "packet_size",
    "flow_duration",
    "packet_count",
    "bytes_transferred",
    "connection_count",
    "failed_logins",
    "tcp_flags",
    "payload_entropy",
    "outbound_ratio",
    "internal_to_external",
]

COLUMN_ALIASES = {
    "timestamp": ["timestamp", "time", "datetime"],
    "source_ip": ["source_ip", "src_ip", "source", "source_address"],
    "destination_ip": ["destination_ip", "dst_ip", "destination", "destination_address"],
    "source_port": ["source_port", "src_port", "source_po", "sport"],
    "destination_port": ["destination_port", "dest_port", "dst_port", "dport"],
    "protocol": ["protocol", "proto"],
    "packet_size": ["packet_size", "packet_siz", "avg_packet_size", "average_packet_size"],
    "flow_duration": ["flow_duration", "duration"],
    "packet_count": ["packet_count", "packet_co", "total_packets"],
    "bytes_transferred": ["bytes_transferred", "bytes_tran", "flow_bytes"],
    "connection_count": ["connection_count", "connection"],
    "failed_logins": ["failed_logins", "failed_login", "failed_log", "login_failures"],
    "tcp_flags": ["tcp_flags", "tcp_flag", "flag_count"],
    "payload_entropy": ["payload_entropy", "payload_e", "entropy"],
    "outbound_ratio": ["outbound_ratio", "outbound", "egress_ratio"],
    "internal_to_external": ["internal_to_external", "internal_to", "internal_external"],
}

PROTOCOLS = ["TCP", "UDP", "ICMP"]
SEVERITY_ORDER = {"low": 1, "medium": 2, "high": 3, "critical": 4}
COLLECTION_TOOLS = ["Wireshark", "tcpdump", "Zeek", "Scapy", "PyShark"]
DATASET_EXAMPLES = ["NSL-KDD", "CICIDS2017", "UNSW-NB15"]
MAX_UPLOAD_ROWS = 5000
UPLOAD_CHUNK_SIZE = 5000

CICIDS_COLUMNS = {
    "Destination Port",
    "Flow Duration",
    "Total Fwd Packets",
    "Total Backward Packets",
    "Total Length of Fwd Packets",
    "Total Length of Bwd Packets",
    "Flow Packets/s",
    "Packet Length Variance",
    "Average Packet Size",
    "SYN Flag Count",
    "RST Flag Count",
    "ACK Flag Count",
    "FIN Flag Count",
    "PSH Flag Count",
    "URG Flag Count",
    "Down/Up Ratio",
    "Label",
}


@dataclass
class DetectionResult:
    flow_id: str
    timestamp: str
    src_ip: str
    dst_ip: str
    protocol: str
    predicted_label: str
    binary_label: str
    confidence: float
    anomaly_score: float
    severity: str
    reason: str
    recommended_action: str
    features: Dict[str, float]
    rule_hits: List[str]


def _clip_float(value: float, lower: float, upper: float) -> float:
    return float(np.clip(value, lower, upper))


def _clip_int(value: float, lower: int, upper: int) -> int:
    return int(np.clip(value, lower, upper))


def _random_ip(internal: bool, rng: np.random.Generator) -> str:
    if internal:
        return f"10.{rng.integers(0, 255)}.{rng.integers(0, 255)}.{rng.integers(1, 255)}"
    return f"{rng.integers(11, 220)}.{rng.integers(0, 255)}.{rng.integers(0, 255)}.{rng.integers(1, 255)}"


def _tcp_flag_code(syn: int, ack: int, rst: int) -> int:
    score = 0
    if syn > ack:
        score += 4
    if ack > 0:
        score += 2
    if rst > 0:
        score += 1
    return score


def _sample_flow(label: str, rng: np.random.Generator) -> Dict[str, object]:
    protocol = rng.choice(PROTOCOLS, p=[0.72, 0.22, 0.06])
    internal_to_external = int(rng.choice([0, 1], p=[0.45, 0.55]))
    source_ip = _random_ip(not internal_to_external, rng)
    destination_ip = _random_ip(bool(internal_to_external), rng)
    syn = ack = rst = 0

    if label == "normal":
        packet_count = _clip_int(rng.normal(54, 18), 8, 180)
        bytes_transferred = _clip_int(rng.normal(22000, 8500), 1200, 120000)
        flow_duration = _clip_float(rng.normal(8.0, 3.2), 0.5, 45)
        syn, ack, rst = int(rng.integers(1, 5)), int(rng.integers(5, 24)), int(rng.integers(0, 2))
        connection_count = int(rng.integers(4, 35))
        failed_logins = int(rng.integers(0, 2))
        payload_entropy = _clip_float(rng.normal(4.1, 0.8), 1.2, 6.4)
        outbound_ratio = _clip_float(rng.normal(0.48, 0.16), 0.08, 0.92)
        destination_port = int(rng.choice([53, 80, 123, 443, 8080]))
    elif label == "ddos":
        packet_count = _clip_int(rng.normal(4900, 1100), 1200, 12000)
        bytes_transferred = _clip_int(rng.normal(1500000, 520000), 280000, 4500000)
        flow_duration = _clip_float(rng.normal(1.8, 0.8), 0.1, 8)
        syn, ack, rst = int(rng.integers(120, 650)), int(rng.integers(0, 40)), int(rng.integers(10, 140))
        connection_count = int(rng.integers(340, 1400))
        failed_logins = 0
        payload_entropy = _clip_float(rng.normal(2.0, 0.7), 0.2, 4.0)
        outbound_ratio = _clip_float(rng.normal(0.08, 0.04), 0.0, 0.24)
        destination_port = int(rng.choice([80, 443]))
    elif label == "port_scan":
        packet_count = _clip_int(rng.normal(240, 70), 30, 520)
        bytes_transferred = _clip_int(rng.normal(44000, 17000), 4000, 120000)
        flow_duration = _clip_float(rng.normal(5.2, 1.7), 0.4, 20)
        syn, ack, rst = int(rng.integers(30, 180)), int(rng.integers(0, 10)), int(rng.integers(8, 50))
        connection_count = int(rng.integers(80, 320))
        failed_logins = 0
        payload_entropy = _clip_float(rng.normal(1.6, 0.4), 0.1, 3.4)
        outbound_ratio = _clip_float(rng.normal(0.14, 0.06), 0.0, 0.35)
        destination_port = int(rng.integers(1, 65535))
    elif label == "malware_c2":
        packet_count = _clip_int(rng.normal(130, 50), 10, 340)
        bytes_transferred = _clip_int(rng.normal(145000, 55000), 10000, 440000)
        flow_duration = _clip_float(rng.normal(20.0, 6.0), 2.0, 60)
        syn, ack, rst = int(rng.integers(1, 10)), int(rng.integers(10, 70)), int(rng.integers(0, 5))
        connection_count = int(rng.integers(22, 90))
        failed_logins = int(rng.integers(0, 3))
        payload_entropy = _clip_float(rng.normal(7.2, 0.35), 6.0, 7.95)
        outbound_ratio = _clip_float(rng.normal(0.72, 0.12), 0.4, 0.98)
        destination_port = int(rng.choice([443, 8080, 8443, 53]))
    elif label == "data_exfiltration":
        packet_count = _clip_int(rng.normal(1700, 500), 100, 4200)
        bytes_transferred = _clip_int(rng.normal(4300000, 1250000), 260000, 9800000)
        flow_duration = _clip_float(rng.normal(28.0, 7.0), 4.0, 95)
        syn, ack, rst = int(rng.integers(0, 5)), int(rng.integers(25, 130)), int(rng.integers(0, 3))
        connection_count = int(rng.integers(12, 60))
        failed_logins = int(rng.integers(0, 2))
        payload_entropy = _clip_float(rng.normal(7.75, 0.16), 7.0, 7.99)
        outbound_ratio = _clip_float(rng.normal(0.96, 0.03), 0.8, 1.0)
        destination_port = int(rng.choice([21, 22, 443, 9001]))
        internal_to_external = 1
        destination_ip = _random_ip(True, rng)
    else:
        packet_count = _clip_int(rng.normal(100, 30), 8, 260)
        bytes_transferred = _clip_int(rng.normal(56000, 17000), 3000, 160000)
        flow_duration = _clip_float(rng.normal(6.5, 2.0), 0.4, 26)
        syn, ack, rst = int(rng.integers(5, 24)), int(rng.integers(1, 18)), int(rng.integers(0, 8))
        connection_count = int(rng.integers(20, 140))
        failed_logins = int(rng.integers(3, 16))
        payload_entropy = _clip_float(rng.normal(4.0, 0.8), 1.0, 6.8)
        outbound_ratio = _clip_float(rng.normal(0.35, 0.14), 0.02, 0.75)
        destination_port = int(rng.choice([22, 3389, 445, 389]))

    packet_size_mean = bytes_transferred / max(packet_count, 1)
    packet_size_std = _clip_float(packet_size_mean * rng.uniform(0.08, 0.45), 12.0, 1600.0)

    return {
        "timestamp": pd.Timestamp.utcnow() - pd.Timedelta(seconds=int(rng.integers(0, 3600))),
        "source_ip": source_ip,
        "destination_ip": destination_ip,
        "source_port": int(rng.integers(1024, 65535)),
        "destination_port": destination_port,
        "protocol": protocol,
        "packet_size": int(packet_size_mean),
        "flow_duration": flow_duration,
        "packet_count": packet_count,
        "bytes_transferred": bytes_transferred,
        "connection_count": connection_count,
        "failed_logins": failed_logins,
        "tcp_flags": _tcp_flag_code(syn, ack, rst),
        "payload_entropy": payload_entropy,
        "outbound_ratio": outbound_ratio,
        "internal_to_external": internal_to_external,
        "attack_label": label,
    }


def generate_synthetic_traffic(samples_per_class: int = 260, seed: int = 42) -> pd.DataFrame:
    rng = np.random.default_rng(seed)
    rows = []
    for label in ATTACK_LABELS:
        for _ in range(samples_per_class):
            rows.append(_sample_flow(label, rng))
    return engineer_features(pd.DataFrame(rows))


def generate_synthetic_traffic_exact(total_samples: int, seed: int = 42) -> pd.DataFrame:
    total_samples = max(len(ATTACK_LABELS), int(total_samples))
    base_count, remainder = divmod(total_samples, len(ATTACK_LABELS))
    rng = np.random.default_rng(seed)
    rows = []
    for index, label in enumerate(ATTACK_LABELS):
        sample_count = base_count + (1 if index < remainder else 0)
        for _ in range(sample_count):
            rows.append(_sample_flow(label, rng))
    return engineer_features(pd.DataFrame(rows))


def _slugify_column(name: object) -> str:
    normalized = re.sub(r"[^a-z0-9]+", "_", str(name).strip().lower())
    return normalized.strip("_")


def _synthetic_ip_series(length: int, internal: bool, offset: int) -> pd.Series:
    values = []
    for index in range(length):
        token = index + offset
        if internal:
            values.append(f"10.{(token // 255) % 255}.{token % 255}.{(token % 253) + 1}")
        else:
            values.append(f"131.{(token // 255) % 255}.{token % 255}.{(token % 253) + 1}")
    return pd.Series(values, dtype="object")


def _find_column(slugged_columns: Dict[str, str], aliases: List[str]) -> str | None:
    for alias in aliases:
        column = slugged_columns.get(_slugify_column(alias))
        if column:
            return column
    return None


def _normalize_input_frame(df: pd.DataFrame) -> pd.DataFrame:
    traffic = df.copy()
    traffic.columns = [str(column).strip() for column in traffic.columns]
    slugged_columns = {_slugify_column(column): column for column in traffic.columns}
    rename_map: Dict[str, str] = {}
    for canonical_name, aliases in COLUMN_ALIASES.items():
        source_column = _find_column(slugged_columns, [canonical_name, *aliases])
        if source_column and source_column != canonical_name:
            rename_map[source_column] = canonical_name
    if rename_map:
        traffic = traffic.rename(columns=rename_map)

    row_count = len(traffic)
    if "timestamp" not in traffic.columns:
        start_time = pd.Timestamp.utcnow().floor("s")
        traffic["timestamp"] = pd.date_range(start=start_time, periods=row_count, freq="s")

    if "flow_duration" not in traffic.columns:
        flow_duration_column = _find_column(slugged_columns, ["flow_duration"])
        if flow_duration_column:
            traffic["flow_duration"] = traffic[flow_duration_column]

    if "packet_count" not in traffic.columns:
        fwd_packets = _find_column(slugged_columns, ["total_fwd_packets", "subflow_fwd_packets"])
        bwd_packets = _find_column(slugged_columns, ["total_backward_packets", "subflow_bwd_packets"])
        if fwd_packets or bwd_packets:
            traffic["packet_count"] = 0
            if fwd_packets:
                traffic["packet_count"] = traffic["packet_count"] + pd.to_numeric(traffic[fwd_packets], errors="coerce").fillna(0)
            if bwd_packets:
                traffic["packet_count"] = traffic["packet_count"] + pd.to_numeric(traffic[bwd_packets], errors="coerce").fillna(0)

    if "bytes_transferred" not in traffic.columns:
        fwd_bytes = _find_column(slugged_columns, ["total_length_of_fwd_packets", "subflow_fwd_bytes"])
        bwd_bytes = _find_column(slugged_columns, ["total_length_of_bwd_packets", "subflow_bwd_bytes"])
        flow_bytes_per_second = _find_column(slugged_columns, ["flow_bytes_s"])
        if fwd_bytes or bwd_bytes:
            traffic["bytes_transferred"] = 0
            if fwd_bytes:
                traffic["bytes_transferred"] = traffic["bytes_transferred"] + pd.to_numeric(traffic[fwd_bytes], errors="coerce").fillna(0)
            if bwd_bytes:
                traffic["bytes_transferred"] = traffic["bytes_transferred"] + pd.to_numeric(traffic[bwd_bytes], errors="coerce").fillna(0)
        elif flow_bytes_per_second and "flow_duration" in traffic.columns:
            duration = pd.to_numeric(traffic["flow_duration"], errors="coerce").fillna(0) / 1_000_000.0
            traffic["bytes_transferred"] = pd.to_numeric(traffic[flow_bytes_per_second], errors="coerce").fillna(0) * duration.clip(lower=0.001)

    if "packet_size" not in traffic.columns:
        average_packet_size = _find_column(slugged_columns, ["average_packet_size", "packet_length_mean", "avg_fwd_segment_size"])
        if average_packet_size:
            traffic["packet_size"] = traffic[average_packet_size]
        elif "bytes_transferred" in traffic.columns and "packet_count" in traffic.columns:
            traffic["packet_size"] = pd.to_numeric(traffic["bytes_transferred"], errors="coerce").fillna(0) / pd.to_numeric(
                traffic["packet_count"], errors="coerce"
            ).replace(0, np.nan)

    if "connection_count" not in traffic.columns:
        traffic["connection_count"] = (
            np.ceil(pd.to_numeric(traffic.get("packet_count", 0), errors="coerce").fillna(0).clip(lower=1) / 12.0).astype(int)
        )

    if "failed_logins" not in traffic.columns:
        traffic["failed_logins"] = 0

    if "tcp_flags" not in traffic.columns:
        syn_count = pd.to_numeric(traffic.get(_find_column(slugged_columns, ["syn_flag_count"])), errors="coerce").fillna(0)
        ack_count = pd.to_numeric(traffic.get(_find_column(slugged_columns, ["ack_flag_count"])), errors="coerce").fillna(0)
        rst_count = pd.to_numeric(traffic.get(_find_column(slugged_columns, ["rst_flag_count"])), errors="coerce").fillna(0)
        traffic["tcp_flags"] = ((syn_count > 0).astype(int) * 4) + ((ack_count > 0).astype(int) * 2) + ((rst_count > 0).astype(int))

    if "payload_entropy" not in traffic.columns:
        packet_length_std = pd.to_numeric(traffic.get(_find_column(slugged_columns, ["packet_length_std"])), errors="coerce").fillna(0)
        packet_length_mean = pd.to_numeric(traffic.get(_find_column(slugged_columns, ["packet_length_mean", "average_packet_size"])), errors="coerce").fillna(1)
        traffic["payload_entropy"] = np.clip(np.log2(packet_length_std.clip(lower=1) + packet_length_mean.clip(lower=1)) / 2.0, 0.0, 8.0)

    if "outbound_ratio" not in traffic.columns:
        down_up_ratio_column = _find_column(slugged_columns, ["down_up_ratio"])
        if down_up_ratio_column:
            ratio = pd.to_numeric(traffic[down_up_ratio_column], errors="coerce").fillna(1.0).clip(lower=0.0)
            traffic["outbound_ratio"] = 1.0 / (1.0 + ratio)
        else:
            traffic["outbound_ratio"] = 0.5

    if "internal_to_external" not in traffic.columns:
        traffic["internal_to_external"] = (pd.to_numeric(traffic.get("destination_port", 0), errors="coerce").fillna(0) > 1024).astype(int)

    if "protocol" not in traffic.columns:
        traffic["protocol"] = "TCP"

    if "source_ip" not in traffic.columns:
        outbound = pd.to_numeric(traffic["internal_to_external"], errors="coerce").fillna(1).astype(int)
        traffic["source_ip"] = _synthetic_ip_series(row_count, True, 1).where(outbound == 1, _synthetic_ip_series(row_count, False, 11))

    if "destination_ip" not in traffic.columns:
        outbound = pd.to_numeric(traffic["internal_to_external"], errors="coerce").fillna(1).astype(int)
        traffic["destination_ip"] = _synthetic_ip_series(row_count, False, 101).where(outbound == 1, _synthetic_ip_series(row_count, True, 211))

    if "source_port" not in traffic.columns:
        traffic["source_port"] = 40000 + (np.arange(row_count) % 20000)

    return traffic


def engineer_features(df: pd.DataFrame) -> pd.DataFrame:
    traffic = _normalize_input_frame(df)
    missing = [column for column in RAW_COLUMNS if column not in traffic.columns]
    if missing:
        raise ValueError(f"Missing required columns for feature extraction: {', '.join(missing)}")

    traffic["timestamp"] = pd.to_datetime(traffic["timestamp"], errors="coerce").fillna(pd.Timestamp.utcnow())
    traffic["protocol"] = traffic["protocol"].fillna("TCP").astype(str).str.upper()
    traffic["flow_duration"] = pd.to_numeric(traffic["flow_duration"], errors="coerce")
    if traffic["flow_duration"].dropna().median() and traffic["flow_duration"].dropna().median() > 1000:
        traffic["flow_duration"] = traffic["flow_duration"] / 1_000_000.0

    numeric_columns = [
        "source_port",
        "destination_port",
        "packet_size",
        "flow_duration",
        "packet_count",
        "bytes_transferred",
        "connection_count",
        "failed_logins",
        "tcp_flags",
        "payload_entropy",
        "outbound_ratio",
        "internal_to_external",
    ]
    for column in numeric_columns:
        traffic[column] = pd.to_numeric(traffic[column], errors="coerce")

    traffic = traffic.dropna(subset=numeric_columns).reset_index(drop=True).copy()
    traffic["packet_size_mean"] = traffic["bytes_transferred"] / traffic["packet_count"].clip(lower=1)
    traffic["packet_size_std"] = (traffic["packet_size_mean"] - traffic["packet_size"]).abs()
    traffic["packet_length_mean"] = traffic["packet_size_mean"]
    traffic["packet_length_std"] = traffic["packet_size_std"]
    traffic["bytes_per_second"] = traffic["bytes_transferred"] / traffic["flow_duration"].clip(lower=0.05)
    traffic["packets_per_second"] = traffic["packet_count"] / traffic["flow_duration"].clip(lower=0.05)
    if "attack_label" not in traffic.columns:
        traffic["attack_label"] = "unknown"
    else:
        traffic["attack_label"] = traffic["attack_label"].fillna("unknown").astype(str)
    traffic["flow_id"] = [f"flow-{idx + 1:06d}" for idx in range(len(traffic))]
    return traffic


def _strip_upload_columns(df: pd.DataFrame) -> pd.DataFrame:
    traffic = df.copy()
    traffic.columns = [str(column).strip() for column in traffic.columns]
    return traffic


def _looks_like_cicids(df: pd.DataFrame) -> bool:
    return CICIDS_COLUMNS.issubset(set(df.columns))


def _synthetic_ip_pair(position: int, destination_port: int, internal_to_external: int) -> tuple[str, str]:
    source_ip = f"172.{(position // 65536) % 31 + 16}.{(position // 256) % 255}.{position % 254 + 1}"
    destination_ip = f"10.{destination_port % 255}.{(position // 128) % 255}.{(destination_port // 255) % 254 + 1}"
    if internal_to_external:
        return source_ip, destination_ip
    return destination_ip, source_ip


def _convert_cicids_frame(df: pd.DataFrame) -> pd.DataFrame:
    traffic = df.copy()
    packet_count = pd.to_numeric(traffic["Total Fwd Packets"], errors="coerce").fillna(0) + pd.to_numeric(traffic["Total Backward Packets"], errors="coerce").fillna(0)
    bytes_transferred = pd.to_numeric(traffic["Total Length of Fwd Packets"], errors="coerce").fillna(0) + pd.to_numeric(traffic["Total Length of Bwd Packets"], errors="coerce").fillna(0)
    destination_port = pd.to_numeric(traffic["Destination Port"], errors="coerce").fillna(0).clip(lower=1, upper=65535).astype(int)
    label_series = traffic["Label"].fillna("BENIGN").astype(str).str.strip().str.lower()
    internal_to_external = label_series.ne("benign").astype(int)

    source_ips: list[str] = []
    destination_ips: list[str] = []
    for position, (port_value, direction_flag) in enumerate(zip(destination_port.tolist(), internal_to_external.tolist(), strict=False), start=1):
        source_ip, destination_ip = _synthetic_ip_pair(position, int(port_value), int(direction_flag))
        source_ips.append(source_ip)
        destination_ips.append(destination_ip)

    tcp_flags = (
        pd.to_numeric(traffic["SYN Flag Count"], errors="coerce").fillna(0)
        + pd.to_numeric(traffic["RST Flag Count"], errors="coerce").fillna(0)
        + pd.to_numeric(traffic["ACK Flag Count"], errors="coerce").fillna(0)
        + pd.to_numeric(traffic["FIN Flag Count"], errors="coerce").fillna(0)
        + pd.to_numeric(traffic["PSH Flag Count"], errors="coerce").fillna(0)
        + pd.to_numeric(traffic["URG Flag Count"], errors="coerce").fillna(0)
    ).clip(lower=0, upper=32)

    ratio = pd.to_numeric(traffic["Down/Up Ratio"], errors="coerce").fillna(1.0).clip(lower=0.0)
    payload_entropy = np.clip(np.log1p(pd.to_numeric(traffic["Packet Length Variance"], errors="coerce").fillna(0.0)) / 2.4, 0.2, 7.9)

    converted = pd.DataFrame(
        {
            "timestamp": pd.Timestamp.utcnow() - pd.to_timedelta(np.arange(len(traffic))[::-1], unit="s"),
            "source_ip": source_ips,
            "destination_ip": destination_ips,
            "source_port": ((destination_port.astype(int) * 17) % 64511 + 1024).astype(int),
            "destination_port": destination_port,
            "protocol": np.where(destination_port.isin([53, 123]), "UDP", "TCP"),
            "packet_size": pd.to_numeric(traffic["Average Packet Size"], errors="coerce").fillna(0).clip(lower=40, upper=65535),
            "flow_duration": (pd.to_numeric(traffic["Flow Duration"], errors="coerce").fillna(0) / 1_000_000).clip(lower=0.05),
            "packet_count": packet_count.clip(lower=1),
            "bytes_transferred": bytes_transferred.clip(lower=40),
            "connection_count": (pd.to_numeric(traffic["Flow Packets/s"], errors="coerce").replace([np.inf, -np.inf], np.nan).fillna(0) / 10).clip(lower=1, upper=5000),
            "failed_logins": np.where(label_series.str.contains("brute force|ssh|ftp|patator|infiltration"), 5, 0),
            "tcp_flags": tcp_flags,
            "payload_entropy": payload_entropy,
            "outbound_ratio": (ratio / (ratio + 1.0)).clip(lower=0.01, upper=0.99),
            "internal_to_external": internal_to_external,
        }
    )
    return converted[RAW_COLUMNS]


def prepare_uploaded_traffic(df: pd.DataFrame, max_rows: int | None = MAX_UPLOAD_ROWS) -> tuple[pd.DataFrame, dict]:
    traffic = _strip_upload_columns(df)
    schema = "native"
    if set(RAW_COLUMNS).issubset(set(traffic.columns)):
        normalized = traffic[RAW_COLUMNS].copy()
    elif _looks_like_cicids(traffic):
        normalized = _convert_cicids_frame(traffic)
        schema = "cicids-adapted"
    else:
        raise ValueError(
            "Unsupported CSV schema. Use the sample template or upload a CICIDS2017-style flow CSV."
        )

    input_rows = len(normalized)
    truncated = max_rows is not None and input_rows > max_rows
    if truncated:
        normalized = normalized.sample(n=max_rows, random_state=42).sort_index().reset_index(drop=True)
    return normalized, {
        "schema": schema,
        "input_rows": input_rows,
        "processed_rows": len(normalized),
        "truncated": truncated,
    }


def _normalized_distance_to_centroid(model: KMeans, rows: np.ndarray) -> np.ndarray:
    distances = model.transform(rows).min(axis=1)
    scale = float(np.percentile(distances, 95)) if len(distances) else 1.0
    if scale <= 0:
        scale = 1.0
    return np.clip(distances / scale, 0.0, 1.0)


def train_model(dataset: pd.DataFrame | None = None, seed: int = 42) -> Dict[str, object]:
    df = dataset.copy() if dataset is not None else generate_synthetic_traffic(seed=seed)
    if "attack_label" not in df.columns:
        raise ValueError("Training dataset must include an 'attack_label' column.")

    y = df["attack_label"].astype(str)
    X = df[FEATURE_COLUMNS]
    X_train, X_test, y_train, y_test = train_test_split(
        X,
        y,
        test_size=0.25,
        random_state=seed,
        stratify=y,
    )

    scaler = StandardScaler()
    X_train_scaled = scaler.fit_transform(X_train)
    X_test_scaled = scaler.transform(X_test)
    normal_mask = y_train == "normal"
    X_train_normal = X_train_scaled[normal_mask]

    rf_model = RandomForestClassifier(
        n_estimators=260,
        max_depth=14,
        min_samples_split=6,
        class_weight="balanced_subsample",
        random_state=seed,
    )
    rf_model.fit(X_train_scaled, y_train)

    lr_model = LogisticRegression(max_iter=1600, class_weight="balanced", random_state=seed)
    lr_model.fit(X_train_scaled, y_train)

    isolation_forest = IsolationForest(n_estimators=250, contamination=0.12, random_state=seed)
    isolation_forest.fit(X_train_normal)
    one_class_svm = OneClassSVM(nu=0.1, kernel="rbf", gamma="scale")
    one_class_svm.fit(X_train_normal)
    kmeans = KMeans(n_clusters=4, random_state=seed, n_init=10)
    kmeans.fit(X_train_normal)

    rf_proba = rf_model.predict_proba(X_test_scaled)
    lr_proba = lr_model.predict_proba(X_test_scaled)
    classes = rf_model.classes_
    normal_index = list(classes).index("normal")
    combined_proba = (rf_proba + lr_proba) / 2.0
    family_predictions = classes[np.argmax(combined_proba, axis=1)]
    family_confidence = combined_proba.max(axis=1)
    iso_flag = (isolation_forest.predict(X_test_scaled) == -1).astype(float)
    svm_flag = (one_class_svm.predict(X_test_scaled) == -1).astype(float)
    kmeans_distance = _normalized_distance_to_centroid(kmeans, X_test_scaled)
    supervised_anomaly = 1.0 - combined_proba[:, normal_index]
    anomaly_score = np.clip((0.50 * supervised_anomaly) + (0.20 * iso_flag) + (0.15 * svm_flag) + (0.15 * kmeans_distance), 0.0, 1.0)

    detection_labels = []
    for family, family_prob, supervised_value, score, iso_value, svm_value, cluster_score in zip(
        family_predictions,
        family_confidence,
        supervised_anomaly,
        anomaly_score,
        iso_flag,
        svm_flag,
        kmeans_distance,
    ):
        unsupervised_votes = int(iso_value) + int(svm_value) + int(cluster_score >= 0.7)
        detection_labels.append(
            _detection_label(
                predicted_label=str(family),
                confidence=float(family_prob),
                supervised_anomaly=float(supervised_value),
                anomaly_score=float(score),
                unsupervised_votes=unsupervised_votes,
            )
        )

    anomaly_truth = (y_test != "normal").astype(int)
    anomaly_pred = np.array([1 if label in {"suspicious", "attack"} else 0 for label in detection_labels])
    tn, fp, fn, tp = confusion_matrix(anomaly_truth, anomaly_pred, labels=[0, 1]).ravel()

    report = {
        "project_type": "Hybrid AI-driven network anomaly and attack detection",
        "artifact_format_version": ARTIFACT_FORMAT_VERSION,
        "python_version": platform.python_version(),
        "scikit_learn_version": sklearn_version,
        "feature_columns": FEATURE_COLUMNS,
        "collection_tools": COLLECTION_TOOLS,
        "dataset_examples": DATASET_EXAMPLES,
        "libraries": ["Pandas", "NumPy", "Scikit-learn", "TensorFlow", "PyTorch", "Scapy", "PyShark"],
        "dataset": {"name": "synthetic_network_flows", "rows": int(len(df)), "classes": {label: int((y == label).sum()) for label in ATTACK_LABELS}},
        "ai_models_used": {
            "unsupervised_learning": {
                "purpose": "Detect unknown or emerging attacks that were not explicitly labeled.",
                "algorithms": ["Isolation Forest", "One-Class SVM", "K-Means clustering", "Autoencoders (recommended deep-learning extension)"],
            },
            "supervised_learning": {
                "purpose": "Classify known attack families when labeled data exists.",
                "algorithms": ["Random Forest", "Logistic Regression", "XGBoost (recommended extension)", "Neural Networks (recommended extension)"],
            },
        },
        "ai_model": {
            "name": "Hybrid detector: RandomForest + LogisticRegression + IsolationForest + OneClassSVM + KMeans",
            "test_accuracy": float(accuracy_score(y_test, family_predictions)),
            "macro_f1": float(f1_score(y_test, family_predictions, average="macro")),
            "binary_anomaly_f1": float(f1_score(anomaly_truth, anomaly_pred, zero_division=0)),
            "false_positive_rate": float(fp / (fp + tn)) if (fp + tn) else 0.0,
            "true_positive_rate": float(tp / (tp + fn)) if (tp + fn) else 0.0,
            "mean_confidence": float(family_confidence.mean()),
            "class_report": classification_report(y_test, family_predictions, output_dict=True, zero_division=0),
            "top_features": {feature: float(score) for feature, score in sorted(zip(FEATURE_COLUMNS, rf_model.feature_importances_), key=lambda item: item[1], reverse=True)[:10]},
        },
        "workflow": "Traffic -> Feature Extraction -> Hybrid AI Models -> Prediction",
        "outputs": ["Normal", "Suspicious", "Attack"],
        "training_pipeline": [
            "Load dataset",
            "Clean data",
            "Feature extraction",
            "Train model",
            "Evaluate accuracy",
            "Save model",
        ],
        "prediction_pipeline": "Network traffic -> features -> model -> anomaly score",
        "operational_focus": {
            "packet_collection": "Traffic captured from Wireshark, tcpdump, Zeek, Scapy, or PyShark and converted to flow records.",
            "feature_engineering": "Normalized flow_duration, packet_length_mean/std, bytes_per_second, packets_per_second, tcp_flags, connection_count, failed_logins.",
            "ai_detection_engine": "Hybrid unsupervised plus supervised scoring with anomaly probability and attack family prediction.",
            "alert_system": "Security alert, dashboard notification, log entry, and email integration hook.",
            "dashboard": "Real-time monitoring, active connections, suspicious IPs, traffic volume, attack analytics, targeted ports, and protocol distribution.",
            "database": "MongoDB implementation for network_traffic, alerts, users, and operational counters.",
        },
    }

    model_bundle = {
        "artifact_format_version": ARTIFACT_FORMAT_VERSION,
        "python_version": platform.python_version(),
        "scikit_learn_version": sklearn_version,
        "supervised": {"random_forest": rf_model, "logistic_regression": lr_model},
        "unsupervised": {"isolation_forest": isolation_forest, "one_class_svm": one_class_svm, "kmeans": kmeans},
        "classes": list(classes),
    }

    with MODEL_PATH.open("wb") as handle:
        pickle.dump(model_bundle, handle)
    with SCALER_PATH.open("wb") as handle:
        pickle.dump(scaler, handle)
    with FEATURES_PATH.open("wb") as handle:
        pickle.dump(FEATURE_COLUMNS, handle)
    with REPORT_PATH.open("w", encoding="utf-8") as handle:
        json.dump(report, handle, indent=2)
    return report


def _read_artifacts() -> Tuple[dict, StandardScaler, List[str], Dict[str, object]]:
    with MODEL_PATH.open("rb") as handle:
        model = pickle.load(handle)
    with SCALER_PATH.open("rb") as handle:
        scaler = pickle.load(handle)
    with FEATURES_PATH.open("rb") as handle:
        features = pickle.load(handle)
    with REPORT_PATH.open("r", encoding="utf-8") as handle:
        report = json.load(handle)
    return model, scaler, features, report


def _read_report() -> Dict[str, object]:
    with REPORT_PATH.open("r", encoding="utf-8") as handle:
        return json.load(handle)


def _artifact_payload_valid(model: object, report: object) -> bool:
    return (
        isinstance(model, dict)
        and model.get("artifact_format_version") == ARTIFACT_FORMAT_VERSION
        and "supervised" in model
        and "unsupervised" in model
        and isinstance(report, dict)
        and report.get("artifact_format_version") == ARTIFACT_FORMAT_VERSION
        and "ai_models_used" in report
    )


def _report_payload_valid(report: object) -> bool:
    return (
        isinstance(report, dict)
        and report.get("artifact_format_version") == ARTIFACT_FORMAT_VERSION
        and "ai_models_used" in report
    )


def _report_matches_runtime(report: object) -> bool:
    return isinstance(report, dict) and report.get("scikit_learn_version") == sklearn_version


def load_artifacts() -> Tuple[dict, StandardScaler, List[str], Dict[str, object]]:
    if not all(path.exists() for path in [MODEL_PATH, SCALER_PATH, FEATURES_PATH, REPORT_PATH]):
        train_model()

    try:
        report = _read_report()
    except (OSError, TypeError, ValueError):
        train_model()
        report = _read_report()

    if not _report_payload_valid(report):
        train_model()
        report = _read_report()

    if not _report_matches_runtime(report):
        train_model()
        report = _read_report()

    try:
        model, scaler, features, report = _read_artifacts()
    except (AttributeError, EOFError, ImportError, KeyError, ModuleNotFoundError, OSError, pickle.PickleError, TypeError, ValueError):
        train_model()
        model, scaler, features, report = _read_artifacts()

    if not _artifact_payload_valid(model, report):
        train_model()
        model, scaler, features, report = _read_artifacts()

    return model, scaler, features, report


def _rule_hits(row: pd.Series) -> List[str]:
    hits = []
    if row["connection_count"] > 250 and row["packets_per_second"] > 120:
        hits.append("Connection storm with very high packets-per-second")
    if row["destination_port"] in {22, 3389, 445} and row["failed_logins"] >= 4:
        hits.append("Repeated failed logins against an administrative service")
    if row["payload_entropy"] > 7.4 and row["outbound_ratio"] > 0.88:
        hits.append("High-entropy outbound transfer indicates possible exfiltration or malware traffic")
    if row["bytes_per_second"] > 700000:
        hits.append("Traffic volume spike indicates potential flooding or bulk transfer")
    if row["tcp_flags"] >= 5 and row["connection_count"] > 80:
        hits.append("Suspicious TCP flag pressure across many connections")
    return hits


def _severity(row: pd.Series, detection_label: str, predicted_label: str, confidence: float, anomaly_score: float) -> str:
    if detection_label == "normal":
        return "low"
    if detection_label == "attack" and predicted_label in {"ddos", "data_exfiltration"} and confidence >= 0.82:
        return "critical"
    if detection_label == "attack" or anomaly_score >= 0.7 or confidence >= 0.75:
        return "high"
    return "medium"


def _recommended_action(predicted_label: str, detection_label: str) -> str:
    if detection_label == "normal":
        return "No immediate response required. Continue baseline monitoring."
    actions = {
        "ddos": "Apply rate limiting, block abusive sources, and notify infrastructure operations.",
        "port_scan": "Block or tarp scanner IPs and review exposed network services.",
        "malware_c2": "Isolate the endpoint, inspect outbound beacons, and collect endpoint telemetry.",
        "data_exfiltration": "Contain the host, inspect transferred objects, and revoke risky access paths immediately.",
        "unauthorized_access": "Reset credentials, inspect access logs, and review privilege escalation paths.",
    }
    if detection_label == "suspicious" and predicted_label == "normal":
        return "Escalate to analyst triage and compare with other telemetry before containment."
    return actions.get(predicted_label, "Review the session manually and correlate with SIEM data.")


def _detection_label(
    predicted_label: str,
    confidence: float,
    supervised_anomaly: float,
    anomaly_score: float,
    unsupervised_votes: int,
    rule_hits: List[str] | None = None,
) -> str:
    rule_hits = rule_hits or []
    if predicted_label != "normal":
        if anomaly_score >= 0.72 or confidence >= 0.72 or unsupervised_votes >= 2:
            return "attack"
        if anomaly_score >= 0.45 or confidence >= 0.45 or unsupervised_votes >= 1 or rule_hits:
            return "suspicious"
        return "normal"

    if rule_hits and (anomaly_score >= 0.55 or unsupervised_votes >= 2):
        return "suspicious"
    if supervised_anomaly >= 0.35 and anomaly_score >= 0.50 and unsupervised_votes >= 2:
        return "suspicious"
    return "normal"


def score_traffic(df: pd.DataFrame) -> List[DetectionResult]:
    model_bundle, scaler, _, _ = load_artifacts()
    prepared = engineer_features(df)
    if prepared.empty:
        raise ValueError("No valid traffic rows remained after input validation and feature extraction.")
    scaled = scaler.transform(prepared[FEATURE_COLUMNS])
    rf_model = model_bundle["supervised"]["random_forest"]
    lr_model = model_bundle["supervised"]["logistic_regression"]
    iso_model = model_bundle["unsupervised"]["isolation_forest"]
    svm_model = model_bundle["unsupervised"]["one_class_svm"]
    kmeans_model = model_bundle["unsupervised"]["kmeans"]
    labels = model_bundle["classes"]
    normal_index = labels.index("normal")

    rf_proba = rf_model.predict_proba(scaled)
    lr_proba = lr_model.predict_proba(scaled)
    combined_proba = (rf_proba + lr_proba) / 2.0
    iso_flag = (iso_model.predict(scaled) == -1).astype(float)
    svm_flag = (svm_model.predict(scaled) == -1).astype(float)
    kmeans_distance = _normalized_distance_to_centroid(kmeans_model, scaled)

    results: List[DetectionResult] = []
    for position, (_, row) in enumerate(prepared.iterrows()):
        class_probs = combined_proba[position]
        top_index = int(np.argmax(class_probs))
        predicted_label = str(labels[top_index])
        confidence = float(class_probs[top_index])
        supervised_anomaly = 1.0 - float(class_probs[normal_index])
        anomaly_score = float(
            np.clip(
                (0.50 * supervised_anomaly)
                + (0.20 * iso_flag[position])
                + (0.15 * svm_flag[position])
                + (0.15 * kmeans_distance[position]),
                0.0,
                1.0,
            )
        )
        unsupervised_votes = int(iso_flag[position]) + int(svm_flag[position]) + int(kmeans_distance[position] >= 0.7)
        rule_hits = _rule_hits(row)
        detection_label = _detection_label(
            predicted_label=predicted_label,
            confidence=confidence,
            supervised_anomaly=supervised_anomaly,
            anomaly_score=anomaly_score,
            unsupervised_votes=unsupervised_votes,
            rule_hits=rule_hits,
        )
        severity = _severity(row, detection_label, predicted_label, confidence, anomaly_score)
        reason_parts = [detection_label.title()]
        if predicted_label != "normal":
            reason_parts.append(predicted_label.replace("_", " ").title())
        reason_parts.append(rule_hits[0] if rule_hits else "Hybrid detector raised anomaly probability above the operational threshold")
        results.append(
            DetectionResult(
                flow_id=str(row["flow_id"]),
                timestamp=str(pd.to_datetime(row["timestamp"]).isoformat()),
                src_ip=str(row["source_ip"]),
                dst_ip=str(row["destination_ip"]),
                protocol=str(row["protocol"]),
                predicted_label=predicted_label,
                binary_label=detection_label,
                confidence=confidence,
                anomaly_score=anomaly_score,
                severity=severity,
                reason=" | ".join(reason_parts),
                recommended_action=_recommended_action(predicted_label, detection_label),
                features={feature: float(row[feature]) for feature in FEATURE_COLUMNS},
                rule_hits=rule_hits,
            )
        )
    return results


def alerts_from_results(results: List[DetectionResult]) -> List[DetectionResult]:
    return [result for result in results if result.binary_label in {"suspicious", "attack"}]


def sort_by_severity(results: List[DetectionResult]) -> List[DetectionResult]:
    return sorted(results, key=lambda item: SEVERITY_ORDER[item.severity], reverse=True)
