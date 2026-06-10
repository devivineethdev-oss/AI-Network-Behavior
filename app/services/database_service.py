from datetime import datetime

from pymongo import ASCENDING, DESCENDING, MongoClient, ReturnDocument
from pymongo.errors import DuplicateKeyError
from werkzeug.security import generate_password_hash

from app.config import DEFAULT_USER_SEEDS, MONGODB_DB_NAME, MONGODB_URI, SEED_DEFAULT_USERS


ROLES = {
    "admin": "Security Administrator",
    "analyst": "Security Analyst",
    "viewer": "System Viewer",
}

_client = None
_db = None


class DuplicateUserError(ValueError):
    pass


class AdminConstraintError(ValueError):
    pass


def _normalize_id(document):
    if document is None:
        return None
    normalized = dict(document)
    normalized.pop("_id", None)
    return normalized


def _sort_documents(documents, key: str, reverse: bool = False):
    return sorted(documents, key=lambda item: item.get(key, ""), reverse=reverse)


def get_db():
    global _client, _db
    if _db is None:
        _client = MongoClient(MONGODB_URI, serverSelectionTimeoutMS=5000)
        _db = _client[MONGODB_DB_NAME]
        _db.command("ping")
    return _db


def _collection(name: str):
    return get_db()[name]


def _next_sequence(name: str) -> int:
    counter = _collection("counters").find_one_and_update(
        {"_id": name},
        {"$inc": {"value": 1}},
        upsert=True,
        return_document=ReturnDocument.AFTER,
    )
    return int(counter["value"])


def users_collection():
    return _collection("users")


def settings_collection():
    return _collection("settings")


def traffic_collection():
    return _collection("network_traffic")


def alerts_collection():
    return _collection("alerts")


def init_db():
    db = get_db()
    db.command("ping")

    users_collection().create_index([("id", ASCENDING)], unique=True)
    users_collection().create_index([("username", ASCENDING)], unique=True)
    users_collection().create_index([("email", ASCENDING)], unique=True)
    users_collection().create_index([("role", ASCENDING)])

    settings_collection().create_index([("id", ASCENDING)], unique=True)

    traffic_collection().create_index([("id", DESCENDING)], unique=True)
    traffic_collection().create_index([("timestamp", DESCENDING)])
    traffic_collection().create_index([("label", ASCENDING), ("severity", ASCENDING)])
    traffic_collection().create_index([("ingestion_source", ASCENDING), ("timestamp", DESCENDING)])
    traffic_collection().create_index([("destination_ip", ASCENDING)])

    alerts_collection().create_index([("id", DESCENDING)], unique=True)
    alerts_collection().create_index([("traffic_id", ASCENDING)])
    alerts_collection().create_index([("status", ASCENDING), ("severity", ASCENDING)])


def _upsert_default_user(username: str, email: str, password: str, role: str):
    password_hash = generate_password_hash(password)
    if role == "admin":
        admin_user = users_collection().find_one({"role": "admin"})
        if admin_user:
            users_collection().update_one(
                {"id": admin_user["id"]},
                {
                    "$set": {
                        "username": username,
                        "email": email,
                        "password_hash": password_hash,
                        "role": role,
                    }
                },
            )
            return

    existing_user = users_collection().find_one({"username": username})
    if existing_user:
        users_collection().update_one(
            {"id": existing_user["id"]},
            {
                "$set": {
                    "email": email,
                    "password_hash": password_hash,
                    "role": role,
                }
            },
        )
        return

    create_user(username, email, password, role)


def seed_defaults():
    settings_collection().update_one(
        {"id": 1},
        {
            "$setOnInsert": {
                "id": 1,
                "confidence_threshold": 0.60,
                "anomaly_score_threshold": 0.55,
                "updated_at": datetime.utcnow().isoformat(),
            }
        },
        upsert=True,
    )

    if not SEED_DEFAULT_USERS:
        return

    create_or_update_settings(0.60, 0.55)

    for user_seed in DEFAULT_USER_SEEDS:
        if not user_seed["password"]:
            continue
        _upsert_default_user(
            user_seed["username"],
            user_seed["email"],
            user_seed["password"],
            user_seed["role"],
        )


def settings_row():
    row = settings_collection().find_one({"id": 1}, {"_id": 0})
    if row:
        return row

    seed_defaults()
    return settings_collection().find_one({"id": 1}, {"_id": 0})


def create_or_update_settings(confidence_threshold: float, anomaly_score_threshold: float):
    settings_collection().update_one(
        {"id": 1},
        {
            "$set": {
                "confidence_threshold": confidence_threshold,
                "anomaly_score_threshold": anomaly_score_threshold,
                "updated_at": datetime.utcnow().isoformat(),
            }
        },
        upsert=True,
    )


def admin_exists(exclude_user_id: int | None = None) -> bool:
    query = {"role": "admin"}
    if exclude_user_id is not None:
        query["id"] = {"$ne": exclude_user_id}
    return users_collection().find_one(query, {"id": 1}) is not None


def fetch_user_by_id(user_id: int):
    return _normalize_id(users_collection().find_one({"id": int(user_id)}))


def fetch_user_by_username(username: str, include_password: bool = False):
    projection = {"_id": 0}
    if not include_password:
        projection["password_hash"] = 0
    return users_collection().find_one({"username": username}, projection)


def create_user(username: str, email: str, password: str, role: str):
    if role == "admin" and admin_exists():
        raise AdminConstraintError("Only one admin user is allowed.")

    document = {
        "id": _next_sequence("users"),
        "username": username,
        "email": email,
        "password_hash": generate_password_hash(password),
        "role": role,
        "created_at": datetime.utcnow().isoformat(),
    }
    try:
        users_collection().insert_one(document)
    except DuplicateKeyError as exc:
        raise DuplicateUserError("That username or email already exists.") from exc
    return _normalize_id(document)


def delete_user(user_id: int):
    user = fetch_user_by_id(user_id)
    if user is None:
        return False
    if user["role"] == "admin":
        raise AdminConstraintError("Admin users cannot be deleted.")
    users_collection().delete_one({"id": int(user_id)})
    return True


def fetch_users():
    users = users_collection().find({}, {"_id": 0, "password_hash": 0})
    return _sort_documents(list(users), "username")
