import os
import tempfile
from pathlib import Path


def _env_bool(name: str, default: bool) -> bool:
    value = os.getenv(name)
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


BASE_DIR = Path(__file__).resolve().parent.parent
APP_DIR = BASE_DIR / "app"
MODELS_DIR = BASE_DIR / "models"
DATASETS_DIR = BASE_DIR / "datasets"
TEMPLATES_DIR = BASE_DIR / "templates"
STATIC_DIR = BASE_DIR / "static"
RUNTIME_FALLBACK_DIR = Path(tempfile.gettempdir()) / "sentinelnet"
ALLOWED_EXTENSIONS = {"csv"}
MONGODB_URI = os.getenv("MONGODB_URI")
MONGODB_DB_NAME = os.getenv("MONGODB_DB_NAME", "sentinelnet")

if not MONGODB_URI:
    raise RuntimeError("MONGODB_URI is required. This application now supports MongoDB only.")

SECRET_KEY = os.getenv("SECRET_KEY", "dev-secret-change-me")
FLASK_DEBUG = _env_bool("FLASK_DEBUG", False)
SESSION_COOKIE_SECURE = _env_bool("SESSION_COOKIE_SECURE", not FLASK_DEBUG)
SEED_DEFAULT_USERS = _env_bool("SEED_DEFAULT_USERS", True)
BOOTSTRAP_DEMO_DATA = _env_bool("BOOTSTRAP_DEMO_DATA", True)
DEFAULT_ADMIN_USERNAME = os.getenv("ADMIN_USERNAME", "admin")
DEFAULT_ADMIN_EMAIL = os.getenv("ADMIN_EMAIL", "admin@example.com")
DEFAULT_ADMIN_PASSWORD = os.getenv("ADMIN_PASSWORD", "admin123")
DEFAULT_ANALYST_USERNAME = os.getenv("ANALYST_USERNAME", "analyst")
DEFAULT_ANALYST_EMAIL = os.getenv("ANALYST_EMAIL", "analyst@example.com")
DEFAULT_ANALYST_PASSWORD = os.getenv("ANALYST_PASSWORD", "analyst123")
DEFAULT_VIEWER_USERNAME = os.getenv("VIEWER_USERNAME", "viewer")
DEFAULT_VIEWER_EMAIL = os.getenv("VIEWER_EMAIL", "viewer@example.com")
DEFAULT_VIEWER_PASSWORD = os.getenv("VIEWER_PASSWORD", "viewer123")
DEFAULT_USER_SEEDS = (
    {
        "username": DEFAULT_ADMIN_USERNAME,
        "email": DEFAULT_ADMIN_EMAIL,
        "password": DEFAULT_ADMIN_PASSWORD,
        "role": "admin",
    },
    {
        "username": DEFAULT_ANALYST_USERNAME,
        "email": DEFAULT_ANALYST_EMAIL,
        "password": DEFAULT_ANALYST_PASSWORD,
        "role": "analyst",
    },
    {
        "username": DEFAULT_VIEWER_USERNAME,
        "email": DEFAULT_VIEWER_EMAIL,
        "password": DEFAULT_VIEWER_PASSWORD,
        "role": "viewer",
    },
)


def _resolve_writable_path(env_name: str, default_path: Path, *, file_path: bool = False) -> Path:
    candidate = Path(os.getenv(env_name, str(default_path)))
    target = candidate.parent if file_path else candidate
    try:
        target.mkdir(parents=True, exist_ok=True)
        return candidate
    except OSError:
        fallback = RUNTIME_FALLBACK_DIR / candidate.name if not file_path else RUNTIME_FALLBACK_DIR / candidate.name
        fallback_target = fallback.parent if file_path else fallback
        fallback_target.mkdir(parents=True, exist_ok=True)
        return fallback


UPLOADS_DIR = _resolve_writable_path("UPLOADS_DIR", BASE_DIR / "uploads")
LOGS_DIR = _resolve_writable_path("LOGS_DIR", BASE_DIR / "logs")


def ensure_directories():
    for path in [MODELS_DIR, DATASETS_DIR, UPLOADS_DIR, LOGS_DIR]:
        path.mkdir(parents=True, exist_ok=True)
