import logging
import os
import re
import secrets
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load_env_file(path):
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except FileNotFoundError:
        return
    for line_number, source in enumerate(lines, 1):
        line = source.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[7:].lstrip()
        key, separator, raw_value = line.partition("=")
        key = key.strip()
        if not separator or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", key):
            raise ValueError(f"Invalid .env assignment on line {line_number}.")
        raw_value = raw_value.strip()
        if raw_value.startswith(("'", '"')):
            quote = raw_value[0]
            end = raw_value.find(quote, 1)
            if end < 0 or raw_value[end + 1:].strip() and not raw_value[end + 1:].lstrip().startswith("#"):
                raise ValueError(f"Invalid quoted .env value on line {line_number}.")
            value = raw_value[1:end]
        else:
            value = re.split(r"\s+#", raw_value, maxsplit=1)[0].rstrip()
        os.environ.setdefault(key, value)


load_env_file(ROOT / ".env")

LOG_LEVEL = os.environ.get("LOG_LEVEL", "INFO").strip().upper()
if LOG_LEVEL not in {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}:
    LOG_LEVEL = "INFO"
logging.basicConfig(
    level=LOG_LEVEL,
    format="%(asctime)s %(levelname)s %(name)s %(message)s",
)
logging.getLogger("httpx").setLevel(logging.WARNING)
logging.getLogger("httpcore").setLevel(logging.WARNING)

HOST = "127.0.0.1"
PORT = int(os.environ.get("PORT", "8000"))
if not 1 <= PORT <= 65535:
    raise ValueError("PORT must be between 1 and 65535.")
VERSION = "1.0.0"
LOCAL_AUTH_TOKEN = secrets.token_urlsafe(32)
STAGING_API_HOST = os.environ.get("STAGING_API_HOST", "staging.api-inovated.com").strip()
ALLOWED_PRIVATE_TARGETS = frozenset(
    value.strip()
    for value in os.environ.get("ALLOWED_PRIVATE_TARGETS", "").split(",")
    if value.strip()
)
DATA_DIR = Path(os.environ.get("DATA_DIR", str(ROOT / "data"))).expanduser()
if not DATA_DIR.is_absolute():
    DATA_DIR = ROOT / DATA_DIR
DB_PATH = DATA_DIR / "request_history.sqlite3"

MAX_CONCURRENCY = 3
MAX_API_REQUEST_BYTES = 64 * 1024
MAX_REQUEST_BODY_BYTES = 32 * 1024
MAX_REQUEST_HEADERS_BYTES = 16 * 1024
MAX_RESPONSE_BYTES = 2 * 1024 * 1024
