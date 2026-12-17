"""Shared helpers for the version update pipeline."""

import hashlib
import json
import re
from datetime import datetime, timezone
from pathlib import Path

SAFE_ID = re.compile(r"^[A-Za-z0-9._-]+$")


class BenchError(RuntimeError):
    """User-facing pipeline error."""


def require(condition, message):
    if not condition:
        raise BenchError(message)


def read_json(path):
    path = Path(path)
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except Exception as exc:
        raise BenchError(f"Cannot read JSON {path}: {exc}") from exc
    return value


def write_json(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(
        json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n"
    )
    temporary.replace(path)


def digest(value):
    text = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def file_sha256(path):
    hasher = hashlib.sha256()
    with Path(path).open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            hasher.update(chunk)
    return hasher.hexdigest()


def safe_id(value, label="id"):
    value = str(value)
    require(bool(SAFE_ID.match(value)), f"Invalid {label} for repository path: {value!r}")
    return value


def now_iso():
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


def line_value(value):
    text = str(value).strip()
    try:
        return int(text)
    except ValueError:
        return text


def iid_for(defect_id, file_path, function_name, line):
    """Stable alert identity from the four required baseline fields."""
    payload = [
        str(defect_id).strip(),
        str(file_path).replace("\\", "/").strip(),
        str(function_name).strip(),
        str(line).strip(),
    ]
    return hashlib.sha256(
        json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    ).hexdigest()[:32]
