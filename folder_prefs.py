"""Per-user storage for PDF-UKep's last source and destination directories."""

import json
import os
from pathlib import Path
from tempfile import NamedTemporaryFile

_MAX_BYTES = 300_000


def _settings_path():
    if os.name != "nt":
        config = Path(os.environ.get("XDG_CONFIG_HOME", ""))
        base = config if config.is_absolute() else Path.home() / ".config"
        return base / "pdf-ukep" / "last-folders.json"
    return Path(os.environ.get("LOCALAPPDATA") or Path.home()) / "PDF-UKep" / "last-folders.json"


def _folder(value):
    if not isinstance(value, str) or len(value) > 32_767:
        return ""
    if not value or any(ord(char) < 32 for char in value):
        return ""
    # Validate syntax only: probing a saved UNC path can block on the network.
    if not Path(value).is_absolute():
        return ""
    return value


def load_paths():
    """Return the last selected directory for each field, or an empty string."""
    try:
        with _settings_path().open("rb") as settings:
            blob = settings.read(_MAX_BYTES + 1)
        if len(blob) > _MAX_BYTES:
            return "", ""
        data = json.loads(blob.decode("utf-8"))
        if isinstance(data, dict):
            return _folder(data.get("source")), _folder(data.get("destination"))
    except (OSError, ValueError, RecursionError):
        pass
    return "", ""


def save_paths(source, destination):
    """Best-effort update; an unwritable preference file cannot block signing."""
    temporary = None
    try:
        settings = _settings_path()
        data = {"source": _folder(source), "destination": _folder(destination)}
        blob = json.dumps(data, ensure_ascii=False).encode("utf-8")
        settings.parent.mkdir(parents=True, exist_ok=True)
        with NamedTemporaryFile(
            mode="wb", prefix=".last-folders-", dir=settings.parent, delete=False
        ) as draft:
            temporary = Path(draft.name)
            draft.write(blob)
            draft.flush()
            os.fsync(draft.fileno())
        os.replace(temporary, settings)
    except (OSError, ValueError):
        pass
    finally:
        if temporary is not None:
            try:
                temporary.unlink(missing_ok=True)
            except OSError:
                pass
