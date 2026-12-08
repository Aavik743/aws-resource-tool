"""Atomic, local per-run manifest storage."""

import json
import os
import tempfile
import time
import uuid
from contextlib import contextmanager
from pathlib import Path


class ManifestError(ValueError):
    """Manifest is missing or invalid."""


@contextmanager
def locked(root: Path):
    """Prevent concurrent mutations; a leftover lock requires operator review."""
    root.mkdir(parents=True, exist_ok=True)
    lock = root / ".mutation.lock"
    try:
        fd = os.open(lock, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    except FileExistsError as exc:
        raise ManifestError("Mutation lock exists; investigate concurrent work or an interrupted run.") from exc
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as file:
            file.write(str(os.getpid()))
        yield
    finally:
        lock.unlink()


def path_for(root: Path, run_id: str) -> Path:
    try:
        if str(uuid.UUID(run_id)) != run_id:
            raise ValueError
    except (ValueError, AttributeError) as exc:
        raise ManifestError("Invalid run ID.") from exc
    return root / f"{run_id}.json"


def load(root: Path, run_id: str) -> dict:
    path = path_for(root, run_id)
    try:
        with path.open(encoding="utf-8") as file:
            data = json.load(file)
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise ManifestError("Manifest is missing or unreadable.") from exc
    if not isinstance(data, dict) or data.get("run_id") != run_id or not isinstance(data.get("resources"), list):
        raise ManifestError("Invalid manifest.")
    ids = set()
    keys = set()
    for resource in data["resources"]:
        if not isinstance(resource, dict) or not all(
            isinstance(resource.get(key), str) and resource[key]
            for key in ("type", "status")
        ) or not isinstance(resource.get("dependencies"), list) or not all(
            isinstance(dep, str) and dep for dep in resource["dependencies"]
        ):
            raise ManifestError("Invalid manifest resource.")
        resource_id = resource.get("id")
        key = resource.get("key", resource_id)
        if not isinstance(key, str) or not key or key in keys or (
            resource_id is not None and
            (not isinstance(resource_id, str) or not resource_id or resource_id in ids)
        ):
            raise ManifestError("Invalid manifest resource identity.")
        if resource_id is None and resource["status"] not in ("PLANNED", "CREATING", "CANCELLED"):
            raise ManifestError("Manifest resource ID is missing.")
        keys.add(key)
        if resource_id is not None:
            ids.add(resource_id)
    return data


def save(root: Path, manifest: dict) -> None:
    path = path_for(root, manifest["run_id"])
    root.mkdir(parents=True, exist_ok=True)
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=root, delete=False) as file:
            temporary = Path(file.name)
            json.dump(manifest, file, indent=2)
            file.flush()
            os.fsync(file.fileno())
        for attempt in range(3):
            try:
                os.replace(temporary, path)
                break
            except PermissionError as exc:
                if getattr(exc, "winerror", None) != 5 or attempt == 2:
                    raise
                time.sleep(0.05 * (attempt + 1))
    finally:
        if temporary is not None and temporary.exists():
            temporary.unlink()


def inventory(root: Path, run_id: str | None = None) -> list[dict]:
    if run_id is not None:
        return [load(root, run_id)]
    if not root.is_dir():
        raise ManifestError("Manifest directory is missing; no resources can be selected.")
    return [load(root, path.stem) for path in sorted(root.glob("*.json"))]
