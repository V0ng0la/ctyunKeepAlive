from __future__ import annotations

import json
import os
import tempfile
import uuid
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .models import LoginInfo, SessionState


def ensure_private_dir(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    if os.name == "posix":
        path.chmod(0o700)


def atomic_write_json(path: Path, value: Any, *, mode: int = 0o600) -> None:
    ensure_private_dir(path.parent)
    fd, temporary = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    temp_path = Path(temporary)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump(value, stream, ensure_ascii=False, indent=2, sort_keys=True)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(temp_path, mode)
        os.replace(temp_path, path)
        if os.name == "posix":
            path.chmod(mode)
    finally:
        temp_path.unlink(missing_ok=True)


class StateStore:
    def __init__(self, state_dir: Path, run_dir: Path) -> None:
        self.state_dir = state_dir
        self.run_dir = run_dir
        self.device_path = state_dir / "device.json"
        self.session_path = state_dir / "session.json"
        self.selection_path = state_dir / "selection.json"
        self.status_path = run_dir / "status.json"

    def initialize(self) -> None:
        ensure_private_dir(self.state_dir)
        ensure_private_dir(self.run_dir)

    def load_or_create_device_code(self) -> str:
        self.initialize()
        if self.device_path.exists():
            raw = json.loads(self.device_path.read_text(encoding="utf-8"))
            code = str(raw.get("device_code", ""))
            if code:
                return code
        code = uuid.uuid4().hex.upper()
        atomic_write_json(self.device_path, {"device_code": code})
        return code

    def save_session(self, state: SessionState) -> None:
        saved_at = state.saved_at or datetime.now(timezone.utc).isoformat()
        atomic_write_json(
            self.session_path,
            {
                "login_info": asdict(state.login_info),
                "cookies": state.cookies,
                "saved_at": saved_at,
            },
        )

    def load_session(self) -> SessionState | None:
        if not self.session_path.exists():
            return None
        try:
            raw = json.loads(self.session_path.read_text(encoding="utf-8"))
            login = LoginInfo(**raw["login_info"])
            return SessionState(
                login_info=login,
                cookies=list(raw.get("cookies", [])),
                saved_at=str(raw.get("saved_at", "")),
            )
        except (OSError, KeyError, TypeError, ValueError, json.JSONDecodeError):
            return None
    def save_selected_desktop(self, desktop_id: str, desktop_name: str) -> None:
        atomic_write_json(
            self.selection_path,
            {"desktop_id": desktop_id, "desktop_name": desktop_name},
        )

    def load_selected_desktop(self) -> dict[str, str] | None:
        if not self.selection_path.exists():
            return None
        try:
            raw = json.loads(self.selection_path.read_text(encoding="utf-8"))
            return {
                "desktop_id": str(raw.get("desktop_id", "")),
                "desktop_name": str(raw.get("desktop_name", "")),
            }
        except (OSError, json.JSONDecodeError):
            return None

    def write_status(self, state: str, **details: Any) -> None:
        payload = {
            "state": state,
            "updated_at": datetime.now(timezone.utc).isoformat(),
            **details,
        }
        atomic_write_json(self.status_path, payload, mode=0o644)

    def read_status(self) -> dict[str, Any] | None:
        if not self.status_path.exists():
            return None
        try:
            return json.loads(self.status_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return None
