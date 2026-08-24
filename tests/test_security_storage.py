from __future__ import annotations

import json
from pathlib import Path

from ctyun_keepalive.models import LoginInfo, SessionState
from ctyun_keepalive.security import redact_mapping, sanitize_text
from ctyun_keepalive.storage import StateStore


def test_sanitize_text_masks_phone_and_secrets() -> None:
    text = sanitize_text(
        "phone=18812345678 password=my-pass token=abcdef",
        secrets=("my-pass",),
    )
    assert "18812345678" not in text
    assert "my-pass" not in text
    assert "abcdef" not in text
    assert "188****5678" in text


def test_redact_mapping_does_not_leak_nested_values() -> None:
    result = redact_mapping(
        {"desktop": "ok", "clientKey": "PRIVATE", "nested": {"token": "SECRET"}}
    )
    assert result["clientKey"] == "<redacted>"
    assert result["nested"]["token"] == "<redacted>"


def test_state_store_round_trip_and_status(tmp_path: Path) -> None:
    store = StateStore(tmp_path / "state", tmp_path / "run")
    device = store.load_or_create_device_code()
    assert device == store.load_or_create_device_code()
    store.save_session(
        SessionState(
            LoginInfo(
                user_account="18812345678",
                bonded_device=True,
                secret_key="secret",
                user_id=1,
                tenant_id=2,
            ),
            cookies=[{"name": "sid", "value": "cookie", "path": "/"}],
        )
    )
    restored = store.load_session()
    assert restored is not None
    assert restored.login_info.secret_key == "secret"
    store.write_status("CONNECTED", desktop_id="D1")
    assert store.read_status()["state"] == "CONNECTED"
    assert json.loads(store.status_path.read_text())["desktop_id"] == "D1"
