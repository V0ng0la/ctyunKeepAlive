from __future__ import annotations

import json
from pathlib import Path

import pytest

from ctyun_keepalive.config import AppConfig, Credentials
from ctyun_keepalive.models import ConfigError


def test_config_loads_documented_defaults(tmp_path: Path) -> None:
    path = tmp_path / "config.json"
    path.write_text(
        json.dumps(
            {
                "desktop_selection": "first",
                "auto_wake": True,
                "keepalive_seconds": 60,
                "wake_max_attempts_per_hour": 6,
                "protocol_trace": False,
            }
        ),
        encoding="utf-8",
    )
    config = AppConfig.load(path)
    assert config.desktop_selection == "first"
    assert config.auto_wake is True
    assert config.backoff_seconds == (10, 30, 60, 120, 300, 600)


def test_config_rejects_unsupported_selection(tmp_path: Path) -> None:
    path = tmp_path / "config.json"
    path.write_text('{"desktop_selection":"all"}', encoding="utf-8")
    with pytest.raises(ConfigError):
        AppConfig.load(path)


def test_credentials_parser(tmp_path: Path) -> None:
    path = tmp_path / "credentials.env"
    path.write_text(
        "CTYUN_PHONE=18800000000\nCTYUN_PASSWORD='test-password'\n",
        encoding="utf-8",
    )
    path.chmod(0o600)
    credentials = Credentials.load(path)
    assert credentials.phone == "18800000000"
    assert credentials.password == "test-password"
