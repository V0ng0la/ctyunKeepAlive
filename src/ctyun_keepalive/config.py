from __future__ import annotations

import json
import os
from dataclasses import dataclass
from pathlib import Path

from .constants import API_BASE_URL, DEFAULT_BACKOFF_SECONDS
from .models import ConfigError


@dataclass(frozen=True, slots=True)
class Paths:
    config: Path
    credentials: Path
    state_dir: Path
    run_dir: Path

    @classmethod
    def defaults(cls) -> "Paths":
        return cls(
            config=Path(os.getenv("CTYUN_CONFIG", "/etc/ctyun-keepalive/config.json")),
            credentials=Path(
                os.getenv("CTYUN_CREDENTIALS", "/etc/ctyun-keepalive/credentials.env")
            ),
            state_dir=Path(os.getenv("CTYUN_STATE_DIR", "/var/lib/ctyun-keepalive")),
            run_dir=Path(os.getenv("CTYUN_RUN_DIR", "/run/ctyun-keepalive")),
        )


@dataclass(frozen=True, slots=True)
class AppConfig:
    desktop_selection: str = "first"
    auto_wake: bool = True
    keepalive_seconds: int = 60
    wake_max_attempts_per_hour: int = 6
    protocol_trace: bool = False
    api_base_url: str = API_BASE_URL
    request_timeout_seconds: float = 15.0
    connect_refresh_seconds: int = 600
    backoff_seconds: tuple[int, ...] = DEFAULT_BACKOFF_SECONDS

    @classmethod
    def load(cls, path: Path) -> "AppConfig":
        if not path.exists():
            raise ConfigError(f"配置文件不存在：{path}")
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise ConfigError(f"无法读取配置文件 {path}: {exc}") from exc
        if not isinstance(raw, dict):
            raise ConfigError("配置文件根节点必须是 JSON 对象")

        selection = str(raw.get("desktop_selection", "first"))
        if selection != "first":
            raise ConfigError("第一版仅支持 desktop_selection=first")
        keepalive = int(raw.get("keepalive_seconds", 60))
        if not 15 <= keepalive <= 3600:
            raise ConfigError("keepalive_seconds 必须在 15 到 3600 之间")
        wake_limit = int(raw.get("wake_max_attempts_per_hour", 6))
        if not 1 <= wake_limit <= 60:
            raise ConfigError("wake_max_attempts_per_hour 必须在 1 到 60 之间")

        backoff_raw = raw.get("backoff_seconds", DEFAULT_BACKOFF_SECONDS)
        if not isinstance(backoff_raw, (list, tuple)) or not backoff_raw:
            raise ConfigError("backoff_seconds 必须是非空整数数组")
        backoff = tuple(int(value) for value in backoff_raw)
        if any(value < 1 or value > 3600 for value in backoff):
            raise ConfigError("backoff_seconds 的每个值必须在 1 到 3600 之间")

        base_url = str(raw.get("api_base_url", API_BASE_URL)).rstrip("/")
        if not base_url.startswith(("https://", "http://")):
            raise ConfigError("api_base_url 必须是 HTTP(S) URL")

        return cls(
            desktop_selection=selection,
            auto_wake=bool(raw.get("auto_wake", True)),
            keepalive_seconds=keepalive,
            wake_max_attempts_per_hour=wake_limit,
            protocol_trace=bool(raw.get("protocol_trace", False)),
            api_base_url=base_url,
            request_timeout_seconds=float(raw.get("request_timeout_seconds", 15.0)),
            connect_refresh_seconds=int(raw.get("connect_refresh_seconds", 600)),
            backoff_seconds=backoff,
        )


@dataclass(frozen=True, slots=True)
class Credentials:
    phone: str
    password: str

    @classmethod
    def load(cls, path: Path) -> "Credentials":
        if not path.exists():
            raise ConfigError(f"凭据文件不存在：{path}")
        if os.name == "posix":
            mode = path.stat().st_mode & 0o777
            if mode & 0o077:
                raise ConfigError(f"凭据文件权限必须为 0600，当前为 {mode:04o}: {path}")
        values: dict[str, str] = {}
        for line in path.read_text(encoding="utf-8").splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            key, separator, value = stripped.partition("=")
            if not separator:
                raise ConfigError(f"凭据文件存在无效行：{key}")
            values[key.strip()] = value.strip().strip('"').strip("'")
        phone = values.get("CTYUN_PHONE", "")
        password = values.get("CTYUN_PASSWORD", "")
        if not phone or not password:
            raise ConfigError("credentials.env 必须设置 CTYUN_PHONE 和 CTYUN_PASSWORD")
        return cls(phone=phone, password=password)
