from __future__ import annotations

import asyncio
import contextlib
import logging
import time
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from websockets.asyncio.client import connect as websocket_connect
from websockets.exceptions import ConnectionClosed

from .api import CtYunApi
from .config import AppConfig
from .constants import REDQ_FRAME, WEB_ORIGIN
from .models import ApiError, AuthenticationRequired, Desktop
from .protocol import (
    ProtocolProcessor,
    ProtocolTrace,
    connection_message_json,
    websocket_uri,
)
from .storage import StateStore

LOGGER = logging.getLogger(__name__)


@dataclass(slots=True)
class WakeLimiter:
    maximum_per_hour: int
    _attempts: deque[float] = field(default_factory=deque, init=False, repr=False)

    def __post_init__(self) -> None:
        if self.maximum_per_hour < 1:
            raise ValueError("maximum_per_hour must be positive")

    def _discard_old(self, now: float) -> None:
        while self._attempts and now - self._attempts[0] >= 3600:
            self._attempts.popleft()

    def allow_and_record(self, now: float | None = None) -> bool:
        current = time.monotonic() if now is None else now
        self._discard_old(current)
        if len(self._attempts) >= self.maximum_per_hour:
            return False
        self._attempts.append(current)
        return True

    def remaining(self, now: float | None = None) -> int:
        current = time.monotonic() if now is None else now
        self._discard_old(current)
        return max(0, self.maximum_per_hour - len(self._attempts))


def desktop_looks_stopped(desktop: Desktop) -> bool:
    status = desktop.use_status_text.strip().lower()
    return any(
        marker in status
        for marker in ("关机", "已停止", "停止", "离线", "stopped", "offline", "shutdown")
    )


class KeepAliveService:
    def __init__(
        self,
        config: AppConfig,
        store: StateStore,
        device_code: str,
        *,
        api_factory: Callable[..., CtYunApi] = CtYunApi,
        ws_connect: Callable[..., Any] = websocket_connect,
    ) -> None:
        self.config = config
        self.store = store
        self.device_code = device_code
        self.api_factory = api_factory
        self.ws_connect = ws_connect
        self.stop_event = asyncio.Event()
        self.wake_limiter = WakeLimiter(config.wake_max_attempts_per_hour)
        self.trace = ProtocolTrace(
            store.state_dir / "protocol-trace.jsonl", enabled=config.protocol_trace
        )
        self.processor = ProtocolProcessor(self.trace)
        self._consecutive_failures = 0

    def stop(self) -> None:
        self.stop_event.set()

    async def run(self) -> None:
        self.store.initialize()
        api = self.api_factory(
            self.device_code,
            self.config.api_base_url,
            self.config.request_timeout_seconds,
        )
        api.restore_session(self.store.load_session())
        try:
            if not api.login_info or not api.login_info.usable:
                await self._wait_for_auth("尚未完成交互式认证，请运行 ctyun-keepalive auth")
                return

            backoff_index = 0
            while not self.stop_event.is_set():
                try:
                    desktop = await self._prepare_desktop(api)
                    refresh_deadline = time.monotonic() + self.config.connect_refresh_seconds
                    while (
                        not self.stop_event.is_set()
                        and time.monotonic() < refresh_deadline
                    ):
                        started = time.monotonic()
                        await self._websocket_session(
                            desktop, timeout_seconds=self.config.keepalive_seconds
                        )
                        if time.monotonic() - started >= min(10, self.config.keepalive_seconds):
                            self._consecutive_failures = 0
                            backoff_index = 0
                    continue
                except AuthenticationRequired as exc:
                    await self._wait_for_auth(str(exc))
                    return
                except asyncio.CancelledError:
                    raise
                except Exception as exc:
                    self._consecutive_failures += 1
                    delay = self.config.backoff_seconds[
                        min(backoff_index, len(self.config.backoff_seconds) - 1)
                    ]
                    backoff_index += 1
                    error_name = type(exc).__name__
                    LOGGER.warning("保活失败（%s），%s 秒后重试", error_name, delay)
                    self.store.write_status(
                        "RETRYING",
                        consecutive_failures=self._consecutive_failures,
                        retry_in_seconds=delay,
                        last_error=error_name,
                    )
                    await self._wait_or_stop(delay)
        finally:
            await api.close()
            if self.stop_event.is_set():
                self.store.write_status("STOPPED")

    async def probe(self, timeout_seconds: int = 5) -> dict[str, Any]:
        api = self.api_factory(
            self.device_code,
            self.config.api_base_url,
            self.config.request_timeout_seconds,
        )
        api.restore_session(self.store.load_session())
        try:
            if not api.login_info or not api.login_info.usable:
                raise AuthenticationRequired("没有有效会话，请先运行 auth")
            desktop = await self._prepare_desktop(api, record_wake=False)
            started = time.monotonic()
            await self._websocket_session(desktop, timeout_seconds=timeout_seconds)
            return {
                "desktop_id": desktop.desktop_id,
                "desktop_name": desktop.desktop_name,
                "status": desktop.use_status_text,
                "websocket_seconds": round(time.monotonic() - started, 3),
                "protocol_verified": False,
            }
        finally:
            await api.close()

    async def _prepare_desktop(
        self, api: CtYunApi, *, record_wake: bool = True
    ) -> Desktop:
        self.store.write_status("FETCHING_DESKTOPS")
        desktops = await api.list_desktops()
        if not desktops:
            raise ApiError("账号下没有可用云电脑")
        desktop = desktops[0]
        previous = self.store.load_selected_desktop()
        if previous and previous.get("desktop_id") not in ("", desktop.desktop_id):
            LOGGER.warning(
                "桌面列表第一项已变化：之前=%s，现在=%s",
                previous.get("desktop_id"),
                desktop.desktop_id,
            )
        self.store.save_selected_desktop(desktop.desktop_id, desktop.desktop_name)

        stopped = desktop_looks_stopped(desktop)
        if stopped and not self.config.auto_wake:
            self.store.write_status(
                "WAITING_DESKTOP",
                desktop_id=desktop.desktop_id,
                desktop_name=desktop.desktop_name,
                desktop_status=desktop.use_status_text,
            )
            raise ApiError("桌面处于停止状态，auto_wake 已关闭")
        if stopped and record_wake:
            if not self.wake_limiter.allow_and_record():
                raise ApiError("自动唤醒已达到每小时限额")
            LOGGER.info(
                "桌面状态为 %s，尝试通过 connect 唤醒（本小时剩余 %s 次）",
                desktop.use_status_text or "unknown",
                self.wake_limiter.remaining(),
            )

        await api.connect_desktop(desktop)
        return desktop

    async def _websocket_session(self, desktop: Desktop, timeout_seconds: int) -> None:
        assert desktop.desktop_info is not None
        uri = websocket_uri(desktop)
        connect_json = connection_message_json(desktop.desktop_info)
        self.store.write_status(
            "CONNECTING",
            desktop_id=desktop.desktop_id,
            desktop_name=desktop.desktop_name,
            desktop_status=desktop.use_status_text,
        )
        LOGGER.info("连接桌面 %s (%s)", desktop.desktop_name or "unnamed", desktop.desktop_id)
        async with self.ws_connect(
            uri,
            origin=WEB_ORIGIN,
            subprotocols=["binary"],
            ping_interval=None,
            ping_timeout=None,
            close_timeout=5,
            max_size=None,
            open_timeout=self.config.request_timeout_seconds,
        ) as websocket:
            await websocket.send(connect_json)
            self.trace.record("out", connect_json.encode("utf-8"))
            await websocket.send(REDQ_FRAME)
            self.trace.record("out", REDQ_FRAME)
            connected_at = datetime.now(timezone.utc).isoformat()
            self.store.write_status(
                "CONNECTED",
                desktop_id=desktop.desktop_id,
                desktop_name=desktop.desktop_name,
                connected_at=connected_at,
                session_window_seconds=timeout_seconds,
                protocol_verified=False,
            )
            deadline = time.monotonic() + timeout_seconds
            while not self.stop_event.is_set():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return
                receive_task = asyncio.create_task(websocket.recv())
                stop_task = asyncio.create_task(self.stop_event.wait())
                done, pending = await asyncio.wait(
                    {receive_task, stop_task},
                    timeout=remaining,
                    return_when=asyncio.FIRST_COMPLETED,
                )
                for task in pending:
                    task.cancel()
                for task in pending:
                    with contextlib.suppress(asyncio.CancelledError):
                        await task
                if not done:
                    return
                if stop_task in done and stop_task.result():
                    if not receive_task.done():
                        receive_task.cancel()
                    return
                if receive_task in done:
                    try:
                        frame = receive_task.result()
                    except ConnectionClosed:
                        raise
                    self.processor.receive(frame)

    async def _wait_for_auth(self, reason: str) -> None:
        LOGGER.error("需要人工认证：%s", reason)
        self.store.write_status("AUTH_REQUIRED", reason=reason)
        await self.stop_event.wait()

    async def _wait_or_stop(self, seconds: float) -> None:
        with contextlib.suppress(asyncio.TimeoutError):
            await asyncio.wait_for(self.stop_event.wait(), timeout=seconds)
