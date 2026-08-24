from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any

import pytest

from ctyun_keepalive.config import AppConfig
from ctyun_keepalive.constants import REDQ_FRAME
from ctyun_keepalive.models import Desktop, DesktopInfo, LoginInfo, SessionState
from ctyun_keepalive.storage import StateStore
from ctyun_keepalive.worker import KeepAliveService, WakeLimiter


class FakeApi:
    def __init__(self, *_: Any) -> None:
        self.login_info = None
        self.closed = False

    def restore_session(self, state: SessionState | None) -> None:
        self.login_info = state.login_info if state else None

    async def list_desktops(self) -> list[Desktop]:
        return [Desktop("D1", "First", "CODE", "RUNNING")]

    async def connect_desktop(self, desktop: Desktop) -> DesktopInfo:
        info = DesktopInfo(
            desktop_id=1,
            host="gateway.example",
            port="443",
            clink_lvs_out_host="lvs.example",
            ca_cert="CA",
            client_cert="CERT",
            client_key="KEY",
            token="TOKEN",
            tenant_member_account="TENANT",
        )
        desktop.desktop_info = info
        return info

    async def close(self) -> None:
        self.closed = True


class FakeWebSocket:
    def __init__(self) -> None:
        self.sent: list[str | bytes] = []

    async def send(self, data: str | bytes) -> None:
        self.sent.append(data)

    async def recv(self) -> bytes:
        await asyncio.sleep(60)
        return b""


class FakeConnect:
    def __init__(self) -> None:
        self.calls: list[tuple[tuple[Any, ...], dict[str, Any]]] = []
        self.websocket = FakeWebSocket()

    def __call__(self, *args: Any, **kwargs: Any) -> "FakeConnect":
        self.calls.append((args, kwargs))
        return self

    async def __aenter__(self) -> FakeWebSocket:
        return self.websocket

    async def __aexit__(self, *_: Any) -> None:
        return None


@pytest.mark.asyncio
async def test_probe_sends_confirmed_handshake(tmp_path: Path) -> None:
    store = StateStore(tmp_path / "state", tmp_path / "run")
    store.initialize()
    store.save_session(
        SessionState(LoginInfo(secret_key="S", user_id=1, tenant_id=2))
    )
    fake_connect = FakeConnect()
    service = KeepAliveService(
        AppConfig(),
        store,
        "DEVICE",
        api_factory=FakeApi,
        ws_connect=fake_connect,
    )
    result = await service.probe(timeout_seconds=0.01)
    assert result["desktop_id"] == "D1"
    assert result["protocol_verified"] is False
    assert len(fake_connect.calls) == 1
    assert fake_connect.calls[0][0][0] == "wss://lvs.example/clinkProxy/D1/MAIN"
    assert isinstance(fake_connect.websocket.sent[0], str)
    assert fake_connect.websocket.sent[1] == REDQ_FRAME


def test_wake_limiter_enforces_hourly_limit() -> None:
    limiter = WakeLimiter(2)
    assert limiter.allow_and_record(now=100)
    assert limiter.allow_and_record(now=101)
    assert not limiter.allow_and_record(now=102)
    assert limiter.allow_and_record(now=3701)


@pytest.mark.asyncio
async def test_missing_session_enters_auth_required_without_retry_loop(tmp_path: Path) -> None:
    store = StateStore(tmp_path / "state", tmp_path / "run")
    service = KeepAliveService(AppConfig(), store, "DEVICE", api_factory=FakeApi)
    task = asyncio.create_task(service.run())
    for _ in range(20):
        status = store.read_status()
        if status and status["state"] == "AUTH_REQUIRED":
            break
        await asyncio.sleep(0.01)
    else:
        pytest.fail("service didn't enter AUTH_REQUIRED")
    assert not task.done()
    service.stop()
    await asyncio.wait_for(task, timeout=1)
