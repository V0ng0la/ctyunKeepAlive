from __future__ import annotations

from pathlib import Path

import pytest

from ctyun_keepalive.cli import _authenticate
from ctyun_keepalive.config import AppConfig, Credentials
from ctyun_keepalive.models import ChallengeData, LoginInfo, SessionState
from ctyun_keepalive.storage import StateStore


@pytest.mark.asyncio
async def test_auth_binds_device_then_logs_in_again(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[str] = []

    class FakeApi:
        def __init__(self, *args, **kwargs) -> None:
            self.login_info: LoginInfo | None = None
            self.login_count = 0

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args) -> None:
            return None

        async def gen_challenge(self) -> ChallengeData:
            calls.append("challenge")
            return ChallengeData("CID", "CCODE")

        async def fetch_login_captcha(self, phone: str) -> bytes:
            calls.append("login-captcha")
            return b"LOGIN-IMAGE"

        async def login(
            self,
            phone: str,
            password: str,
            challenge: ChallengeData,
            captcha_code: str,
        ) -> LoginInfo:
            self.login_count += 1
            calls.append(f"login-{self.login_count}")
            if self.login_count == 1:
                self.login_info = LoginInfo(
                    user_account=phone,
                    bonded_device=False,
                    need_sms_validate=False,
                )
            else:
                self.login_info = LoginInfo(
                    user_account=phone,
                    bonded_device=True,
                    secret_key="SESSION-SECRET",
                    user_id=101,
                    tenant_id=202,
                )
            return self.login_info

        async def fetch_bind_captcha(self) -> bytes:
            calls.append("bind-captcha")
            return b"SMS-IMAGE"

        async def request_device_sms_code(
            self, phone: str, captcha_code: str
        ) -> None:
            calls.append("request-device-sms")

        async def bind_device(self, verification_code: str) -> None:
            calls.append("bind-device")

        def export_session(self) -> SessionState:
            assert self.login_info is not None
            return SessionState(self.login_info)

    answers = iter(("ABCD", "WXYZ", "123456", "EFGH"))
    monkeypatch.setattr("builtins.input", lambda _: next(answers))
    monkeypatch.setattr("ctyun_keepalive.cli.CtYunApi", FakeApi)

    store = StateStore(tmp_path / "state", tmp_path / "run")
    await _authenticate(
        AppConfig(api_base_url="https://example.test"),
        Credentials("18800000000", "DUMMY-PASSWORD"),
        store,
    )

    assert calls == [
        "challenge",
        "login-captcha",
        "login-1",
        "bind-captcha",
        "request-device-sms",
        "bind-device",
        "challenge",
        "login-captcha",
        "login-2",
    ]
    restored = store.load_session()
    assert restored is not None
    assert restored.login_info.usable is True


@pytest.mark.asyncio
async def test_auth_completes_login_sms_without_binding_device(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[str] = []

    class FakeApi:
        def __init__(self, *args, **kwargs) -> None:
            self.login_info: LoginInfo | None = None

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args) -> None:
            return None

        async def gen_challenge(self) -> ChallengeData:
            calls.append("challenge")
            return ChallengeData("CID", "CCODE")

        async def fetch_login_captcha(self, phone: str) -> bytes:
            calls.append("login-captcha")
            return b"LOGIN-IMAGE"

        async def login(
            self,
            phone: str,
            password: str,
            challenge: ChallengeData,
            captcha_code: str,
        ) -> LoginInfo:
            calls.append("login")
            self.login_info = LoginInfo(
                user_account=phone,
                bonded_device=True,
                need_sms_validate=True,
            )
            return self.login_info

        async def fetch_login_sms_captcha(self, phone: str) -> bytes:
            calls.append("login-sms-captcha")
            return b"SMS-IMAGE"

        async def request_login_sms_code(
            self, phone: str, captcha_code: str
        ) -> None:
            calls.append("request-login-sms")

        async def verify_login_sms_code(
            self, phone: str, password: str, sms_code: str
        ) -> LoginInfo:
            calls.append("verify-login-sms")
            self.login_info = LoginInfo(
                user_account=phone,
                bonded_device=True,
                need_sms_validate=False,
                secret_key="SESSION-SECRET",
                user_id=101,
                tenant_id=202,
            )
            return self.login_info

        def export_session(self) -> SessionState:
            assert self.login_info is not None
            return SessionState(self.login_info)

    answers = iter(("ABCD", "WXYZ", "123456"))
    monkeypatch.setattr("builtins.input", lambda _: next(answers))
    monkeypatch.setattr("ctyun_keepalive.cli.CtYunApi", FakeApi)

    store = StateStore(tmp_path / "state", tmp_path / "run")
    await _authenticate(
        AppConfig(api_base_url="https://example.test"),
        Credentials("18800000000", "DUMMY-PASSWORD"),
        store,
    )

    assert calls == [
        "challenge",
        "login-captcha",
        "login",
        "login-sms-captcha",
        "request-login-sms",
        "verify-login-sms",
    ]
    restored = store.load_session()
    assert restored is not None
    assert restored.login_info.usable is True
