from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


class KeepAliveError(RuntimeError):
    """Base error for expected client failures."""


class ConfigError(KeepAliveError):
    """Configuration is missing or invalid."""


class ApiError(KeepAliveError):
    def __init__(self, message: str, *, status_code: int | None = None, code: Any = None):
        super().__init__(message)
        self.status_code = status_code
        self.code = code


class AuthenticationRequired(ApiError):
    """An interactive captcha or SMS verification is required."""


class ProtocolError(KeepAliveError):
    """A frame doesn't match the known wire format."""


@dataclass(slots=True)
class ChallengeData:
    challenge_id: str
    challenge_code: str


@dataclass(slots=True)
class LoginInfo:
    user_account: str = ""
    bonded_device: bool = False
    need_sms_validate: bool = False
    two_fa_validate_type: int = 0
    secret_key: str | None = ""
    user_id: int | None = 0
    tenant_id: int | None = 0
    user_name: str = ""

    @property
    def usable(self) -> bool:
        return bool(self.secret_key and self.user_id and self.tenant_id)

    @property
    def verification_required(self) -> bool:
        return self.need_sms_validate or not self.bonded_device

    @property
    def needs_email_validate(self) -> bool:
        return self.need_sms_validate and self.two_fa_validate_type == 4


@dataclass(slots=True)
class DesktopInfo:
    desktop_id: int = 0
    host: str = ""
    port: str = ""
    clink_lvs_out_host: str = ""
    ca_cert: str = ""
    client_cert: str = ""
    client_key: str = ""
    token: str = ""
    tenant_member_account: str = ""


@dataclass(slots=True)
class Desktop:
    desktop_id: str
    desktop_name: str = ""
    desktop_code: str = ""
    use_status_text: str = ""
    desktop_info: DesktopInfo | None = None


@dataclass(slots=True)
class SessionState:
    login_info: LoginInfo
    cookies: list[dict[str, Any]] = field(default_factory=list)
    saved_at: str = ""
