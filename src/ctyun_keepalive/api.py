from __future__ import annotations

import hashlib
import json
import time
from dataclasses import asdict
from typing import Any
from urllib.parse import quote

import httpx

from .constants import (
    APP_VERSION,
    BIND_DEVICE_PATH,
    CLIENT_VERSION,
    CONNECT_PATH,
    DESKTOP_LIST_PATH,
    DEVICE_SMS_CODE_PATH,
    DEVICE_INFO,
    DEVICE_MODEL,
    DEVICE_NAME,
    DEVICE_TYPE,
    GEN_CHALLENGE_PATH,
    LOGIN_CAPTCHA_PATH,
    LOGIN_PATH,
    LOGIN_SMS_CODE_PATH,
    SMS_CAPTCHA_PATH,
    WEB_ORIGIN,
)
from .models import (
    ApiError,
    AuthenticationRequired,
    ChallengeData,
    Desktop,
    DesktopInfo,
    LoginInfo,
    SessionState,
)


def sha256_text(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def login_password_fields(password: str, challenge_code: str) -> tuple[str, str]:
    password_field = sha256_text(password + challenge_code)
    sha256_password = sha256_text(sha256_text(password) + challenge_code)
    return password_field, sha256_password


def signature_preimage(
    *,
    timestamp: str,
    tenant_id: int | None,
    request_id: str,
    user_id: int | None,
    secret_key: str | None,
) -> str:
    return (
        DEVICE_TYPE
        + timestamp
        + str(tenant_id)
        + request_id
        + str(user_id)
        + CLIENT_VERSION
        + str(secret_key)
    )


def build_signature_headers(login: LoginInfo, now_ms: int | None = None) -> dict[str, str]:
    timestamp = str(now_ms if now_ms is not None else int(time.time() * 1000))
    request_id = timestamp
    signature = hashlib.md5(
        signature_preimage(
            timestamp=timestamp,
            tenant_id=login.tenant_id,
            request_id=request_id,
            user_id=login.user_id,
            secret_key=login.secret_key,
        ).encode("utf-8")
    ).hexdigest()
    return {
        "ctg-userid": str(login.user_id),
        "ctg-tenantid": str(login.tenant_id),
        "ctg-timestamp": timestamp,
        "ctg-requestid": request_id,
        "ctg-signaturestr": signature,
    }


def _first_dict(value: Any) -> dict[str, Any]:
    if not isinstance(value, dict):
        return {}
    for key in ("data", "returnObj", "result", "body"):
        nested = value.get(key)
        if isinstance(nested, dict):
            return nested
    return value


def _get(mapping: dict[str, Any], *keys: str, default: Any = "") -> Any:
    for key in keys:
        if key in mapping and mapping[key] is not None:
            return mapping[key]
    return default


def _deep_get(value: Any, *keys: str, default: Any = "") -> Any:
    """Find a named field in nested response wrappers without assuming their layout."""
    if isinstance(value, dict):
        direct = _get(value, *keys, default=None)
        if direct is not None:
            return direct
        for nested in value.values():
            found = _deep_get(nested, *keys, default=None)
            if found is not None:
                return found
    elif isinstance(value, (list, tuple)):
        for nested in value:
            found = _deep_get(nested, *keys, default=None)
            if found is not None:
                return found
    return default


def _structure_summary(value: Any, *, max_depth: int = 5, max_paths: int = 48) -> str:
    """Return response field paths and value types, never response values."""
    paths: list[str] = []

    def visit(current: Any, path: str, depth: int) -> None:
        if len(paths) >= max_paths:
            return
        if depth >= max_depth:
            paths.append(f"{path or '$'}:<max-depth>")
            return
        if isinstance(current, dict):
            if not current:
                paths.append(f"{path or '$'}:object")
                return
            for key, nested in current.items():
                child = f"{path}.{key}" if path else str(key)
                visit(nested, child, depth + 1)
            return
        if isinstance(current, list):
            child = f"{path}[]" if path else "[]"
            if current:
                visit(current[0], child, depth + 1)
            else:
                paths.append(f"{child}:array")
            return
        paths.append(f"{path or '$'}:{type(current).__name__}")

    visit(value, "", 0)
    if len(paths) >= max_paths:
        paths.append("...")
    return ", ".join(paths)


def _response_code(value: dict[str, Any]) -> Any:
    return _get(value, "statusCode", "code", "resultCode", default=None)


def _is_success(value: dict[str, Any]) -> bool:
    code = _response_code(value)
    if code is not None:
        return code in (0, "0", 200, "200", "SUCCESS", "success")
    flag = _get(value, "success", "successful", "isSuccess", default=None)
    if isinstance(flag, bool):
        return flag
    if isinstance(flag, (int, float)):
        return bool(flag)
    if isinstance(flag, str):
        normalized = flag.strip().lower()
        if normalized in ("true", "1", "success", "ok"):
            return True
        if normalized in ("false", "0", "failed", "failure", "error"):
            return False
    status = _get(value, "status", default=None)
    if isinstance(status, str):
        normalized = status.strip().lower()
        if normalized in ("success", "successful", "ok"):
            return True
        if normalized in ("failed", "failure", "error"):
            return False
    return bool(value)


def _error_message(value: dict[str, Any], default: str) -> str:
    return str(_get(value, "message", "msg", "errorMsg", "description", default=default))


def _as_int(value: Any) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0


def _as_optional_int(value: Any) -> int | None:
    if value is None or value == "":
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _as_bool(value: Any) -> bool:
    if isinstance(value, str):
        return value.strip().lower() in ("true", "1", "yes", "y")
    return bool(value)


class CtYunApi:
    def __init__(self, device_code: str, base_url: str, timeout_seconds: float = 15.0) -> None:
        self.device_code = device_code
        self.base_url = base_url.rstrip("/")
        self.login_info: LoginInfo | None = None
        self.client = httpx.AsyncClient(
            timeout=httpx.Timeout(timeout_seconds),
            follow_redirects=False,
            headers={
                "User-Agent": (
                    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                    "AppleWebKit/537.36 (KHTML, like Gecko) "
                    "Chrome/137.0.0.0 Safari/537.36"
                ),
                "Accept": "*/*",
                "ctg-devicetype": DEVICE_TYPE,
                "ctg-version": CLIENT_VERSION,
                "ctg-devicecode": device_code,
                "referer": f"{WEB_ORIGIN}/",
            },
        )

    async def __aenter__(self) -> "CtYunApi":
        return self

    async def __aexit__(self, *_: object) -> None:
        await self.close()

    async def close(self) -> None:
        await self.client.aclose()

    def restore_session(self, state: SessionState | None) -> None:
        if state is None:
            return
        self.login_info = state.login_info
        for cookie in state.cookies:
            name = str(cookie.get("name", ""))
            value = str(cookie.get("value", ""))
            if not name:
                continue
            self.client.cookies.set(
                name,
                value,
                domain=cookie.get("domain") or None,
                path=str(cookie.get("path") or "/"),
            )

    def export_session(self) -> SessionState:
        if not self.login_info or not self.login_info.usable:
            raise AuthenticationRequired("没有可保存的登录会话")
        cookies = [
            {
                "name": cookie.name,
                "value": cookie.value,
                "domain": cookie.domain,
                "path": cookie.path,
            }
            for cookie in self.client.cookies.jar
        ]
        return SessionState(login_info=self.login_info, cookies=cookies)

    def _url(self, path: str) -> str:
        return f"{self.base_url}{path}"

    def _device_collection(self) -> dict[str, str]:
        return {
            "deviceCode": self.device_code,
            "deviceName": DEVICE_NAME,
            "deviceType": DEVICE_TYPE,
            "deviceModel": DEVICE_MODEL,
            "appVersion": APP_VERSION,
            "sysVersion": DEVICE_MODEL,
            "clientVersion": CLIENT_VERSION,
        }

    def _signed_headers(self) -> dict[str, str]:
        if not self.login_info:
            return {}
        return build_signature_headers(self.login_info)

    async def _request_json(self, method: str, path: str, **kwargs: Any) -> dict[str, Any]:
        headers = dict(kwargs.pop("headers", {}))
        headers.update(self._signed_headers())
        try:
            response = await self.client.request(
                method, self._url(path), headers=headers, **kwargs
            )
        except httpx.HTTPError as exc:
            raise ApiError(f"请求 {path} 失败：{type(exc).__name__}") from exc
        if response.status_code in (401, 403):
            raise AuthenticationRequired(
                f"登录会话已失效（HTTP {response.status_code}）",
                status_code=response.status_code,
            )
        if response.is_error:
            raise ApiError(
                f"请求 {path} 返回 HTTP {response.status_code}",
                status_code=response.status_code,
            )
        try:
            value = response.json()
        except ValueError as exc:
            raise ApiError(f"请求 {path} 返回的不是 JSON") from exc
        if not isinstance(value, dict):
            raise ApiError(f"请求 {path} 返回的 JSON 根节点不是对象")
        return value

    async def _get_bytes(self, path: str, *, params: dict[str, Any]) -> bytes:
        try:
            response = await self.client.get(
                self._url(path),
                params=params,
                headers=self._signed_headers(),
            )
            response.raise_for_status()
        except httpx.HTTPError as exc:
            raise ApiError(f"获取验证码失败：{type(exc).__name__}") from exc
        content = response.content
        stripped = content.lstrip()
        if stripped.startswith((b"{", b"[")):
            try:
                value = response.json()
            except ValueError:
                value = {}
            if isinstance(value, dict):
                raise ApiError(
                    _error_message(value, "验证码接口返回错误"),
                    code=_response_code(value),
                )
        content_type = response.headers.get("content-type", "").lower()
        image_magic = content.startswith(
            (b"\x89PNG\r\n\x1a\n", b"\xff\xd8\xff", b"GIF87a", b"GIF89a", b"BM")
        ) or (content.startswith(b"RIFF") and content[8:12] == b"WEBP")
        if not content or ("image/" not in content_type and not image_magic):
            raise ApiError("验证码接口返回的不是有效图片")
        return content

    async def gen_challenge(self) -> ChallengeData:
        value = await self._request_json(
            "POST",
            GEN_CHALLENGE_PATH,
            content=b"{}",
            headers={"Content-Type": "application/json"},
        )
        if not _is_success(value):
            raise ApiError(_error_message(value, "获取 challenge 失败"), code=_response_code(value))
        data = _first_dict(value)
        challenge_id = str(_get(data, "challengeId", "challenge_id"))
        challenge_code = str(_get(data, "challengeCode", "challenge_code"))
        if not challenge_id or not challenge_code:
            raise ApiError("challenge 响应缺少 challengeId/challengeCode")
        return ChallengeData(challenge_id=challenge_id, challenge_code=challenge_code)

    async def fetch_login_captcha(self, phone: str) -> bytes:
        return await self._get_bytes(
            LOGIN_CAPTCHA_PATH,
            params={
                "height": "36",
                "width": "85",
                "userInfo": phone,
                "mode": "auto",
                "_t": str(int(time.time() * 1000)),
            },
        )

    async def fetch_login_sms_captcha(self, phone: str) -> bytes:
        # The password-login second factor uses the ordinary login captcha.
        return await self._get_bytes(
            LOGIN_CAPTCHA_PATH,
            params={
                "width": "200",
                "height": "80",
                "userInfo": phone,
                "mode": "auto",
                "_t": str(int(time.time() * 1000)),
            },
        )

    async def fetch_bind_captcha(self) -> bytes:
        return await self._get_bytes(
            SMS_CAPTCHA_PATH,
            params={
                "width": "200",
                "height": "80",
                "_t": str(int(time.time() * 1000)),
            },
        )

    async def login(
        self,
        phone: str,
        password: str,
        challenge: ChallengeData,
        captcha_code: str,
        *,
        sms_code: str | None = None,
    ) -> LoginInfo:
        password_field, sha256_password = login_password_fields(
            password, challenge.challenge_code
        )
        form = {
            "userAccount": phone,
            "password": password_field,
            "sha256Password": sha256_password,
            "challengeId": challenge.challenge_id,
            "captchaCode": "" if sms_code else captcha_code,
            **self._device_collection(),
        }
        if sms_code:
            form["smsCode"] = sms_code
        value = await self._request_json("POST", LOGIN_PATH, data=form)
        if not _is_success(value):
            raise AuthenticationRequired(
                _error_message(value, "登录失败，请重新获取验证码"),
                code=_response_code(value),
            )
        secret_key = _deep_get(value, "secretKey", "secret_key", default=None)
        info = LoginInfo(
            user_account=str(
                _deep_get(value, "userAccount", "user_account", default=phone)
            ),
            bonded_device=_as_bool(
                _deep_get(value, "bondedDevice", "bonded_device", default=False)
            ),
            need_sms_validate=_as_bool(
                _deep_get(
                    value,
                    "needSmsValidate",
                    "need_sms_validate",
                    default=False,
                )
            ),
            two_fa_validate_type=_as_int(
                _deep_get(
                    value,
                    "twoFaValidateType",
                    "two_fa_validate_type",
                    default=0,
                )
            ),
            secret_key=None if secret_key is None else str(secret_key),
            user_id=_as_optional_int(
                _deep_get(value, "userId", "user_id", default=None)
            ),
            tenant_id=_as_optional_int(
                _deep_get(value, "tenantId", "tenant_id", default=None)
            ),
            user_name=str(_deep_get(value, "userName", "user_name")),
        )
        if not info.usable and not info.verification_required:
            raise ApiError(
                "登录响应缺少 userId、tenantId 或 secretKey；响应结构："
                + _structure_summary(value)
            )
        self.login_info = info
        return info

    async def request_login_sms_code(self, phone: str, captcha_code: str) -> None:
        value = await self._request_json(
            "GET",
            LOGIN_SMS_CODE_PATH,
            params={"mobilePhone": phone, "captchaCode": captcha_code},
        )
        if not _is_success(value):
            raise AuthenticationRequired(
                _error_message(value, "短信验证码发送失败"), code=_response_code(value)
            )

    async def verify_login_sms_code(
        self, phone: str, password: str, sms_code: str
    ) -> LoginInfo:
        # The official web client refreshes the challenge before the second
        # login request and submits smsCode without another image captcha.
        challenge = await self.gen_challenge()
        return await self.login(
            phone,
            password,
            challenge,
            "",
            sms_code=sms_code,
        )

    async def request_device_sms_code(self, phone: str, captcha_code: str) -> None:
        value = await self._request_json(
            "GET",
            DEVICE_SMS_CODE_PATH,
            params={"mobilePhone": phone, "captchaCode": captcha_code},
        )
        if not _is_success(value):
            raise AuthenticationRequired(
                _error_message(value, "设备绑定短信发送失败"),
                code=_response_code(value),
            )

    async def bind_device(self, verification_code: str) -> None:
        params = {
            "verificationCode": verification_code,
            "deviceName": DEVICE_NAME,
            "deviceCode": self.device_code,
            "deviceModel": DEVICE_MODEL,
            "sysVersion": DEVICE_MODEL,
            "appVersion": APP_VERSION,
            "hostName": "pc.ctyun.cn",
            "deviceInfo": DEVICE_INFO,
        }
        value = await self._request_json("POST", BIND_DEVICE_PATH, params=params)
        if not _is_success(value):
            raise AuthenticationRequired(
                _error_message(value, "设备绑定失败"), code=_response_code(value)
            )
        if self.login_info:
            self.login_info.bonded_device = True

    async def list_desktops(self) -> list[Desktop]:
        payload = {
            "getCnt": 20,
            "desktopTypes": ["1", "2001", "2002", "2003"],
            "sortType": "createTimeV1",
        }
        value = await self._request_json(
            "POST",
            DESKTOP_LIST_PATH,
            content=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
        if not _is_success(value):
            raise ApiError(_error_message(value, "获取桌面列表失败"), code=_response_code(value))
        data = _first_dict(value)
        rows: Any = _get(
            data, "desktopList", "rows", "list", "desktops", "records", default=[]
        )
        if isinstance(rows, dict):
            rows = _get(rows, "rows", "list", "records", default=[])
        if not isinstance(rows, list):
            rows = []
        desktops: list[Desktop] = []
        for item in rows:
            if not isinstance(item, dict):
                continue
            desktop_id = str(_get(item, "desktopId", "desktop_id", "objId"))
            if not desktop_id:
                continue
            desktops.append(
                Desktop(
                    desktop_id=desktop_id,
                    desktop_name=str(_get(item, "desktopName", "desktop_name", "name")),
                    desktop_code=str(_get(item, "desktopCode", "desktop_code", "code")),
                    use_status_text=str(
                        _get(item, "useStatusText", "use_status_text", "statusText", "status")
                    ),
                )
            )
        return desktops

    async def connect_desktop(self, desktop: Desktop) -> DesktopInfo:
        form = {
            "objId": desktop.desktop_id,
            "objType": "0",
            "osType": "15",
            "deviceId": DEVICE_TYPE,
            "vdCommand": "",
            "ipAddress": "",
            "macAddress": "",
            **self._device_collection(),
        }
        value = await self._request_json("POST", CONNECT_PATH, data=form)
        if not _is_success(value):
            raise ApiError(_error_message(value, "连接桌面失败"), code=_response_code(value))
        data = _first_dict(value)
        nested = _get(data, "desktopInfo", "desktop_info", "connectInfo", default=data)
        if isinstance(nested, dict) and isinstance(nested.get("desktopInfo"), dict):
            nested = nested["desktopInfo"]
        if not isinstance(nested, dict):
            raise ApiError("connect 响应缺少 desktopInfo")
        info = DesktopInfo(
            desktop_id=_as_int(_get(nested, "desktopId", "desktop_id", default=desktop.desktop_id)),
            host=str(_get(nested, "host", "serverHost")),
            port=str(_get(nested, "port", "serverPort", default="443")),
            clink_lvs_out_host=str(
                _get(nested, "clinkLvsOutHost", "clink_lvs_out_host", "lvsHost")
            ),
            ca_cert=str(_get(nested, "caCert", "ca_cert", "ca")),
            client_cert=str(_get(nested, "clientCert", "client_cert", "cert")),
            client_key=str(_get(nested, "clientKey", "client_key", "key")),
            token=str(_get(nested, "token", "accessToken")),
            tenant_member_account=str(
                _get(nested, "tenantMemberAccount", "tenant_member_account")
            ),
        )
        if not info.host or not (info.clink_lvs_out_host or info.host):
            raise ApiError("connect 响应缺少网关地址")
        desktop.desktop_info = info
        return info

    def diagnostic_state(self) -> dict[str, Any]:
        return {
            "base_url": self.base_url,
            "device_code_present": bool(self.device_code),
            "login_info": asdict(self.login_info) if self.login_info else None,
        }
