from __future__ import annotations

import hashlib
import json
from urllib.parse import parse_qs

import httpx
import pytest

from ctyun_keepalive.api import (
    CtYunApi,
    build_signature_headers,
    login_password_fields,
    signature_preimage,
)
from ctyun_keepalive.models import (
    ApiError,
    AuthenticationRequired,
    ChallengeData,
    Desktop,
    LoginInfo,
)


def test_login_password_fields_matches_reference_vector() -> None:
    password, sha256_password = login_password_fields("DUMMY-PASSWORD", "CCODE")
    assert password == "e30ba0b81617eee5434a81366f0469298e2646a22520eda3b87c347a8bc3bfc6"
    assert sha256_password == "10c918541ae57091ea1aba7e41a571f5315e50ce844610e1ac50c1b13a946b56"


def test_signature_matches_reference_vector() -> None:
    login = LoginInfo(secret_key="DUMMY-SECRET", user_id=101, tenant_id=202)
    headers = build_signature_headers(login, now_ms=1_700_000_000_000)
    assert headers == {
        "ctg-userid": "101",
        "ctg-tenantid": "202",
        "ctg-timestamp": "1700000000000",
        "ctg-requestid": "1700000000000",
        "ctg-signaturestr": "de2a6955f5ed85be523a35de8ba26711",
    }


def test_intermediate_signature_matches_windows_reference_vector() -> None:
    login = LoginInfo(secret_key=None, user_id=None, tenant_id=None)
    headers = build_signature_headers(login, now_ms=1_787_794_456_813)
    assert headers == {
        "ctg-userid": "None",
        "ctg-tenantid": "None",
        "ctg-timestamp": "1787794456813",
        "ctg-requestid": "1787794456813",
        "ctg-signaturestr": "f315c4175753e82fc070299572eb781b",
    }


def test_signature_does_not_depend_on_http_body_or_url() -> None:
    raw = signature_preimage(
        timestamp="1700000000000",
        tenant_id=202,
        request_id="1700000000000",
        user_id=101,
        secret_key="DUMMY-SECRET",
    )
    assert raw == "6017000000000002021700000000000101103020001DUMMY-SECRET"
    assert hashlib.md5(raw.encode()).hexdigest() == "de2a6955f5ed85be523a35de8ba26711"


@pytest.mark.asyncio
async def test_login_request_and_response_parsing() -> None:
    seen: dict[str, object] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["path"] = request.url.path
        seen["form"] = parse_qs(request.content.decode("utf-8"))
        return httpx.Response(
            200,
            json={
                "code": 0,
                "data": {
                    "bondedDevice": True,
                    "secretKey": "SESSION-SECRET",
                    "userId": 101,
                    "tenantId": 202,
                    "userName": "Tester",
                },
            },
        )

    api = CtYunApi("DEVICE", "https://example.test")
    await api.client.aclose()
    api.client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    try:
        result = await api.login(
            "18800000000",
            "DUMMY-PASSWORD",
            ChallengeData("CID", "CCODE"),
            "ABCD",
        )
    finally:
        await api.close()
    assert seen["path"] == "/api/auth/client/login"
    form = seen["form"]
    assert form["password"] == [
        "e30ba0b81617eee5434a81366f0469298e2646a22520eda3b87c347a8bc3bfc6"
    ]
    assert result.secret_key == "SESSION-SECRET"
    assert result.bonded_device is True


@pytest.mark.asyncio
async def test_login_parses_fields_from_multiple_nested_wrappers() -> None:
    def handler(_: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "success": True,
                "data": {
                    "authData": {"secretKey": "NESTED-SECRET"},
                    "userInfo": {
                        "userId": 303,
                        "tenantId": 404,
                        "userName": "Nested Tester",
                    },
                    "deviceInfo": {"bondedDevice": True},
                },
            },
        )

    api = CtYunApi("DEVICE", "https://example.test")
    await api.client.aclose()
    api.client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    try:
        result = await api.login(
            "18800000000",
            "DUMMY-PASSWORD",
            ChallengeData("CID", "CCODE"),
            "ABCD",
        )
    finally:
        await api.close()
    assert result.secret_key == "NESTED-SECRET"
    assert result.user_id == 303
    assert result.tenant_id == 404
    assert result.bonded_device is True


@pytest.mark.asyncio
async def test_login_returns_intermediate_state_when_sms_verification_is_required() -> None:
    def handler(_: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "code": 0,
                "data": {
                    "userAccount": "18800000000",
                    "userId": None,
                    "tenantId": None,
                    "secretKey": None,
                    "bondedDevice": False,
                    "needSmsValidate": True,
                    "token": "INTERMEDIATE-TOKEN",
                },
            },
        )

    api = CtYunApi("DEVICE", "https://example.test")
    await api.client.aclose()
    api.client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    try:
        result = await api.login(
            "18800000000",
            "DUMMY-PASSWORD",
            ChallengeData("CID", "CCODE"),
            "ABCD",
        )
    finally:
        await api.close()
    assert result.usable is False
    assert result.verification_required is True
    assert result.need_sms_validate is True
    assert result.user_id is None
    assert result.tenant_id is None
    assert result.secret_key is None
    assert api.login_info is result


@pytest.mark.asyncio
async def test_bind_captcha_uses_intermediate_login_signature() -> None:
    seen: dict[str, str] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen.update(dict(request.headers))
        return httpx.Response(
            200,
            content=b"\x89PNG\r\n\x1a\nDUMMY",
            headers={"Content-Type": "image/png"},
        )

    api = CtYunApi("DEVICE", "https://example.test")
    await api.client.aclose()
    api.client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    api.login_info = LoginInfo(
        user_account="18800000000",
        bonded_device=False,
        need_sms_validate=True,
        secret_key=None,
        user_id=None,
        tenant_id=None,
    )
    try:
        image = await api.fetch_bind_captcha()
    finally:
        await api.close()

    assert image.startswith(b"\x89PNG")
    assert seen["ctg-userid"] == "None"
    assert seen["ctg-tenantid"] == "None"
    timestamp = seen["ctg-timestamp"]
    request_id = seen["ctg-requestid"]
    expected = hashlib.md5(
        signature_preimage(
            timestamp=timestamp,
            tenant_id=None,
            request_id=request_id,
            user_id=None,
            secret_key=None,
        ).encode()
    ).hexdigest()
    assert seen["ctg-signaturestr"] == expected


@pytest.mark.asyncio
async def test_login_sms_captcha_matches_current_web_client_request() -> None:
    seen: dict[str, object] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["path"] = request.url.path
        seen["params"] = dict(request.url.params)
        return httpx.Response(
            200,
            content=b"\x89PNG\r\n\x1a\nDUMMY",
            headers={"Content-Type": "image/png"},
        )

    api = CtYunApi("DEVICE", "https://example.test")
    await api.client.aclose()
    api.client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    try:
        image = await api.fetch_login_sms_captcha("18800000000")
    finally:
        await api.close()

    assert image.startswith(b"\x89PNG")
    assert seen["path"] == "/api/auth/client/captcha"
    params = seen["params"]
    assert params["width"] == "200"
    assert params["height"] == "80"
    assert params["userInfo"] == "18800000000"
    assert params["mode"] == "auto"


@pytest.mark.asyncio
async def test_captcha_json_error_is_not_saved_as_an_image() -> None:
    def handler(_: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={"code": 40050, "msg": "请求参数不正确", "level": 1},
        )

    api = CtYunApi("DEVICE", "https://example.test")
    await api.client.aclose()
    api.client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    try:
        with pytest.raises(ApiError, match="请求参数不正确") as captured:
            await api.fetch_bind_captcha()
    finally:
        await api.close()
    assert captured.value.code == 40050


@pytest.mark.asyncio
async def test_login_sms_uses_login_endpoint_and_refreshes_challenge() -> None:
    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        if request.url.path.endswith("sendLoginSmsCode"):
            return httpx.Response(200, json={"code": 0})
        if request.url.path.endswith("genChallengeData"):
            return httpx.Response(
                200,
                json={
                    "code": 0,
                    "data": {"challengeId": "NEW-CID", "challengeCode": "NEW-CCODE"},
                },
            )
        if request.url.path.endswith("/login"):
            return httpx.Response(
                200,
                json={
                    "code": 0,
                    "data": {
                        "userAccount": "18800000000",
                        "bondedDevice": True,
                        "needSmsValidate": False,
                        "secretKey": "SESSION-SECRET",
                        "userId": 101,
                        "tenantId": 202,
                    },
                },
            )
        raise AssertionError(f"unexpected request: {request.url}")

    api = CtYunApi("DEVICE", "https://example.test")
    await api.client.aclose()
    api.client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    api.login_info = LoginInfo(
        user_account="18800000000",
        bonded_device=True,
        need_sms_validate=True,
        user_id=None,
        tenant_id=None,
        secret_key=None,
    )
    try:
        await api.request_login_sms_code("18800000000", "WXYZ")
        result = await api.verify_login_sms_code(
            "18800000000", "DUMMY-PASSWORD", "123456"
        )
    finally:
        await api.close()

    assert [request.url.path for request in requests] == [
        "/api/auth/client/validateCode/sendLoginSmsCode",
        "/api/auth/client/genChallengeData",
        "/api/auth/client/login",
    ]
    assert requests[0].url.params["mobilePhone"] == "18800000000"
    assert requests[0].url.params["captchaCode"] == "WXYZ"
    login_form = parse_qs(requests[2].content.decode(), keep_blank_values=True)
    assert login_form["challengeId"] == ["NEW-CID"]
    assert login_form["captchaCode"] == [""]
    assert login_form["smsCode"] == ["123456"]
    assert result.usable is True


@pytest.mark.asyncio
async def test_login_respects_false_success_flag_without_code() -> None:
    def handler(_: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={"success": False, "message": "图形验证码错误"},
        )

    api = CtYunApi("DEVICE", "https://example.test")
    await api.client.aclose()
    api.client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    try:
        with pytest.raises(AuthenticationRequired, match="图形验证码错误"):
            await api.login(
                "18800000000",
                "DUMMY-PASSWORD",
                ChallengeData("CID", "CCODE"),
                "ABCD",
            )
    finally:
        await api.close()


@pytest.mark.asyncio
async def test_login_structure_diagnostic_does_not_include_values() -> None:
    def handler(_: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "code": 0,
                "data": {
                    "secretKey": "MUST-NOT-LEAK",
                    "bondedDevice": True,
                    "needSmsValidate": False,
                },
            },
        )

    api = CtYunApi("DEVICE", "https://example.test")
    await api.client.aclose()
    api.client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    try:
        with pytest.raises(ApiError) as captured:
            await api.login(
                "18800000000",
                "DUMMY-PASSWORD",
                ChallengeData("CID", "CCODE"),
                "ABCD",
            )
    finally:
        await api.close()
    message = str(captured.value)
    assert "MUST-NOT-LEAK" not in message
    assert "data.secretKey:str" in message


@pytest.mark.asyncio
async def test_desktop_list_and_connect_parse_reference_schema() -> None:
    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        if request.url.path.endswith("pageDesktop"):
            body = json.loads(request.content)
            assert body["sortType"] == "createTimeV1"
            return httpx.Response(
                200,
                json={
                    "code": 0,
                    "data": {
                        "desktopList": [
                            {
                                "desktopId": "D1",
                                "desktopName": "First",
                                "desktopCode": "CODE",
                                "useStatusText": "RUNNING",
                            }
                        ]
                    },
                },
            )
        return httpx.Response(
            200,
            json={
                "code": 0,
                "data": {
                    "desktopInfo": {
                        "desktopId": 1,
                        "host": "gateway.example",
                        "port": "443",
                        "clinkLvsOutHost": "lvs.example",
                        "caCert": "CA",
                        "clientCert": "CERT",
                        "clientKey": "KEY",
                        "token": "TOKEN",
                        "tenantMemberAccount": "TENANT",
                    }
                },
            },
        )

    api = CtYunApi("DEVICE", "https://example.test")
    await api.client.aclose()
    api.client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    api.login_info = LoginInfo(secret_key="S", user_id=1, tenant_id=2)
    try:
        desktops = await api.list_desktops()
        info = await api.connect_desktop(desktops[0])
    finally:
        await api.close()
    assert desktops == [Desktop("D1", "First", "CODE", "RUNNING", info)]
    assert info.clink_lvs_out_host == "lvs.example"
    assert all("ctg-signaturestr" in request.headers for request in requests)
