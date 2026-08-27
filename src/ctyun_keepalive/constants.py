from __future__ import annotations

API_BASE_URL = "https://desk.ctyun.cn:8810"
WEB_ORIGIN = "https://pc.ctyun.cn"

DEVICE_TYPE = "60"
CLIENT_VERSION = "103020001"
APP_VERSION = "3.2.0"
DEVICE_NAME = "Chrome浏览器"
DEVICE_MODEL = "Windows NT 10.0; Win64; x64"
DEVICE_INFO = "Win32"

GEN_CHALLENGE_PATH = "/api/auth/client/genChallengeData"
LOGIN_CAPTCHA_PATH = "/api/auth/client/captcha"
SMS_CAPTCHA_PATH = "/api/auth/client/validateCode/captcha"
LOGIN_PATH = "/api/auth/client/login"
LOGIN_SMS_CODE_PATH = "/api/auth/client/validateCode/sendLoginSmsCode"
DEVICE_SMS_CODE_PATH = "/api/cdserv/client/device/getSmsCode"
BIND_DEVICE_PATH = "/api/cdserv/client/device/binding"
DESKTOP_LIST_PATH = "/api/desktop/client/pageDesktop"
CONNECT_PATH = "/api/desktop/client/connect"

# Confirmed against the Windows 1.5.8 implementation.
REDQ_FRAME = bytes.fromhex(
    "5245445102000000020000001a0000000000000001000100000001000000120000000900000004080000"
)

DEFAULT_BACKOFF_SECONDS = (10, 30, 60, 120, 300, 600)
