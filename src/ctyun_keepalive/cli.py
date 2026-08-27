from __future__ import annotations

import argparse
import asyncio
import json
import logging
import os
import signal
import sys
from pathlib import Path

from .api import CtYunApi
from .config import AppConfig, Credentials, Paths
from .models import AuthenticationRequired, ConfigError, KeepAliveError
from .security import configure_logging, redact_mapping
from .storage import StateStore, ensure_private_dir
from .worker import KeepAliveService

LOGGER = logging.getLogger(__name__)


def _parser() -> argparse.ArgumentParser:
    defaults = Paths.defaults()
    parser = argparse.ArgumentParser(
        prog="ctyun-keepalive",
        description="天翼云电脑 Linux 无界面保活客户端（仅限本人账号）",
    )
    parser.add_argument("--config", type=Path, default=defaults.config)
    parser.add_argument("--credentials", type=Path, default=defaults.credentials)
    parser.add_argument("--state-dir", type=Path, default=defaults.state_dir)
    parser.add_argument("--run-dir", type=Path, default=defaults.run_dir)
    parser.add_argument("--verbose", action="store_true")
    subparsers = parser.add_subparsers(dest="command", required=True)
    subparsers.add_parser("auth", help="交互式图片验证码、二次验证和设备绑定")
    subparsers.add_parser("run", help="运行保活守护进程")
    subparsers.add_parser("status", help="显示脱敏运行状态")
    probe = subparsers.add_parser("probe", help="执行一次连接诊断")
    probe.add_argument("--seconds", type=int, default=5)
    return parser


def _paths(args: argparse.Namespace) -> Paths:
    return Paths(
        config=args.config,
        credentials=args.credentials,
        state_dir=args.state_dir,
        run_dir=args.run_dir,
    )


def _write_private_bytes(path: Path, data: bytes) -> None:
    ensure_private_dir(path.parent)
    fd = os.open(path, os.O_CREAT | os.O_TRUNC | os.O_WRONLY, 0o600)
    try:
        os.write(fd, data)
    finally:
        os.close(fd)
    if os.name == "posix":
        path.chmod(0o600)


async def _authenticate(config: AppConfig, credentials: Credentials, store: StateStore) -> None:
    device_code = store.load_or_create_device_code()
    async with CtYunApi(
        device_code, config.api_base_url, config.request_timeout_seconds
    ) as api:
        async def login_with_captcha(stage: str = "登录"):
            login_result = None
            for attempt in range(1, 4):
                challenge = await api.gen_challenge()
                image = await api.fetch_login_captcha(credentials.phone)
                captcha_path = store.state_dir / "captcha-login.png"
                _write_private_bytes(captcha_path, image)
                print(f"{stage}验证码已保存到：{captcha_path}")
                captcha_code = input(
                    f"请输入图片验证码（第 {attempt}/3 次）："
                ).strip()
                if not captcha_code:
                    continue
                try:
                    login_result = await api.login(
                        credentials.phone,
                        credentials.password,
                        challenge,
                        captcha_code,
                    )
                    break
                except AuthenticationRequired as exc:
                    print(f"登录未通过：{exc}", file=sys.stderr)
            if login_result is None:
                raise AuthenticationRequired("三次图片验证码登录均未通过")
            return login_result

        login_info = await login_with_captcha()

        async def prompt_sms_captcha(*, for_device_binding: bool) -> str:
            if for_device_binding:
                sms_image = await api.fetch_bind_captcha()
                label = "设备绑定短信发送"
            else:
                sms_image = await api.fetch_login_sms_captcha(credentials.phone)
                label = "登录短信验证"
            sms_captcha_path = store.state_dir / "captcha-sms.png"
            _write_private_bytes(sms_captcha_path, sms_image)
            print(f"{label}图片验证码已保存到：{sms_captcha_path}")
            sms_captcha = input(f"请输入{label}图片验证码：").strip()
            if not sms_captcha:
                raise AuthenticationRequired("未输入短信发送图片验证码")
            return sms_captcha

        if not login_info.bonded_device:
            sms_captcha = await prompt_sms_captcha(for_device_binding=True)
            await api.request_device_sms_code(credentials.phone, sms_captcha)
            verification_code = input("请输入手机收到的短信验证码：").strip()
            if not verification_code:
                raise AuthenticationRequired("未输入短信验证码")
            await api.bind_device(verification_code)
            print("设备绑定成功，需要使用新的图片验证码完成登录。")
            login_info = await login_with_captcha("二次登录")

        if login_info.need_sms_validate:
            if login_info.needs_email_validate:
                raise AuthenticationRequired(
                    "账号要求邮箱二次验证（twoFaValidateType=4），当前版本尚未支持；"
                    "请先在天翼云电脑官方客户端完成认证"
                )
            sms_captcha = await prompt_sms_captcha(for_device_binding=False)
            await api.request_login_sms_code(credentials.phone, sms_captcha)
            verification_code = input("请输入手机收到的登录短信验证码：").strip()
            if not verification_code:
                raise AuthenticationRequired("未输入登录短信验证码")
            login_info = await api.verify_login_sms_code(
                credentials.phone,
                credentials.password,
                verification_code,
            )

        if not login_info.usable:
            raise AuthenticationRequired("验证后仍未获得完整登录会话，请重新运行 auth")

        store.save_session(api.export_session())
        print("认证成功，会话已经安全保存。请重启 ctyun-keepalive 服务。")


def _install_signal_handlers(service: KeepAliveService) -> None:
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGTERM, signal.SIGINT):
        try:
            loop.add_signal_handler(sig, service.stop)
        except (NotImplementedError, RuntimeError):
            signal.signal(sig, lambda *_: service.stop())


async def _run_service(config: AppConfig, store: StateStore) -> None:
    service = KeepAliveService(config, store, store.load_or_create_device_code())
    _install_signal_handlers(service)
    await service.run()


async def _probe(config: AppConfig, store: StateStore, seconds: int) -> None:
    if not 1 <= seconds <= 60:
        raise ConfigError("probe --seconds 必须在 1 到 60 之间")
    service = KeepAliveService(config, store, store.load_or_create_device_code())
    result = await service.probe(timeout_seconds=seconds)
    print(json.dumps(redact_mapping(result), ensure_ascii=False, indent=2))


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    paths = _paths(args)
    try:
        if args.command == "status":
            configure_logging(verbose=args.verbose)
            status = StateStore(paths.state_dir, paths.run_dir).read_status()
            if status is None:
                print("尚无运行状态。")
                return 3
            print(json.dumps(redact_mapping(status), ensure_ascii=False, indent=2))
            return 0

        config = AppConfig.load(paths.config)
        credentials = Credentials.load(paths.credentials)
        configure_logging(
            verbose=args.verbose,
            secrets=(credentials.phone, credentials.password),
        )
        store = StateStore(paths.state_dir, paths.run_dir)
        store.initialize()
        if args.command == "auth":
            asyncio.run(_authenticate(config, credentials, store))
        elif args.command == "run":
            asyncio.run(_run_service(config, store))
        elif args.command == "probe":
            asyncio.run(_probe(config, store, args.seconds))
        return 0
    except KeyboardInterrupt:
        return 130
    except (ConfigError, KeepAliveError, EOFError) as exc:
        LOGGER.error("%s", exc)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
