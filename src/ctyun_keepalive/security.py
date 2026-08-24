from __future__ import annotations

import logging
import re
from collections.abc import Iterable
from typing import Any

_SENSITIVE_KEY = re.compile(
    r"(password|passwd|pwd|secret|token|cookie|authorization|signature|client[_-]?key|cert)",
    re.IGNORECASE,
)
_PHONE = re.compile(r"(?<!\d)(1\d{2})\d{4}(\d{4})(?!\d)")
_KEY_VALUE = re.compile(
    r"(?i)(password|passwd|pwd|secret|token|cookie|authorization|signature|clientkey|client_key)"
    r"\s*([=:])\s*([^\s,;]+)"
)


def mask_phone(value: str) -> str:
    return _PHONE.sub(r"\1****\2", value)


def sanitize_text(value: Any, secrets: Iterable[str] = ()) -> str:
    text = str(value)
    for secret in secrets:
        if secret:
            text = text.replace(secret, "<redacted>")
    text = mask_phone(text)
    return _KEY_VALUE.sub(lambda match: f"{match.group(1)}{match.group(2)}<redacted>", text)


def redact_mapping(value: Any) -> Any:
    if isinstance(value, dict):
        return {
            str(key): "<redacted>" if _SENSITIVE_KEY.search(str(key)) else redact_mapping(item)
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [redact_mapping(item) for item in value]
    if isinstance(value, tuple):
        return tuple(redact_mapping(item) for item in value)
    if isinstance(value, str):
        return mask_phone(value)
    return value


class RedactingFilter(logging.Filter):
    def __init__(self, secrets: Iterable[str] = ()) -> None:
        super().__init__()
        self.secrets = tuple(secret for secret in secrets if secret)

    def filter(self, record: logging.LogRecord) -> bool:
        record.msg = sanitize_text(record.getMessage(), self.secrets)
        record.args = ()
        return True


def configure_logging(*, verbose: bool = False, secrets: Iterable[str] = ()) -> None:
    handler = logging.StreamHandler()
    handler.addFilter(RedactingFilter(secrets))
    handler.setFormatter(
        logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s")
    )
    root = logging.getLogger()
    root.handlers.clear()
    root.addHandler(handler)
    root.setLevel(logging.DEBUG if verbose else logging.INFO)
