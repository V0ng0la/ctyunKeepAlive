from __future__ import annotations

import hashlib
import json
import os
import struct
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable

from .constants import DEVICE_TYPE, REDQ_FRAME
from .models import Desktop, DesktopInfo, ProtocolError
from .storage import ensure_private_dir

_SEND_HEADER = struct.Struct("<HI")
_DESKTOP_ID = struct.Struct("<I")
_OFFSET_LENGTH = struct.Struct("<II")


@dataclass(frozen=True, slots=True)
class SendInfo:
    msg_type: int
    data: bytes = b""

    def to_buffer(self) -> bytes:
        if not 0 <= self.msg_type <= 0xFFFF:
            raise ProtocolError("SendInfo.msg_type 超出 uint16 范围")
        return _SEND_HEADER.pack(self.msg_type, len(self.data)) + self.data

    @classmethod
    def from_buffer(cls, buffer: bytes) -> list["SendInfo"]:
        result: list[SendInfo] = []
        offset = 0
        while offset < len(buffer):
            if len(buffer) - offset < _SEND_HEADER.size:
                raise ProtocolError("SendInfo 帧头不完整")
            msg_type, size = _SEND_HEADER.unpack_from(buffer, offset)
            offset += _SEND_HEADER.size
            end = offset + size
            if end > len(buffer):
                raise ProtocolError("SendInfo 数据长度超出帧边界")
            result.append(cls(msg_type=msg_type, data=buffer[offset:end]))
            offset = end
        return result


def desktop_auth_buffer(info: DesktopInfo, device_code: str) -> bytes:
    """Build the confirmed token/device payload used by the Windows client."""
    try:
        desktop_id = int(info.desktop_id)
    except (TypeError, ValueError) as exc:
        raise ProtocolError("desktop_info.desktop_id 必须是整数") from exc

    values = (
        info.token.encode("utf-8") + b"\0",
        DEVICE_TYPE.encode("ascii") + b"\0",
        device_code.encode("utf-8") + b"\0",
        info.tenant_member_account.encode("utf-8") + b"\0",
    )
    data_offset = _DESKTOP_ID.size + len(values) * _OFFSET_LENGTH.size
    header = bytearray(_DESKTOP_ID.pack(desktop_id))
    payload = bytearray()
    for value in values:
        header.extend(_OFFSET_LENGTH.pack(len(value), data_offset + len(payload)))
        payload.extend(value)
    return bytes(header + payload)


def connection_message(info: DesktopInfo) -> dict[str, int | str]:
    clink_host = info.clink_lvs_out_host or info.host
    if not clink_host:
        raise ProtocolError("connect 响应缺少 clinkLvsOutHost/host")
    if not info.host:
        raise ProtocolError("connect 响应缺少网关 host")
    port = str(info.port or "443")
    return {
        "type": 1,
        "ssl": 1,
        "host": clink_host,
        "port": port,
        "ca": info.ca_cert,
        "cert": info.client_cert,
        "key": info.client_key,
        "servername": f"{info.host}:{port}",
        "oqs": 0,
    }


def connection_message_json(info: DesktopInfo) -> str:
    # Default separators intentionally match json.dumps used by the reference client.
    return json.dumps(connection_message(info), ensure_ascii=False)


def websocket_uri(desktop: Desktop) -> str:
    if not desktop.desktop_info:
        raise ProtocolError("桌面缺少 connect 信息")
    host = desktop.desktop_info.clink_lvs_out_host or desktop.desktop_info.host
    if not host:
        raise ProtocolError("桌面缺少 WebSocket 网关地址")
    return f"wss://{host}/clinkProxy/{desktop.desktop_id}/MAIN"


def mgf1(seed: bytes, length: int, hash_name: str = "sha1") -> bytes:
    if length < 0:
        raise ValueError("length must be non-negative")
    output = bytearray()
    counter = 0
    while len(output) < length:
        digest = hashlib.new(hash_name, seed + counter.to_bytes(4, "big")).digest()
        output.extend(digest)
        counter += 1
    return bytes(output[:length])


def rsa_oaep_encrypt(
    message: bytes,
    modulus: int,
    exponent: int,
    *,
    label: bytes = b"",
    hash_name: str = "sha1",
    seed: bytes | None = None,
) -> bytes:
    """Pure-Python RSA-OAEP primitive for protocol differential testing.

    The production processor doesn't guess when this primitive must be invoked. A
    response handler is enabled only after real server fixtures identify the message
    type and public key expected by the private protocol.
    """
    key_size = (modulus.bit_length() + 7) // 8
    digest_size = hashlib.new(hash_name).digest_size
    if len(message) > key_size - 2 * digest_size - 2:
        raise ProtocolError("RSA-OAEP 消息过长")
    label_hash = hashlib.new(hash_name, label).digest()
    data_block = label_hash + b"\0" * (
        key_size - len(message) - 2 * digest_size - 2
    ) + b"\x01" + message
    actual_seed = seed if seed is not None else os.urandom(digest_size)
    if len(actual_seed) != digest_size:
        raise ProtocolError("RSA-OAEP seed 长度不正确")
    db_mask = mgf1(actual_seed, key_size - digest_size - 1, hash_name)
    masked_db = bytes(left ^ right for left, right in zip(data_block, db_mask))
    seed_mask = mgf1(masked_db, digest_size, hash_name)
    masked_seed = bytes(left ^ right for left, right in zip(actual_seed, seed_mask))
    encoded = b"\0" + masked_seed + masked_db
    encrypted = pow(int.from_bytes(encoded, "big"), exponent, modulus)
    return encrypted.to_bytes(key_size, "big")


class ProtocolTrace:
    def __init__(self, path: Path, enabled: bool = False) -> None:
        self.path = path
        self.enabled = enabled

    def record(self, direction: str, frame: bytes, infos: Iterable[SendInfo] = ()) -> None:
        if not self.enabled:
            return
        ensure_private_dir(self.path.parent)
        entry = {
            "time": datetime.now(timezone.utc).isoformat(),
            "direction": direction,
            "length": len(frame),
            "sha256": hashlib.sha256(frame).hexdigest(),
            "magic": frame[:4].hex(),
            "send_info": [
                {
                    "type": info.msg_type,
                    "length": len(info.data),
                    "sha256": hashlib.sha256(info.data).hexdigest(),
                }
                for info in infos
            ],
        }
        fd = os.open(self.path, os.O_APPEND | os.O_CREAT | os.O_WRONLY, 0o600)
        try:
            os.write(fd, (json.dumps(entry, ensure_ascii=False) + "\n").encode("utf-8"))
        finally:
            os.close(fd)
        if os.name == "posix":
            self.path.chmod(0o600)


class ProtocolProcessor:
    """Conservative parser for the private server protocol.

    Unknown frames are deliberately treated as opaque. This keeps the connection
    alive without inventing message replies that could corrupt or misuse a session.
    """

    def __init__(self, trace: ProtocolTrace) -> None:
        self.trace = trace

    def receive(self, frame: bytes | str) -> list[SendInfo]:
        if isinstance(frame, str):
            try:
                raw = bytes.fromhex(frame)
            except ValueError:
                raw = frame.encode("utf-8")
        else:
            raw = bytes(frame)
        infos: list[SendInfo] = []
        try:
            infos = SendInfo.from_buffer(raw)
        except ProtocolError:
            # REDP/encrypted envelopes require real fixtures before decoding.
            infos = []
        self.trace.record("in", raw, infos)
        return infos


def protocol_fixture_summary(info: DesktopInfo, device_code: str) -> dict[str, str]:
    """Return non-secret hashes useful when comparing implementations."""
    auth = desktop_auth_buffer(info, device_code)
    return {
        "redq_sha256": hashlib.sha256(REDQ_FRAME).hexdigest(),
        "auth_length": str(len(auth)),
        "auth_sha256": hashlib.sha256(auth).hexdigest(),
        "connection_fields": ",".join(asdict(info).keys()),
    }
