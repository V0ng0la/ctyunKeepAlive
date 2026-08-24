from __future__ import annotations

import json
from pathlib import Path

import pytest

from ctyun_keepalive.constants import REDQ_FRAME
from ctyun_keepalive.models import Desktop, DesktopInfo, ProtocolError
from ctyun_keepalive.protocol import (
    SendInfo,
    ProtocolTrace,
    connection_message_json,
    desktop_auth_buffer,
    mgf1,
    websocket_uri,
)


def test_send_info_reference_frame_and_round_trip() -> None:
    frame = SendInfo(1, b"ABC").to_buffer()
    assert frame.hex() == "010003000000414243"
    assert SendInfo.from_buffer(frame) == [SendInfo(1, b"ABC")]


def test_send_info_supports_concatenated_frames() -> None:
    buffer = SendInfo(1, b"A").to_buffer() + SendInfo(9, b"BC").to_buffer()
    assert SendInfo.from_buffer(buffer) == [SendInfo(1, b"A"), SendInfo(9, b"BC")]


def test_send_info_rejects_truncated_data() -> None:
    with pytest.raises(ProtocolError):
        SendInfo.from_buffer(bytes.fromhex("0100040000004142"))


def test_desktop_auth_buffer_matches_windows_reference() -> None:
    info = DesktopInfo(
        desktop_id=123,
        token="TOKEN",
        tenant_member_account="TENANT",
    )
    actual = desktop_auth_buffer(info, "DEVICE")
    assert actual.hex() == (
        "7b0000000600000024000000030000002a000000070000002d000000"
        "0700000034000000544f4b454e003630004445564943450054454e414e5400"
    )


def test_connection_message_and_uri_match_reference_shape() -> None:
    info = DesktopInfo(
        desktop_id=123,
        host="gw.example",
        port="443",
        clink_lvs_out_host="lvs.example",
        ca_cert="CA",
        client_cert="CERT",
        client_key="KEY",
    )
    desktop = Desktop("DESKTOP-ID", desktop_info=info)
    value = json.loads(connection_message_json(info))
    assert value == {
        "type": 1,
        "ssl": 1,
        "host": "lvs.example",
        "port": "443",
        "ca": "CA",
        "cert": "CERT",
        "key": "KEY",
        "servername": "gw.example:443",
        "oqs": 0,
    }
    assert websocket_uri(desktop) == "wss://lvs.example/clinkProxy/DESKTOP-ID/MAIN"


def test_redq_reference_frame() -> None:
    assert len(REDQ_FRAME) == 42
    assert REDQ_FRAME.startswith(b"REDQ")


def test_mgf1_is_deterministic() -> None:
    assert mgf1(b"seed", 25).hex() == "09d8db2214e56d4dec8f9a3099b851a46886fe3f682e3c4f6a"


def test_protocol_trace_never_writes_raw_frame(tmp_path: Path) -> None:
    path = tmp_path / "trace.jsonl"
    trace = ProtocolTrace(path, enabled=True)
    trace.record("in", b"TOKEN-AND-CERT-SECRET", [SendInfo(1, b"PRIVATE")])
    content = path.read_text(encoding="utf-8")
    assert "TOKEN-AND-CERT-SECRET" not in content
    assert "PRIVATE" not in content
    value = json.loads(content)
    assert value["length"] == len(b"TOKEN-AND-CERT-SECRET")
