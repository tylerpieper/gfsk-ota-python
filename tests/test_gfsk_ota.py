"""Unit tests for meshtastic.gfsk_ota and Node.startGfskOTA."""

import hashlib
import hmac
import io
import json
import struct
import zipfile

import pytest

from meshtastic.gfsk_ota import (
    GDFU_CAP_AUTH,
    GDFU_CAP_FAST_LINK,
    GDFU_CAP_TEST,
    GDFU_NACK_AUTH,
    GDFU_PROFILE_915,
    GDFU_PROFILE_CUSTOM,
    GDFU_RF_MODE_NARROW,
    GDFU_RF_MODE_WIDE,
    GDFU_STATUS_IDLE,
    build_start_payload,
    build_test_init_payload,
    parse_auth_key,
    parse_config,
    parse_discovery,
    parse_nrf52_dfu_zip,
    parse_status,
    parse_target_id,
    resolve_gfsk_channel,
    tag_exit,
    tag_start,
    tag_test,
)
from meshtastic.node import Node
from meshtastic.protobuf import admin_pb2, config_pb2


def test_hmac_tags_and_domain_separation():
    key = bytes(range(1, 17))
    target_id = 0xE665DE14
    nonce = bytes.fromhex("1122334455667788")
    sp = bytes([4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 16, 0, 0])
    fw_sha = bytes(0xA0 + i for i in range(32))

    ts = tag_start(key, target_id, nonce, sp, fw_sha)
    tt = tag_test(key, target_id, nonce, 10)
    te = tag_exit(key, target_id, nonce)

    assert len(ts) == 16
    assert len(tt) == 16
    assert len(te) == 16
    assert ts != tt
    assert tt != te
    assert ts != te

    # Exact domain-separated reference check
    expected_exit = hmac.new(
        key, b"GDFU-EXIT-v1" + struct.pack(">I", target_id) + nonce, hashlib.sha256
    ).digest()[:16]
    assert te == expected_exit

    full_start = build_start_payload(sp, fw_sha, ts)
    assert len(full_start) == 64
    assert full_start[:16] == sp
    assert full_start[16:48] == fw_sha
    assert full_start[48:64] == ts

    test_init = build_test_init_payload(10, tt)
    assert test_init == b"\x00\x0a" + tt


def test_parse_discovery_v1_and_legacy():
    # v1 18B/entry for 2 targets
    n1 = bytes.fromhex("0102030405060708")
    n2 = bytes.fromhex("a1b2c3d4e5f60708")
    recs = (
        struct.pack(">IBbH", 0xE665DE14, GDFU_PROFILE_CUSTOM, -52, 29)
        + struct.pack(">IBbH", 0x11223344, GDFU_PROFILE_915, -75, 12)
    )
    boards = bytes([10, 1])
    ext = (
        bytes([GDFU_CAP_FAST_LINK | GDFU_CAP_AUTH | GDFU_CAP_TEST])
        + n1
        + bytes([GDFU_CAP_FAST_LINK])
        + n2
    )
    raw_v1 = bytes([2]) + recs + boards + ext

    parsed = parse_discovery(raw_v1)
    assert len(parsed) == 2
    assert parsed[0].target_id == 0xE665DE14
    assert parsed[0].profile == GDFU_PROFILE_CUSTOM
    assert parsed[0].rssi == -52
    assert parsed[0].ttl_s == 29
    assert parsed[0].board_id == 10
    assert parsed[0].caps == 0x07
    assert parsed[0].nonce == n1
    assert parsed[1].board_id == 1
    assert parsed[1].nonce == n2

    # Legacy 9B/entry
    raw_legacy = bytes([1]) + struct.pack(">IBbH", 0xAABBCCDD, 3, -60, 20) + bytes([5])
    legacy = parse_discovery(raw_legacy)
    assert len(legacy) == 1
    assert legacy[0].target_id == 0xAABBCCDD
    assert legacy[0].board_id == 5
    assert legacy[0].nonce == b""


def test_parse_status_and_config():
    # Status with 4-byte TEST burst ACK extension
    ext = struct.pack(">bbH", -48, -50, 40)
    raw_st = struct.pack(">BIIB", GDFU_STATUS_IDLE, 1024, 1024, GDFU_NACK_AUTH) + struct.pack(
        ">bB", -45, len(ext)
    ) + ext
    st = parse_status(raw_st)
    assert st.state == GDFU_STATUS_IDLE
    assert st.accepted == 1024
    assert st.confirmed == 1024
    assert st.last_error == GDFU_NACK_AUTH
    assert st.ack_rssi == -45
    assert st.ack_ext == ext

    raw_cfg = struct.pack(">BIBIII", GDFU_PROFILE_CUSTOM, 902_250_000, 10, 250_000, 100_000, 467_000) + bytes(
        [GDFU_RF_MODE_WIDE]
    )
    cfg = parse_config(raw_cfg)
    assert cfg.profile == GDFU_PROFILE_CUSTOM
    assert cfg.freq_hz == 902_250_000
    assert cfg.tx_power == 10
    assert cfg.bitrate == 250_000
    assert cfg.rx_bw == 467_000
    assert cfg.rf_mode == GDFU_RF_MODE_WIDE


def test_parse_nrf52_dfu_zip(tmp_path):
    zip_path = tmp_path / "fw-ota.zip"
    dat_bytes = bytes(range(14))
    bin_bytes = b"\xAA\xBB\xCC\xDD" * 128

    manifest = {
        "manifest": {
            "application": {
                "bin_file": "firmware.bin",
                "dat_file": "firmware.dat",
            }
        }
    }
    with zipfile.ZipFile(zip_path, "w") as zf:
        zf.writestr("manifest.json", json.dumps(manifest))
        zf.writestr("firmware.dat", dat_bytes)
        zf.writestr("firmware.bin", bin_bytes)

    pkg = parse_nrf52_dfu_zip(str(zip_path))
    assert pkg.dat_bytes == dat_bytes
    assert pkg.bin_bytes == bin_bytes
    assert pkg.start_packet == struct.pack("<IIII", 4, 0, 0, len(bin_bytes))
    assert pkg.fw_sha256 == hashlib.sha256(bin_bytes).digest()


def test_resolve_gfsk_channel():
    us = config_pb2.Config.LoRaConfig.RegionCode.US
    eu868 = config_pb2.Config.LoRaConfig.RegionCode.EU_868

    # auto returns (0, 0) for firmware-side choice
    assert resolve_gfsk_channel(us, "auto") == (0, 0)
    assert resolve_gfsk_channel(us, "auto", bw_khz=500) == (0, 500)

    # US turbo slots resolve inside [902, 928] MHz with 500 kHz BW
    for preset in ("long_turbo", "medium_turbo", "short_turbo"):
        f_hz, bw = resolve_gfsk_channel(us, preset)
        assert 902_250_000 <= f_hz <= 927_750_000
        assert bw == 500

    # Manual MHz works and enforces band edges
    assert resolve_gfsk_channel(us, "915.0", bw_khz=500) == (915_000_000, 500)
    with pytest.raises(ValueError):
        resolve_gfsk_channel(us, "869.525", bw_khz=250)

    # EU_868 collapses turbo/current cleanly to 869.525 MHz / 250 kHz
    f_eu, bw_eu = resolve_gfsk_channel(eu868, "long_turbo", active_freq_hz=869_525_000)
    assert (f_eu, bw_eu) == (869_525_000, 250)

    # Helpers
    assert parse_auth_key("00112233445566778899aabbccddeeff") == bytes.fromhex(
        "00112233445566778899aabbccddeeff"
    )
    assert parse_target_id("!e665de14") == 0xE665DE14
    assert parse_target_id("0xE665DE14") == 0xE665DE14


def test_node_start_gfsk_ota_response_and_nak():
    class _FakeAck:
        receivedAck = False
        receivedNak = False

    class _FakeLocal:
        def _getAdminChannelIndex(self):
            return 0

    class _FakeIface:
        def __init__(self, reply_mode: str):
            self.reply_mode = reply_mode
            self._acknowledgment = _FakeAck()
            self.localNode = _FakeLocal()
            self.sent_packets = []

        def _getOrCreateByNum(self, _num):
            return {"adminSessionPassKey": b"testkey"}

        def sendData(self, p, destinationId, **kwargs):
            self.sent_packets.append((p, destinationId, kwargs))
            cb = kwargs["onResponse"]
            if self.reply_mode == "ok":
                resp = admin_pb2.AdminMessage()
                resp.ota_response.auth_key = b"\xAA" * 16
                resp.ota_response.target_id = 0xE665DE14
                resp.ota_response.freq_hz = 903_250_000
                resp.ota_response.bw_khz = 500
                cb({"decoded": {"admin": {"raw": resp}}})
            elif self.reply_mode == "nak":
                cb({"decoded": {"routing": {"errorReason": "NOT_AUTHORIZED"}}})

    iface_ok = _FakeIface("ok")
    node_ok = Node(iface_ok, 0xE665DE14)
    res = node_ok.startGfskOTA(freq_hz=903_250_000, bw_khz=500, ota_file_hash=b"\x11" * 32)
    assert iface_ok._acknowledgment.receivedAck is True
    assert res.auth_key == b"\xAA" * 16
    assert res.target_id == 0xE665DE14
    assert res.freq_hz == 903_250_000
    assert res.bw_khz == 500
    sent_admin, _, sent_kw = iface_ok.sent_packets[0]
    assert sent_admin.ota_request.reboot_ota_mode == admin_pb2.OTAMode.OTA_GFSK
    assert sent_admin.ota_request.ota_hash == b"\x11" * 32
    assert sent_kw["pkiEncrypted"] is True

    iface_nak = _FakeIface("nak")
    node_nak = Node(iface_nak, 0xE665DE14)
    with pytest.raises(RuntimeError, match="NOT_AUTHORIZED"):
        node_nak.startGfskOTA()
    assert iface_nak._acknowledgment.receivedNak is True
