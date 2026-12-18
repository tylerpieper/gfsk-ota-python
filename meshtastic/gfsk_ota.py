"""Authenticated GFSK OTA DFU client for nRF52840 Meshtastic nodes."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import math
import struct
import time
import zipfile
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Tuple

try:
    from bleak import BleakClient, BleakScanner
except ImportError:  # pragma: no cover - optional only if bleak not installed
    BleakClient = None  # type: ignore[assignment]
    BleakScanner = None  # type: ignore[assignment]

from meshtastic.protobuf import config_pb2

# Proxy BLE GATT UUIDs (shared with gdfu-proxy and nRF52_Bootloader Companion)
GDFU_SERVICE_UUID = "7e4c2a10-8b31-4f9d-a600-000000000000"
GDFU_CHAR_VERSION_UUID = "7e4c2a10-8b31-4f9d-a600-000000000001"
GDFU_CHAR_RELEASE_UUID = "7e4c2a10-8b31-4f9d-a600-000000000002"
GDFU_CHAR_CONFIG_UUID = "7e4c2a10-8b31-4f9d-a600-000000000010"
GDFU_CHAR_TX_POWER_UUID = "7e4c2a10-8b31-4f9d-a600-000000000011"
GDFU_CHAR_DISCOVERY_UUID = "7e4c2a10-8b31-4f9d-a600-000000000020"
GDFU_CHAR_COMMAND_UUID = "7e4c2a10-8b31-4f9d-a600-000000000030"
GDFU_CHAR_DATA_UUID = "7e4c2a10-8b31-4f9d-a600-000000000031"
GDFU_CHAR_STATUS_UUID = "7e4c2a10-8b31-4f9d-a600-000000000032"

# Protocol & capability constants
GDFU_MAX_PAYLOAD = 192
GDFU_CAP_FAST_LINK = 0x01
GDFU_CAP_AUTH = 0x02
GDFU_CAP_TEST = 0x04

GDFU_RF_MODE_NARROW = 0  # 250 kHz channel (80 kbps)
GDFU_RF_MODE_WIDE = 1    # 500 kHz channel (250 kbps)

GDFU_PROFILE_433 = 1
GDFU_PROFILE_868 = 2
GDFU_PROFILE_915 = 3
GDFU_PROFILE_CUSTOM = 0xFF

GDFU_STATUS_IDLE = 1
GDFU_STATUS_BUSY = 2
GDFU_STATUS_STREAMING = 3
GDFU_STATUS_ERROR = 4

GDFU_CMD_SELECT_TARGET = 1
GDFU_CMD_START_DFU = 2
GDFU_CMD_ABORT = 3
GDFU_CMD_RESET_RADIO = 4
GDFU_CMD_FINISH_DFU = 5
GDFU_CMD_TEST_DFU = 6
GDFU_CMD_EXIT_DFU = 7

GDFU_NACK_AUTH = 16

_TURBO_PRESET_NAMES = {
    "long_turbo": "LongTurbo",
    "longturbo": "LongTurbo",
    "medium_turbo": "MediumTurbo",
    "mediumturbo": "MediumTurbo",
    "short_turbo": "ShortTurbo",
    "shortturbo": "ShortTurbo",
}

# Region table matching firmware/src/mesh/RadioInterface.cpp regions[]
# Tuple: (freq_start_mhz, freq_end_mhz, power_limit_dbm, spacing_mhz, padding_mhz, supports_turbo, wide_lora)
_REGION_DEFS: Dict[str, Tuple[float, float, int, float, float, bool, bool]] = {
    "US": (902.0, 928.0, 30, 0.0, 0.0, True, False),
    "EU_433": (433.0, 434.0, 10, 0.0, 0.0, True, False),
    "EU_868": (869.4, 869.65, 27, 0.0, 0.0, False, False),
    "EU_866": (865.6, 867.6, 27, 0.4, 0.0375, False, False),
    "EU_N_868": (869.4, 869.65, 27, 0.0, 0.0104, False, False),
    "CN": (470.0, 510.0, 19, 0.0, 0.0, True, False),
    "JP": (920.5, 923.5, 13, 0.0, 0.0, True, False),
    "ANZ": (915.0, 928.0, 30, 0.0, 0.0, True, False),
    "ANZ_433": (433.05, 434.79, 14, 0.0, 0.0, True, False),
    "RU": (868.7, 869.2, 20, 0.0, 0.0, True, False),
    "KR": (920.0, 923.0, 23, 0.0, 0.0, True, False),
    "TW": (920.0, 925.0, 27, 0.0, 0.0, True, False),
    "IN": (865.0, 867.0, 30, 0.0, 0.0, True, False),
    "NZ_865": (864.0, 868.0, 36, 0.0, 0.0, True, False),
    "TH": (920.0, 925.0, 27, 0.0, 0.0, True, False),
    "UA_433": (433.0, 434.7, 10, 0.0, 0.0, True, False),
    "UA_868": (868.0, 868.6, 14, 0.0, 0.0, True, False),
    "MY_433": (433.0, 435.0, 20, 0.0, 0.0, True, False),
    "MY_919": (919.0, 924.0, 27, 0.0, 0.0, True, False),
    "SG_923": (917.0, 925.0, 20, 0.0, 0.0, True, False),
    "PH_433": (433.0, 434.7, 10, 0.0, 0.0, True, False),
    "PH_868": (868.0, 869.4, 14, 0.0, 0.0, True, False),
    "PH_915": (915.0, 918.0, 24, 0.0, 0.0, True, False),
    "KZ_433": (433.075, 434.775, 10, 0.0, 0.0, True, False),
    "KZ_863": (863.0, 868.0, 30, 0.0, 0.0, True, False),
    "NP_865": (865.0, 868.0, 30, 0.0, 0.0, True, False),
    "BR_902": (902.0, 907.5, 30, 0.0, 0.0, True, False),
    "LORA_24": (2400.0, 2483.5, 10, 0.0, 0.0, False, True),
}


class GfskOtaError(RuntimeError):
    """Base error for GFSK OTA operations."""


class GfskAuthError(GfskOtaError):
    """Raised when the target bootloader rejects authentication (NACK 16)."""


@dataclass
class Nrf52DfuPackage:
    """Extracted nRF52 DFU ZIP contents."""

    dat_bytes: bytes
    bin_bytes: bytes
    start_packet: bytes
    fw_sha256: bytes

    @property
    def image_size(self) -> int:
        return len(self.bin_bytes)


@dataclass
class DiscoveredTarget:
    """Target beacon entry exposed via the proxy DISCOVERY characteristic."""

    target_id: int
    profile: int
    rssi: int
    ttl_s: int
    board_id: int
    caps: int = 0
    nonce: bytes = b""


@dataclass
class ProxyStatus:
    """Parsed proxy STATUS notification/read."""

    state: int
    accepted: int
    confirmed: int
    last_error: int
    ack_rssi: int
    ack_ext: bytes = b""


@dataclass
class ProxyConfig:
    """Parsed proxy RADIO_CONFIG value."""

    profile: int
    freq_hz: int
    tx_power: int
    bitrate: int
    deviation: int
    rx_bw: int
    rf_mode: int


@dataclass
class LinkTestResult:
    """Metrics gathered from an authenticated GDFU_PKT_TEST exchange."""

    target_id: int
    auth_ok: bool
    target_init_rssi: int
    applied_tx_dbm: int
    target_last_rssi: int
    target_avg_rssi: int
    proxy_ack_rssi: int
    frames_sent: int
    frames_received: int
    elapsed_s: float
    throughput_kbps: float
    est_flash_s: Optional[float] = None

    @property
    def delivery_pct(self) -> float:
        if self.frames_sent <= 0:
            return 0.0
        return min(100.0, (self.frames_received * 100.0) / float(self.frames_sent))


def _djb2_hash(text: str) -> int:
    h = 5381
    for b in text.encode("utf-8"):
        h = (((h << 5) + h) + b) & 0xFFFFFFFF
    return h


def region_name_from_code(region_code: Any) -> str:
    """Convert protobuf RegionCode enum or string to canonical name."""
    if isinstance(region_code, str):
        return region_code.strip().upper()
    if isinstance(region_code, int):
        try:
            return config_pb2.Config.LoRaConfig.RegionCode.Name(region_code)
        except ValueError as exc:
            raise ValueError(f"Unknown region code: {region_code}") from exc
    raise ValueError(f"Invalid region_code type: {type(region_code)!r}")


def _freq_fits_band(freq_hz: int, bw_khz: int, start_hz: int, end_hz: int) -> bool:
    half_hz = bw_khz * 500
    if freq_hz + 1000 < start_hz + half_hz:
        return False
    if freq_hz + half_hz > end_hz + 1000:
        return False
    return True


def resolve_gfsk_channel(
    region_code: Any = None,
    channel: Optional[str] = None,
    bw_khz: Optional[int] = None,
    active_freq_hz: Optional[int] = None,
) -> Tuple[int, int]:
    """Resolve CLI --gfsk-channel/--gfsk-bw/--gfsk-freq into (freq_hz, bw_khz).

    freq_hz == 0 means let the target firmware choose its default quiet slot.
    """
    if bw_khz is not None and bw_khz not in (0, 250, 500):
        raise ValueError(f"Unsupported GFSK bandwidth {bw_khz} kHz (must be 250 or 500)")

    chan_norm = channel.strip().lower() if channel else "auto"
    if chan_norm in ("auto", ""):
        return 0, int(bw_khz or 0)

    if region_code is None:
        # Standalone numeric MHz works without a region when explicitly given
        try:
            mhz = float(chan_norm)
        except ValueError as exc:
            raise ValueError(
                f"Region code is required to resolve named channel '{channel}'"
            ) from exc
        freq_hz = int(round(mhz * 1_000_000.0))
        if not (150_000_000 <= freq_hz <= 960_000_000):
            raise ValueError(f"Frequency {mhz} MHz out of sub-GHz SX1262 range")
        return freq_hz, int(bw_khz or 250)

    rname = region_name_from_code(region_code)
    if rname in ("UNSET", "LORA_24") or rname not in _REGION_DEFS:
        raise ValueError(f"Region '{rname}' does not support sub-GHz GFSK OTA")

    freq_start, freq_end, _power, spacing, padding, supports_turbo, wide_lora = _REGION_DEFS[rname]
    if wide_lora:
        raise ValueError(f"Region '{rname}' is not sub-GHz")

    start_hz = int(round(freq_start * 1_000_000.0))
    end_hz = int(round(freq_end * 1_000_000.0))

    if chan_norm == "current":
        if not active_freq_hz:
            raise ValueError("Active LoRa frequency is required for '--gfsk-channel current'")
        chosen_bw = int(bw_khz or (500 if _freq_fits_band(active_freq_hz, 500, start_hz, end_hz) else 250))
        if chosen_bw == 500 and not _freq_fits_band(active_freq_hz, 500, start_hz, end_hz):
            chosen_bw = 250
        if not _freq_fits_band(active_freq_hz, chosen_bw, start_hz, end_hz):
            raise ValueError(f"Active frequency {active_freq_hz} Hz does not fit region '{rname}'")
        return int(active_freq_hz), chosen_bw

    if chan_norm in _TURBO_PRESET_NAMES:
        preset_str = _TURBO_PRESET_NAMES[chan_norm]
        bw_mhz = 0.5
        slot_width_mhz = spacing + (padding * 2.0) + bw_mhz
        num_channels = int(math.floor((freq_end - freq_start) / slot_width_mhz)) if slot_width_mhz > 0 else 0
        if supports_turbo and num_channels >= 1:
            slot = (_djb2_hash(preset_str) % num_channels) + 1
            cand_mhz = freq_start + (bw_mhz * 0.5) + padding + ((slot - 1) * slot_width_mhz)
            cand_hz = int(round(cand_mhz * 1_000_000.0))
            chosen_bw = int(bw_khz or 500)
            if _freq_fits_band(cand_hz, chosen_bw, start_hz, end_hz):
                return cand_hz, chosen_bw

        # Single-slot narrow regions (such as EU_868 869.4-869.65) collapse cleanly to Current/250 kHz
        fallback_hz = int(active_freq_hz) if active_freq_hz else int((start_hz + end_hz) // 2)
        chosen_bw = int(bw_khz or 250)
        if chosen_bw == 500 and not _freq_fits_band(fallback_hz, 500, start_hz, end_hz):
            chosen_bw = 250
        if not _freq_fits_band(fallback_hz, chosen_bw, start_hz, end_hz):
            raise ValueError(f"Channel '{channel}' does not fit in region '{rname}'")
        return fallback_hz, chosen_bw

    # Otherwise parse numeric MHz
    try:
        mhz = float(chan_norm)
    except ValueError as exc:
        raise ValueError(
            f"Unknown GFSK channel '{channel}'. Use auto, current, long_turbo, medium_turbo, short_turbo, or MHz."
        ) from exc

    freq_hz = int(round(mhz * 1_000_000.0))
    chosen_bw = int(bw_khz or 250)
    if not _freq_fits_band(freq_hz, chosen_bw, start_hz, end_hz):
        raise ValueError(
            f"Frequency {mhz:.3f} MHz ({chosen_bw} kHz BW) is outside region '{rname}' "
            f"[{freq_start}, {freq_end}] MHz"
        )
    return freq_hz, chosen_bw


def _hmac16(auth_key: bytes, msg: bytes) -> bytes:
    if len(auth_key) != 16:
        raise ValueError(f"auth_key must be 16 bytes, got {len(auth_key)}")
    return hmac.new(auth_key, msg, hashlib.sha256).digest()[:16]


def tag_start(
    auth_key: bytes,
    target_id: int,
    nonce: bytes,
    start_16: bytes,
    fw_sha256: bytes,
) -> bytes:
    """Compute 16-byte GDFU-START-v1 HMAC tag."""
    if len(nonce) != 8:
        raise ValueError(f"nonce must be 8 bytes, got {len(nonce)}")
    if len(start_16) != 16:
        raise ValueError(f"start_16 must be 16 bytes, got {len(start_16)}")
    if len(fw_sha256) != 32:
        raise ValueError(f"fw_sha256 must be 32 bytes, got {len(fw_sha256)}")
    msg = b"GDFU-START-v1" + struct.pack(">I", target_id) + nonce + start_16 + fw_sha256
    return _hmac16(auth_key, msg)


def tag_test(auth_key: bytes, target_id: int, nonce: bytes, tx_dbm: int) -> bytes:
    """Compute 16-byte GDFU-TEST-v1 HMAC tag."""
    if len(nonce) != 8:
        raise ValueError(f"nonce must be 8 bytes, got {len(nonce)}")
    msg = b"GDFU-TEST-v1" + struct.pack(">I", target_id) + nonce + struct.pack(">B", tx_dbm & 0xFF)
    return _hmac16(auth_key, msg)


def tag_exit(auth_key: bytes, target_id: int, nonce: bytes) -> bytes:
    """Compute 16-byte GDFU-EXIT-v1 HMAC tag."""
    if len(nonce) != 8:
        raise ValueError(f"nonce must be 8 bytes, got {len(nonce)}")
    msg = b"GDFU-EXIT-v1" + struct.pack(">I", target_id) + nonce
    return _hmac16(auth_key, msg)


def build_start_payload(start_16: bytes, fw_sha256: bytes, hmac_tag: bytes) -> bytes:
    """Pack 64-byte authenticated GDFU_PKT_START payload."""
    if len(start_16) != 16 or len(fw_sha256) != 32 or len(hmac_tag) != 16:
        raise ValueError("Invalid START payload component sizes")
    return start_16 + fw_sha256 + hmac_tag


def build_test_init_payload(tx_dbm: int, hmac_tag: bytes) -> bytes:
    """Pack 18-byte GDFU_PKT_TEST init payload."""
    if len(hmac_tag) != 16:
        raise ValueError("Invalid TEST HMAC tag size")
    return struct.pack(">BB", 0x00, tx_dbm & 0xFF) + hmac_tag


def parse_nrf52_dfu_zip(zip_path: str) -> Nrf52DfuPackage:
    """Load an nRF52 DFU .zip archive and compute START metadata + SHA-256."""
    with zipfile.ZipFile(zip_path, "r") as zf:
        manifest_raw = zf.read("manifest.json")
        manifest = json.loads(manifest_raw.decode("utf-8"))
        app = manifest.get("manifest", {}).get("application")
        if not app or "dat_file" not in app or "bin_file" not in app:
            raise ValueError(f"'{zip_path}' does not contain a valid application DFU manifest")
        dat_bytes = zf.read(app["dat_file"])
        bin_bytes = zf.read(app["bin_file"])

    if not dat_bytes or len(dat_bytes) > GDFU_MAX_PAYLOAD:
        raise ValueError(f"Unexpected .dat init packet length: {len(dat_bytes)}")
    if not bin_bytes:
        raise ValueError("Application .bin is empty")

    # dfu_start_packet_t: uint32 dfu_update_mode (4=app), sd_size(0), bl_size(0), app_size
    start_packet = struct.pack("<IIII", 4, 0, 0, len(bin_bytes))
    fw_sha256 = hashlib.sha256(bin_bytes).digest()
    return Nrf52DfuPackage(
        dat_bytes=dat_bytes,
        bin_bytes=bin_bytes,
        start_packet=start_packet,
        fw_sha256=fw_sha256,
    )


def parse_discovery(data: bytes) -> List[DiscoveredTarget]:
    """Parse proxy DISCOVERY characteristic (supports legacy 9B and v1 18B formats)."""
    if not data:
        return []
    count = data[0]
    if count == 0:
        return []

    v1_expected = 1 + count * 18
    legacy_expected = 1 + count * 9
    base_only = 1 + count * 8

    has_boards = len(data) >= legacy_expected
    has_ext = len(data) >= v1_expected
    if len(data) < base_only:
        count = max(0, (len(data) - 1) // 8)
        has_boards = False
        has_ext = False

    targets: List[DiscoveredTarget] = []
    boards_off = 1 + count * 8
    ext_off = 1 + count * 9
    for i in range(count):
        off = 1 + i * 8
        target_id, profile, raw_rssi, ttl_s = struct.unpack(">IBbH", data[off : off + 8])
        board_id = data[boards_off + i] if has_boards else 0
        caps = 0
        nonce = b""
        if has_ext:
            eoff = ext_off + i * 9
            caps = data[eoff]
            nonce = bytes(data[eoff + 1 : eoff + 9])
        targets.append(
            DiscoveredTarget(
                target_id=target_id,
                profile=profile,
                rssi=raw_rssi,
                ttl_s=ttl_s,
                board_id=board_id,
                caps=caps,
                nonce=nonce,
            )
        )
    return targets


def parse_status(data: bytes) -> ProxyStatus:
    """Parse proxy STATUS characteristic (10B, 11B, or extended ACK trailer)."""
    if len(data) < 10:
        raise ValueError(f"STATUS payload too short ({len(data)} bytes)")
    state, accepted, confirmed, last_error = struct.unpack(">BIIB", data[:10])
    ack_rssi = struct.unpack(">b", data[10:11])[0] if len(data) >= 11 else 0
    ack_ext = b""
    if len(data) >= 12:
        ext_len = data[11]
        if ext_len > 0 and len(data) >= 12 + ext_len:
            ack_ext = bytes(data[12 : 12 + ext_len])
    return ProxyStatus(
        state=state,
        accepted=accepted,
        confirmed=confirmed,
        last_error=last_error,
        ack_rssi=ack_rssi,
        ack_ext=ack_ext,
    )


def parse_config(data: bytes) -> ProxyConfig:
    """Parse proxy RADIO_CONFIG characteristic (18B or 19B)."""
    if len(data) < 18:
        raise ValueError(f"RADIO_CONFIG payload too short ({len(data)} bytes)")
    profile, freq_hz, tx_power, bitrate, deviation, rx_bw = struct.unpack(">BIBIII", data[:18])
    rf_mode = data[18] if len(data) >= 19 else (GDFU_RF_MODE_WIDE if bitrate > 150_000 else GDFU_RF_MODE_NARROW)
    return ProxyConfig(
        profile=profile,
        freq_hz=freq_hz,
        tx_power=tx_power,
        bitrate=bitrate,
        deviation=deviation,
        rx_bw=rx_bw,
        rf_mode=rf_mode,
    )


def _profile_for_freq(freq_hz: int) -> int:
    if freq_hz == 433_175_000:
        return GDFU_PROFILE_433
    if freq_hz == 864_100_000:
        return GDFU_PROFILE_868
    if freq_hz == 915_000_000:
        return GDFU_PROFILE_915
    return GDFU_PROFILE_CUSTOM


class GfskProxyClient:
    """Async/sync BLE GATT client for an nRF52 Companion or ESP32 GDFU proxy."""

    def __init__(self, progress_cb: Optional[Callable[[int, int], None]] = None):
        if BleakClient is None or BleakScanner is None:
            raise GfskOtaError("bleak package is required for GFSK proxy BLE communication")
        self.client: Any = None
        self.progress_cb = progress_cb
        self._status_event = asyncio.Event()
        self._discovery_event = asyncio.Event()
        self._latest_status: Optional[ProxyStatus] = None
        self._latest_targets: List[DiscoveredTarget] = []

    def _on_status_notify(self, _sender: Any, data: bytearray) -> None:
        try:
            self._latest_status = parse_status(bytes(data))
            self._status_event.set()
        except ValueError:
            pass

    def _on_discovery_notify(self, _sender: Any, data: bytearray) -> None:
        self._latest_targets = parse_discovery(bytes(data))
        self._discovery_event.set()

    async def connect(self, proxy_hint: Optional[str] = None, timeout: float = 15.0) -> str:
        """Scan for a GDFU proxy advertising the service UUID or matching hint and connect."""
        hint_lower = proxy_hint.lower() if proxy_hint else None
        matched_dev = None

        devices = await BleakScanner.discover(timeout=min(timeout, 6.0), return_adv=True)
        for _addr, (dev, adv) in devices.items():
            uuids = [u.lower() for u in (adv.service_uuids or [])]
            name = (dev.name or adv.local_name or "").strip()
            if hint_lower:
                if hint_lower in name.lower() or hint_lower == dev.address.lower():
                    matched_dev = dev
                    break
            elif GDFU_SERVICE_UUID in uuids or name.upper().startswith("GDFU"):
                matched_dev = dev
                break

        if matched_dev is None and hint_lower:
            matched_dev = await BleakScanner.find_device_by_address(proxy_hint, timeout=timeout)

        if matched_dev is None:
            raise GfskOtaError(
                f"No GDFU BLE proxy found (filter={proxy_hint!r}). Make sure the proxy is powered on."
            )

        last_exc: Optional[Exception] = None
        for attempt in range(3):
            self.client = BleakClient(matched_dev)
            try:
                await self.client.connect(timeout=timeout)
                await asyncio.sleep(0.2)
                await self.client.start_notify(GDFU_CHAR_STATUS_UUID, self._on_status_notify)
                await self.client.start_notify(GDFU_CHAR_DISCOVERY_UUID, self._on_discovery_notify)
                initial_status = await self.client.read_gatt_char(GDFU_CHAR_STATUS_UUID)
                self._latest_status = parse_status(bytes(initial_status))
                initial_disc = await self.client.read_gatt_char(GDFU_CHAR_DISCOVERY_UUID)
                self._latest_targets = parse_discovery(bytes(initial_disc))
                return matched_dev.name or matched_dev.address
            except Exception as exc:
                last_exc = exc
                await self.close()
                if attempt < 2:
                    await asyncio.sleep(1.0)
        raise GfskOtaError(f"Failed to connect to GDFU proxy: {last_exc}") from last_exc

    async def close(self) -> None:
        if self.client is not None:
            try:
                if self.client.is_connected:
                    await self.client.disconnect()
            finally:
                self.client = None

    async def configure_radio(self, freq_hz: int, bw_khz: int, tx_power: Optional[int] = None) -> ProxyConfig:
        """Configure proxy RF frequency, mode (NARROW/WIDE), and optional TX power."""
        rf_mode = GDFU_RF_MODE_WIDE if bw_khz == 500 else GDFU_RF_MODE_NARROW
        profile = _profile_for_freq(freq_hz)
        payload = struct.pack(">BIB", profile, freq_hz, rf_mode)
        await self.client.write_gatt_char(GDFU_CHAR_CONFIG_UUID, payload, response=True)
        if tx_power is not None:
            clamped = max(1, min(22, int(tx_power)))
            await self.client.write_gatt_char(
                GDFU_CHAR_TX_POWER_UUID, bytes([clamped]), response=True
            )
        raw = await self.client.read_gatt_char(GDFU_CHAR_CONFIG_UUID)
        return parse_config(bytes(raw))

    async def wait_for_target(
        self, target_id: Optional[int] = None, timeout: float = 25.0, require_nonce: bool = True
    ) -> DiscoveredTarget:
        """Wait until DISCOVERY sees target_id (or any GDFU target if None)."""
        deadline = time.monotonic() + timeout
        while True:
            raw = await self.client.read_gatt_char(GDFU_CHAR_DISCOVERY_UUID)
            self._latest_targets = parse_discovery(bytes(raw))
            for tgt in self._latest_targets:
                if target_id is not None and tgt.target_id != target_id:
                    continue
                if require_nonce and len(tgt.nonce) != 8:
                    continue
                return tgt
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                desc = f"0x{target_id:08X}" if target_id is not None else "any target"
                raise GfskOtaError(f"Timed out waiting for GDFU beacon from {desc}")
            self._discovery_event.clear()
            try:
                await asyncio.wait_for(self._discovery_event.wait(), timeout=min(remaining, 1.5))
            except asyncio.TimeoutError:
                pass

    async def _send_cmd_and_wait(
        self,
        cmd_bytes: bytes,
        done_states: Tuple[int, ...],
        timeout: float = 35.0,
    ) -> ProxyStatus:
        self._status_event.clear()
        await self.client.write_gatt_char(GDFU_CHAR_COMMAND_UUID, cmd_bytes, response=True)
        deadline = time.monotonic() + timeout
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise GfskOtaError(f"Timed out waiting for proxy status {done_states}")
            try:
                await asyncio.wait_for(self._status_event.wait(), timeout=min(remaining, 1.0))
            except asyncio.TimeoutError:
                raw = await self.client.read_gatt_char(GDFU_CHAR_STATUS_UUID)
                self._latest_status = parse_status(bytes(raw))
            self._status_event.clear()
            st = self._latest_status
            if st is None:
                continue
            if st.state == GDFU_STATUS_ERROR:
                if st.last_error == GDFU_NACK_AUTH:
                    raise GfskAuthError("Target rejected authentication (NACK 16)")
                raise GfskOtaError(f"Proxy error status (last_error={st.last_error})")
            if st.state in done_states:
                return st

    async def select_target(self, target_id: int) -> ProxyStatus:
        return await self._send_cmd_and_wait(
            struct.pack(">BI", GDFU_CMD_SELECT_TARGET, target_id),
            (GDFU_STATUS_IDLE,),
            timeout=10.0,
        )

    async def run_link_test(
        self,
        target_id: int,
        nonce: bytes,
        auth_key: bytes,
        tx_power: int = 10,
        burst_frames: int = 40,
        zip_size: Optional[int] = None,
    ) -> LinkTestResult:
        """Execute authenticated GDFU_PKT_TEST (0x00 Init + 0x01 Burst) and return link metrics."""
        tx_clamped = max(1, min(22, int(tx_power)))
        init_payload = build_test_init_payload(tx_clamped, tag_test(auth_key, target_id, nonce, tx_clamped))
        init_st = await self._send_cmd_and_wait(
            bytes([GDFU_CMD_TEST_DFU]) + init_payload,
            (GDFU_STATUS_IDLE,),
            timeout=15.0,
        )
        init_rssi = struct.unpack(">b", init_st.ack_ext[0:1])[0] if len(init_st.ack_ext) >= 1 else 0
        applied_tx = init_st.ack_ext[1] if len(init_st.ack_ext) >= 2 else tx_clamped

        total_frames = max(1, int(burst_frames))
        sent = 0
        t0 = time.monotonic()
        final_st = init_st
        while sent < total_frames:
            batch = min(64, total_frames - sent)
            final_st = await self._send_cmd_and_wait(
                bytes([GDFU_CMD_TEST_DFU, 0x01, batch]),
                (GDFU_STATUS_IDLE,),
                timeout=30.0,
            )
            sent += batch
        elapsed = max(0.001, time.monotonic() - t0)

        target_last_rssi = 0
        target_avg_rssi = 0
        rx_count = sent
        if len(final_st.ack_ext) >= 4:
            target_last_rssi, target_avg_rssi, rx_count = struct.unpack(">bbH", final_st.ack_ext[:4])

        total_bytes = rx_count * GDFU_MAX_PAYLOAD
        throughput_kbps = (total_bytes / 1024.0) / elapsed
        est_flash_s = ((zip_size / 1024.0) / throughput_kbps) if (zip_size and throughput_kbps > 0) else None

        return LinkTestResult(
            target_id=target_id,
            auth_ok=True,
            target_init_rssi=init_rssi,
            applied_tx_dbm=applied_tx,
            target_last_rssi=target_last_rssi,
            target_avg_rssi=target_avg_rssi,
            proxy_ack_rssi=final_st.ack_rssi,
            frames_sent=sent,
            frames_received=rx_count,
            elapsed_s=elapsed,
            throughput_kbps=throughput_kbps,
            est_flash_s=est_flash_s,
        )

    async def send_exit(self, target_id: int, nonce: bytes, auth_key: bytes) -> ProxyStatus:
        """Send authenticated GDFU_PKT_EXIT to reboot the target cleanly into Meshtastic."""
        hmac_tag = tag_exit(auth_key, target_id, nonce)
        return await self._send_cmd_and_wait(
            bytes([GDFU_CMD_EXIT_DFU]) + hmac_tag,
            (GDFU_STATUS_IDLE,),
            timeout=15.0,
        )

    async def flash_zip(
        self,
        target_id: int,
        nonce: bytes,
        auth_key: bytes,
        zip_path: str,
        bad_hmac: bool = False,
    ) -> float:
        """Stream an nRF52 DFU .zip firmware package over GFSK via the BLE proxy."""
        pkg = parse_nrf52_dfu_zip(zip_path)
        hmac_tag = tag_start(auth_key, target_id, nonce, pkg.start_packet, pkg.fw_sha256)
        if bad_hmac:
            hmac_tag = bytes([hmac_tag[0] ^ 0xFF]) + hmac_tag[1:]
        start_payload = build_start_payload(pkg.start_packet, pkg.fw_sha256, hmac_tag)

        t0 = time.monotonic()
        await self._send_cmd_and_wait(
            bytes([GDFU_CMD_START_DFU]) + start_payload,
            (GDFU_STATUS_STREAMING,),
            timeout=35.0,
        )

        # Send .dat init packet first as its own offset-0 frame and wait for confirmation
        await self.client.write_gatt_char(GDFU_CHAR_DATA_UUID, pkg.dat_bytes, response=False)
        init_deadline = time.monotonic() + 15.0
        while True:
            st = self._latest_status
            if st and st.state == GDFU_STATUS_ERROR:
                raise GfskOtaError(f"Error after INIT packet (last_error={st.last_error})")
            if st and st.confirmed >= len(pkg.dat_bytes):
                break
            if time.monotonic() >= init_deadline:
                raise GfskOtaError("Timed out waiting for INIT packet confirmation")
            self._status_event.clear()
            try:
                await asyncio.wait_for(self._status_event.wait(), timeout=0.5)
            except asyncio.TimeoutError:
                raw = await self.client.read_gatt_char(GDFU_CHAR_STATUS_UUID)
                self._latest_status = parse_status(bytes(raw))

        # Stream application .bin in <=192B chunks keeping queue depth bounded
        bin_data = pkg.bin_bytes
        if len(bin_data) % 4 != 0:
            bin_data = bin_data + (b"\xff" * (4 - (len(bin_data) % 4)))

        accepted_local = len(pkg.dat_bytes)
        in_flight_offsets: List[int] = []
        offset = 0
        total_stream_bytes = len(pkg.dat_bytes) + len(bin_data)
        last_report = 0

        while offset < len(bin_data):
            chunk = bin_data[offset : offset + GDFU_MAX_PAYLOAD]
            while True:
                st = self._latest_status
                if st and st.state == GDFU_STATUS_ERROR:
                    raise GfskOtaError(f"Proxy error while streaming (last_error={st.last_error})")
                confirmed = st.confirmed if st else 0
                while in_flight_offsets and in_flight_offsets[0] <= confirmed:
                    in_flight_offsets.pop(0)
                busy = st is not None and st.state == GDFU_STATUS_BUSY
                if not busy and len(in_flight_offsets) < 5:
                    break
                self._status_event.clear()
                try:
                    await asyncio.wait_for(self._status_event.wait(), timeout=0.25)
                except asyncio.TimeoutError:
                    raw = await self.client.read_gatt_char(GDFU_CHAR_STATUS_UUID)
                    self._latest_status = parse_status(bytes(raw))

            await self.client.write_gatt_char(GDFU_CHAR_DATA_UUID, chunk, response=False)
            accepted_local += len(chunk)
            in_flight_offsets.append(accepted_local)
            offset += len(chunk)

            if self.progress_cb and (offset - last_report >= 8192 or offset == len(bin_data)):
                last_report = offset
                self.progress_cb(len(pkg.dat_bytes) + offset, total_stream_bytes)

        # Wait for all queued chunks to be confirmed before FINISH
        drain_deadline = time.monotonic() + 30.0
        while True:
            st = self._latest_status
            if st and st.state == GDFU_STATUS_ERROR:
                raise GfskOtaError(f"Proxy error draining final chunks (last_error={st.last_error})")
            if st and st.confirmed >= accepted_local:
                break
            if time.monotonic() >= drain_deadline:
                raise GfskOtaError("Timed out draining final DATA chunks")
            self._status_event.clear()
            try:
                await asyncio.wait_for(self._status_event.wait(), timeout=0.5)
            except asyncio.TimeoutError:
                raw = await self.client.read_gatt_char(GDFU_CHAR_STATUS_UUID)
                self._latest_status = parse_status(bytes(raw))

        await self._send_cmd_and_wait(bytes([GDFU_CMD_FINISH_DFU]), (GDFU_STATUS_IDLE,), timeout=30.0)
        return time.monotonic() - t0


def parse_auth_key(hex_str: str) -> bytes:
    """Parse a 32-character hex auth key into 16 bytes."""
    cleaned = hex_str.strip().removeprefix("0x").removeprefix("0X")
    try:
        key = bytes.fromhex(cleaned)
    except ValueError as exc:
        raise ValueError(f"Invalid hex auth key: {hex_str!r}") from exc
    if len(key) != 16:
        raise ValueError(f"auth_key must be 16 bytes (32 hex chars), got {len(key)} bytes")
    return key


def parse_target_id(val: str) -> int:
    """Parse a target ID string (hex '0xE665DE14' / '!e665de14' or decimal)."""
    s = val.strip()
    if s.startswith("!"):
        return int(s[1:], 16)
    return int(s, 0)


async def run_gfsk_proxy_actions_async(
    auth_key: bytes,
    target_id: Optional[int] = None,
    freq_hz: Optional[int] = None,
    bw_khz: Optional[int] = None,
    proxy_hint: Optional[str] = None,
    tx_power: int = 10,
    test_frames: Optional[int] = None,
    do_exit: bool = False,
    flash_zip_path: Optional[str] = None,
    bad_hmac: bool = False,
) -> Dict[str, Any]:
    """Connect to a GDFU BLE proxy and perform link test, flash, and/or exit."""
    client = GfskProxyClient(
        progress_cb=lambda done, total: print(
            f"\rFlashing: {done}/{total} bytes ({(done * 100.0 / total):.1f}%)",
            end="",
            flush=True,
        )
    )
    proxy_name = await client.connect(proxy_hint=proxy_hint)
    results: Dict[str, Any] = {"proxy": proxy_name}
    try:
        print(f"Connected to GDFU proxy: {proxy_name}")
        if freq_hz and freq_hz > 0:
            cfg = await client.configure_radio(freq_hz, int(bw_khz or 250), tx_power=tx_power)
            print(
                f"Configured proxy RF: {cfg.freq_hz / 1e6:.3f} MHz, "
                f"mode={'WIDE(250k)' if cfg.rf_mode == GDFU_RF_MODE_WIDE else 'NARROW(80k)'}, "
                f"tx={cfg.tx_power} dBm"
            )
        elif tx_power is not None:
            raw_cfg = await client.client.read_gatt_char(GDFU_CHAR_CONFIG_UUID)
            cur_cfg = parse_config(bytes(raw_cfg))
            await client.configure_radio(
                cur_cfg.freq_hz,
                500 if cur_cfg.rf_mode == GDFU_RF_MODE_WIDE else 250,
                tx_power=tx_power,
            )

        tgt = await client.wait_for_target(target_id=target_id, timeout=25.0, require_nonce=True)
        print(
            f"Discovered target 0x{tgt.target_id:08X} (board={tgt.board_id}, rssi={tgt.rssi} dBm, "
            f"caps=0x{tgt.caps:02X}, nonce={tgt.nonce.hex()})"
        )
        await client.select_target(tgt.target_id)
        results["target_id"] = tgt.target_id
        results["nonce"] = tgt.nonce

        if test_frames is not None:
            zip_sz = None
            if flash_zip_path:
                zip_sz = parse_nrf52_dfu_zip(flash_zip_path).image_size
            res = await client.run_link_test(
                tgt.target_id,
                tgt.nonce,
                auth_key,
                tx_power=tx_power,
                burst_frames=test_frames,
                zip_size=zip_sz,
            )
            results["link_test"] = res
            est_str = f", est flash ~{res.est_flash_s:.1f}s" if res.est_flash_s else ""
            print(
                f"Link Test OK (Auth OK): uplink {res.frames_received}/{res.frames_sent} "
                f"({res.delivery_pct:.1f}%), Target RX RSSI={res.target_avg_rssi} dBm "
                f"(last {res.target_last_rssi}), Proxy ACK RSSI={res.proxy_ack_rssi} dBm, "
                f"throughput={res.throughput_kbps:.2f} KB/s{est_str}"
            )

        if flash_zip_path:
            elapsed = await client.flash_zip(
                tgt.target_id,
                tgt.nonce,
                auth_key,
                flash_zip_path,
                bad_hmac=bad_hmac,
            )
            pkg = parse_nrf52_dfu_zip(flash_zip_path)
            kbps = (pkg.image_size / 1024.0) / max(0.001, elapsed)
            print(f"\nGFSK DFU complete: {pkg.image_size} bytes in {elapsed:.2f}s ({kbps:.2f} KB/s)")
            results["flash_elapsed_s"] = elapsed
            results["flash_kbps"] = kbps

        if do_exit and not flash_zip_path:
            await client.send_exit(tgt.target_id, tgt.nonce, auth_key)
            print(f"Target 0x{tgt.target_id:08X} exiting GFSK DFU back to Meshtastic.")
            results["exited"] = True
    finally:
        await client.close()
    return results


def run_gfsk_proxy_actions(**kwargs: Any) -> Dict[str, Any]:
    """Synchronous wrapper around run_gfsk_proxy_actions_async."""
    return asyncio.run(run_gfsk_proxy_actions_async(**kwargs))
