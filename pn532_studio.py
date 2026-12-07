#!/usr/bin/env python3
"""
PN532 NFC Studio — Complete single-file Python utility & Alpine.js Web UI
for the NXP PN532 NFC controller over direct HSU serial.

Features:
- Full NXP PN532 UM0701-02 command set over direct HSU serial
- Detect, read, explore memory, and decode tags (NTAG21x, Ultralight, MIFARE Classic, ISO14443-4/Type 4, FeliCa, Type B, Jewel)
- Full NDEF encoder/decoder for all 14 NFC Forum / NFC Tools record types
- Drag-and-drop record layout editor, write with read-back verification, clone/duplicate
- Read-then-emulate NFC Forum Type 4 Tag emulation (scannable by iOS & Android)
- NTAG21x password protection (PWD/PACK/AUTH0/ACCESS) & guarded permanent write-lock
- Manual PN532 command terminal with auto-framing & error decoding
- Real-time human-readable Interaction & Raw Byte Log (SSE)
- Hardware Diagnostics, RFConfiguration, Register Read/Write, GPIO P3/P7 control
"""

from __future__ import annotations

import argparse
import collections
import dataclasses
import datetime
import http.server
import json
import os
import queue
import re
import socketserver
import struct
import threading
import time
import urllib.parse
import webbrowser
from typing import Any, Callable

try:
    import serial
    import serial.tools.list_ports
except ImportError:  # pragma: no cover
    serial = None


# =============================================================================
# 1. PN532 SPECIFICATION CONSTANTS (NXP UM0701-02)
# =============================================================================

PREAMBLE = 0x00
STARTCODE1 = 0x00
STARTCODE2 = 0xFF
POSTAMBLE = 0x00

TFI_HOST_TO_PN532 = 0xD4
TFI_PN532_TO_HOST = 0xD5

ACK_FRAME = bytes([0x00, 0x00, 0xFF, 0x00, 0xFF, 0x00])
NACK_FRAME = bytes([0x00, 0x00, 0xFF, 0xFF, 0x00, 0x00])
WAKEUP_SEQUENCE = b"\x55\x55" + b"\x00" * 16

# Miscellaneous
CMD_DIAGNOSE = 0x00
CMD_GET_FIRMWARE_VERSION = 0x02
CMD_GET_GENERAL_STATUS = 0x04
CMD_READ_REGISTER = 0x06
CMD_WRITE_REGISTER = 0x08
CMD_READ_GPIO = 0x0C
CMD_WRITE_GPIO = 0x0E
CMD_SET_SERIAL_BAUD_RATE = 0x10
CMD_SET_PARAMETERS = 0x12
CMD_SAM_CONFIGURATION = 0x14
CMD_POWER_DOWN = 0x16

# RF Communication
CMD_RF_CONFIGURATION = 0x32
CMD_RF_REGULATION_TEST = 0x58

# Initiator
CMD_IN_JUMP_FOR_DEP = 0x56
CMD_IN_JUMP_FOR_PSL = 0x46
CMD_IN_LIST_PASSIVE_TARGET = 0x4A
CMD_IN_ATR = 0x50
CMD_IN_PSL = 0x4E
CMD_IN_DATA_EXCHANGE = 0x40
CMD_IN_COMMUNICATE_THRU = 0x42
CMD_IN_DESELECT = 0x44
CMD_IN_RELEASE = 0x52
CMD_IN_SELECT = 0x54
CMD_IN_AUTO_POLL = 0x60

# Target / Emulation
CMD_TG_INIT_AS_TARGET = 0x8C
CMD_TG_SET_GENERAL_BYTES = 0x92
CMD_TG_GET_DATA = 0x86
CMD_TG_SET_DATA = 0x8E
CMD_TG_SET_META_DATA = 0x94
CMD_TG_GET_INITIATOR_COMMAND = 0x88
CMD_TG_RESPONSE_TO_INITIATOR = 0x90
CMD_TG_GET_TARGET_STATUS = 0x8A

COMMAND_NAMES: dict[int, str] = {
    CMD_DIAGNOSE: "Diagnose",
    CMD_GET_FIRMWARE_VERSION: "GetFirmwareVersion",
    CMD_GET_GENERAL_STATUS: "GetGeneralStatus",
    CMD_READ_REGISTER: "ReadRegister",
    CMD_WRITE_REGISTER: "WriteRegister",
    CMD_READ_GPIO: "ReadGPIO",
    CMD_WRITE_GPIO: "WriteGPIO",
    CMD_SET_SERIAL_BAUD_RATE: "SetSerialBaudRate",
    CMD_SET_PARAMETERS: "SetParameters",
    CMD_SAM_CONFIGURATION: "SAMConfiguration",
    CMD_POWER_DOWN: "PowerDown",
    CMD_RF_CONFIGURATION: "RFConfiguration",
    CMD_RF_REGULATION_TEST: "RFRegulationTest",
    CMD_IN_JUMP_FOR_DEP: "InJumpForDEP",
    CMD_IN_JUMP_FOR_PSL: "InJumpForPSL",
    CMD_IN_LIST_PASSIVE_TARGET: "InListPassiveTarget",
    CMD_IN_ATR: "InATR",
    CMD_IN_PSL: "InPSL",
    CMD_IN_DATA_EXCHANGE: "InDataExchange",
    CMD_IN_COMMUNICATE_THRU: "InCommunicateThru",
    CMD_IN_DESELECT: "InDeselect",
    CMD_IN_RELEASE: "InRelease",
    CMD_IN_SELECT: "InSelect",
    CMD_IN_AUTO_POLL: "InAutoPoll",
    CMD_TG_INIT_AS_TARGET: "TgInitAsTarget",
    CMD_TG_SET_GENERAL_BYTES: "TgSetGeneralBytes",
    CMD_TG_GET_DATA: "TgGetData",
    CMD_TG_SET_DATA: "TgSetData",
    CMD_TG_SET_META_DATA: "TgSetMetaData",
    CMD_TG_GET_INITIATOR_COMMAND: "TgGetInitiatorCommand",
    CMD_TG_RESPONSE_TO_INITIATOR: "TgResponseToInitiator",
    CMD_TG_GET_TARGET_STATUS: "TgGetTargetStatus",
}

ERROR_CODES: dict[int, str] = {
    0x00: "OK (No error)",
    0x01: "Timeout (target did not answer)",
    0x02: "CRC error detected by CIU",
    0x03: "Parity error detected by CIU",
    0x04: "Erroneous bit count during anti-collision/select",
    0x05: "Framing error during MIFARE operation",
    0x06: "Abnormal bit-collision during bit-wise anti-collision",
    0x07: "Communication buffer size insufficient",
    0x09: "RF Buffer overflow detected by CIU",
    0x0A: "RF field not switched on in time by counterpart (active mode)",
    0x0B: "RF Protocol error",
    0x0D: "Temperature error (internal sensor overheating)",
    0x0E: "Internal buffer overflow",
    0x10: "Invalid parameter",
    0x12: "DEP Protocol: unsupported command",
    0x13: "DEP Protocol / MIFARE / ISO14443-4: data format mismatch",
    0x14: "MIFARE: Authentication error",
    0x23: "ISO/IEC 14443-3: UID Check byte is wrong",
    0x25: "DEP Protocol: Invalid device state",
    0x26: "Operation not allowed in this configuration",
    0x27: "Command not acceptable in current PN532 context",
    0x29: "PN532 configured as target has been released by its initiator",
    0x2A: "Card ID mismatch",
    0x2B: "Previously activated card disappeared",
    0x2C: "NFCID3 initiator/target mismatch in DEP 212/424 kbps",
    0x2D: "Over-current event detected",
    0x2E: "NAD missing in DEP frame",
}

BAUD_RATE_CODES: dict[int, int] = {
    9600: 0x00,
    19200: 0x01,
    38400: 0x02,
    57600: 0x03,
    115200: 0x04,
    230400: 0x05,
    460800: 0x06,
    921600: 0x07,
    1288000: 0x08,
}

# Type 2 / MIFARE commands
MIFARE_CMD_AUTH_A = 0x60
MIFARE_CMD_AUTH_B = 0x61
MIFARE_CMD_READ = 0x30
MIFARE_CMD_WRITE_16 = 0xA0
MIFARE_CMD_UL_WRITE = 0xA2
NTAG_CMD_GET_VERSION = 0x60
NTAG_CMD_FAST_READ = 0x3A
NTAG_CMD_PWD_AUTH = 0x1B
NTAG_CMD_READ_CNT = 0x39
NTAG_CMD_READ_SIG = 0x3C

DEFAULT_MIFARE_KEYS: list[bytes] = [
    bytes.fromhex("FFFFFFFFFFFF"),
    bytes.fromhex("A0A1A2A3A4A5"),
    bytes.fromhex("D3F7D3F7D3F7"),
    bytes.fromhex("000000000000"),
    bytes.fromhex("B0B1B2B3B4B5"),
    bytes.fromhex("4D3A99C351DD"),
    bytes.fromhex("1A982C7E459A"),
    bytes.fromhex("AABBCCDDEEFF"),
]

# NTAG21x / Ultralight chip profiles keyed by GET_VERSION storage byte or CC size
NTAG_PROFILES: dict[str, dict[str, Any]] = {
    "NTAG213": {
        "total_pages": 45,
        "user_start": 4,
        "user_end": 39,
        "user_bytes": 144,
        "dyn_lock_page": 40,
        "cfg0_page": 41,
        "cfg1_page": 42,
        "pwd_page": 43,
        "pack_page": 44,
        "cc_size": 0x12,
        "supports_pwd": True,
    },
    "NTAG215": {
        "total_pages": 135,
        "user_start": 4,
        "user_end": 129,
        "user_bytes": 504,
        "dyn_lock_page": 130,
        "cfg0_page": 131,
        "cfg1_page": 132,
        "pwd_page": 133,
        "pack_page": 134,
        "cc_size": 0x3E,
        "supports_pwd": True,
    },
    "NTAG216": {
        "total_pages": 231,
        "user_start": 4,
        "user_end": 225,
        "user_bytes": 888,
        "dyn_lock_page": 226,
        "cfg0_page": 227,
        "cfg1_page": 228,
        "pwd_page": 229,
        "pack_page": 230,
        "cc_size": 0x6D,
        "supports_pwd": True,
    },
    "MIFARE Ultralight": {
        "total_pages": 16,
        "user_start": 4,
        "user_end": 15,
        "user_bytes": 48,
        "dyn_lock_page": None,
        "cfg0_page": None,
        "cfg1_page": None,
        "pwd_page": None,
        "pack_page": None,
        "cc_size": 0x06,
        "supports_pwd": False,
    },
    "MIFARE Ultralight EV1 (48B)": {
        "total_pages": 20,
        "user_start": 4,
        "user_end": 15,
        "user_bytes": 48,
        "dyn_lock_page": None,
        "cfg0_page": 16,
        "cfg1_page": 17,
        "pwd_page": 18,
        "pack_page": 19,
        "cc_size": 0x06,
        "supports_pwd": True,
    },
    "MIFARE Ultralight EV1 (128B)": {
        "total_pages": 41,
        "user_start": 4,
        "user_end": 35,
        "user_bytes": 128,
        "dyn_lock_page": 36,
        "cfg0_page": 37,
        "cfg1_page": 38,
        "pwd_page": 39,
        "pack_page": 40,
        "cc_size": 0x10,
        "supports_pwd": True,
    },
    "MIFARE Ultralight C": {
        "total_pages": 48,
        "user_start": 4,
        "user_end": 39,
        "user_bytes": 144,
        "dyn_lock_page": 40,
        "cfg0_page": 42,
        "cfg1_page": 43,
        "pwd_page": None,
        "pack_page": None,
        "cc_size": 0x12,
        "supports_pwd": False,
    },
}

# NFC Forum URI Record Prefix Table (all 36 standard prefixes)
URI_PREFIXES: list[str] = [
    "",
    "http://www.",
    "https://www.",
    "http://",
    "https://",
    "tel:",
    "mailto:",
    "ftp://anonymous:anonymous@",
    "ftp://ftp.",
    "ftps://",
    "sftp://",
    "smb://",
    "nfs://",
    "ftp://",
    "dav://",
    "news:",
    "telnet://",
    "imap:",
    "rtsp://",
    "urn:",
    "pop:",
    "sip:",
    "sips:",
    "tftp:",
    "btspp://",
    "btl2cap://",
    "btgoep://",
    "tcpobex://",
    "irdaobex://",
    "file://",
    "urn:epc:id:",
    "urn:epc:tag:",
    "urn:epc:pat:",
    "urn:epc:raw:",
    "urn:epc:",
    "urn:nfc:",
]


def fmt_hex(data: bytes | bytearray | None) -> str:
    if not data:
        return ""
    return " ".join(f"{b:02X}" for b in data)


def parse_hex_str(s: str) -> bytes:
    cleaned = re.sub(r"[^0-9a-fA-F]", "", s or "")
    if len(cleaned) % 2 != 0:
        raise ValueError(f"Odd number of hex digits ({len(cleaned)})")
    return bytes.fromhex(cleaned)


def error_name(code: int) -> str:
    err = code & 0x3F
    return ERROR_CODES.get(err, f"Unknown error 0x{err:02X}")


# =============================================================================
# 2. INTERACTION & BYTE LOG (THREAD-SAFE + SSE STREAMING)
# =============================================================================

class InteractionLog:
    """Stores human-readable interaction events paired with raw TX/RX bytes."""

    def __init__(self, max_entries: int = 2000):
        self._lock = threading.Lock()
        self._entries: collections.deque[dict[str, Any]] = collections.deque(maxlen=max_entries)
        self._next_id = 1
        self._subscribers: list[queue.Queue[dict[str, Any]]] = []

    def add(
        self,
        summary: str,
        *,
        level: str = "info",
        category: str = "system",
        tx: bytes | None = None,
        rx: bytes | None = None,
        details: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        entry = {
            "id": 0,
            "ts": datetime.datetime.now().strftime("%H:%M:%S.%f")[:-3],
            "level": level,
            "category": category,
            "summary": summary,
            "tx_hex": fmt_hex(tx) if tx else "",
            "rx_hex": fmt_hex(rx) if rx else "",
            "tx_len": len(tx) if tx else 0,
            "rx_len": len(rx) if rx else 0,
            "details": details or {},
        }
        with self._lock:
            entry["id"] = self._next_id
            self._next_id += 1
            self._entries.append(entry)
            dead: list[queue.Queue[dict[str, Any]]] = []
            for q in self._subscribers:
                try:
                    q.put_nowait(entry)
                except queue.Full:
                    dead.append(q)
            for q in dead:
                self._subscribers.remove(q)
        return entry

    def get_all(self, since_id: int = 0) -> list[dict[str, Any]]:
        with self._lock:
            if since_id <= 0:
                return list(self._entries)
            return [e for e in self._entries if e["id"] > since_id]

    def clear(self) -> None:
        with self._lock:
            self._entries.clear()

    def subscribe(self) -> queue.Queue[dict[str, Any]]:
        q: queue.Queue[dict[str, Any]] = queue.Queue(maxsize=256)
        with self._lock:
            self._subscribers.append(q)
        return q

    def unsubscribe(self, q: queue.Queue[dict[str, Any]]) -> None:
        with self._lock:
            if q in self._subscribers:
                self._subscribers.remove(q)


# =============================================================================
# 3. PN532 HSU SERIAL DRIVER (FULL SPEC IMPLEMENTATION)
# =============================================================================

class PN532Error(Exception):
    """PN532 protocol, framing, timeout, or status error."""

    def __init__(self, message: str, code: int | None = None):
        super().__init__(message)
        self.code = code


def build_pn532_frame(payload: bytes, tfi: int = TFI_HOST_TO_PN532) -> bytes:
    """Wrap TFI + payload into a valid PN532 Normal or Extended Information Frame."""
    body = bytes([tfi]) + payload
    length = len(body)
    if length == 0:
        raise ValueError("PN532 frame payload cannot be empty")
    dcs = (-sum(body)) & 0xFF
    if length <= 255:
        lcs = (-length) & 0xFF
        return bytes([PREAMBLE, STARTCODE1, STARTCODE2, length, lcs]) + body + bytes([dcs, POSTAMBLE])
    if length <= 265:
        len_m = (length >> 8) & 0xFF
        len_l = length & 0xFF
        lcs = (-(len_m + len_l)) & 0xFF
        return (
            bytes([PREAMBLE, STARTCODE1, STARTCODE2, 0xFF, 0xFF, len_m, len_l, lcs])
            + body
            + bytes([dcs, POSTAMBLE])
        )
    raise ValueError(f"PN532 frame too large ({length} bytes; max 265)")


def parse_pn532_frame(buf: bytes) -> tuple[int, bytes, int]:
    """
    Find and validate the first PN532 information frame in `buf`.
    Returns (tfi, payload_without_tfi, end_index).
    Raises PN532Error on checksum mismatch or incomplete frame.
    """
    idx = buf.find(b"\x00\xff")
    if idx == -1 or idx + 4 > len(buf):
        raise PN532Error("No PN532 start-of-packet code found")

    pos = idx + 2
    # Extended frame
    if pos + 5 <= len(buf) and buf[pos] == 0xFF and buf[pos + 1] == 0xFF:
        len_m = buf[pos + 2]
        len_l = buf[pos + 3]
        lcs = buf[pos + 4]
        if ((len_m + len_l + lcs) & 0xFF) != 0:
            raise PN532Error(f"Extended frame LCS mismatch (LEN={len_m:02X}{len_l:02X}, LCS={lcs:02X})")
        length = (len_m << 8) | len_l
        data_start = pos + 5
    else:
        length = buf[pos]
        lcs = buf[pos + 1]
        if length == 0x00 and lcs == 0xFF:
            raise PN532Error("Unexpected ACK frame where data frame expected")
        if length == 0xFF and lcs == 0x00:
            raise PN532Error("Received NACK frame from PN532")
        if ((length + lcs) & 0xFF) != 0:
            raise PN532Error(f"Frame LCS mismatch (LEN=0x{length:02X}, LCS=0x{lcs:02X})")
        data_start = pos + 2

    data_end = data_start + length
    if data_end + 2 > len(buf):
        raise PN532Error("Incomplete PN532 frame")

    body = buf[data_start:data_end]
    dcs = buf[data_end]
    if ((sum(body) + dcs) & 0xFF) != 0:
        raise PN532Error(f"Frame DCS checksum mismatch (DCS=0x{dcs:02X})")

    tfi = body[0]
    payload = body[1:]
    return tfi, payload, data_end + 2


class PN532Driver:
    """Direct HSU serial driver implementing the full NXP PN532 command set."""

    def __init__(self, log: InteractionLog | None = None):
        self.log = log or InteractionLog()
        self._ser: Any = None
        self._lock = threading.RLock()
        self.port: str | None = None
        self.baudrate: int = 115200
        self.firmware_info: dict[str, Any] | None = None
        self.rf_field_on: bool = True

    @property
    def connected(self) -> bool:
        return self._ser is not None and getattr(self._ser, "is_open", True)

    @staticmethod
    def list_ports() -> list[dict[str, str]]:
        if serial is None:
            return []
        ports = []
        for p in serial.tools.list_ports.comports():
            ports.append({
                "device": p.device,
                "description": p.description or "",
                "hwid": p.hwid or "",
                "vid": f"{p.vid:04x}" if p.vid is not None else "",
                "pid": f"{p.pid:04x}" if p.pid is not None else "",
            })
        return ports

    @classmethod
    def auto_detect_port(cls) -> str | None:
        ports = cls.list_ports()
        # Prefer known USB-UART bridges used with PN532 (CH343, CH340, CP210x, FTDI, PL2303)
        preferred_vids = {"1a86", "10c4", "0403", "067b"}
        for p in ports:
            if p["vid"] in preferred_vids:
                return p["device"]
        for p in ports:
            if "usbmodem" in p["device"] or "usbserial" in p["device"] or "ttyUSB" in p["device"] or "ttyACM" in p["device"]:
                return p["device"]
        return ports[0]["device"] if ports else None

    def connect(self, port: str | None = None, baudrate: int = 115200, transport: Any = None) -> dict[str, Any]:
        with self._lock:
            self.disconnect()
            if transport is not None:
                self._ser = transport
                self.port = port or "mock://pn532"
                self.baudrate = baudrate
            else:
                if serial is None:
                    raise PN532Error("pyserial is not installed")
                target_port = port or self.auto_detect_port()
                if not target_port:
                    raise PN532Error("No serial port found")
                self._ser = serial.Serial(target_port, baudrate=baudrate, timeout=0.1)
                self.port = target_port
                self.baudrate = baudrate

            self.log.add(f"Opened serial port {self.port} @ {self.baudrate} baud", level="info", category="serial")
            self.wakeup()
            fw = self.get_firmware_version()
            self.firmware_info = fw
            self.sam_configuration(mode=0x01, timeout=0x14, irq=0x01)
            self.set_max_retries(passive_activation=0x20)
            self.log.add(
                f"PN532 ready — IC=PN5{fw['ic']:02X}, Firmware {fw['ver']}.{fw['rev']} (Protocols: {', '.join(fw['protocols'])})",
                level="info",
                category="pn532",
                details=fw,
            )
            return fw

    def disconnect(self) -> None:
        with self._lock:
            if self._ser is not None:
                try:
                    self._ser.close()
                except Exception:
                    pass
                self._ser = None
                self.firmware_info = None
                if self.port:
                    self.log.add(f"Disconnected from {self.port}", level="info", category="serial")

    def _ensure_connected(self) -> None:
        if not self.connected:
            raise PN532Error("PN532 is not connected")

    def wakeup(self) -> None:
        with self._lock:
            self._ensure_connected()
            self._ser.reset_input_buffer()
            self._ser.write(WAKEUP_SEQUENCE)
            self._ser.flush()
            time.sleep(0.02)
            self._ser.reset_input_buffer()

    def _read_exact_until(self, n: int, deadline: float) -> bytes:
        buf = bytearray()
        while len(buf) < n and time.time() < deadline:
            remaining = max(0.01, min(0.05, deadline - time.time()))
            self._ser.timeout = remaining
            chunk = self._ser.read(n - len(buf))
            if chunk:
                buf.extend(chunk)
        return bytes(buf)

    def _read_ack(self, deadline: float) -> bytes:
        buf = bytearray()
        while time.time() < deadline:
            remaining = max(0.01, min(0.05, deadline - time.time()))
            self._ser.timeout = remaining
            chunk = self._ser.read(1)
            if not chunk:
                continue
            buf.extend(chunk)
            if buf.endswith(ACK_FRAME):
                return bytes(buf)
            if buf.endswith(NACK_FRAME):
                raise PN532Error("PN532 returned NACK frame")
            if len(buf) > 64:
                break
        raise PN532Error(f"Timeout waiting for PN532 ACK (got: {fmt_hex(buf)})")

    def _read_response_frame(self, deadline: float) -> tuple[bytes, int, bytes]:
        buf = bytearray()
        # Synchronize on 0x00 0xFF
        while time.time() < deadline:
            remaining = max(0.01, min(0.05, deadline - time.time()))
            self._ser.timeout = remaining
            b = self._ser.read(1)
            if not b:
                continue
            buf.extend(b)
            if len(buf) >= 2 and buf[-2] == 0x00 and buf[-1] == 0xFF:
                break
        else:
            raise PN532Error("Timeout waiting for PN532 response start code")

        # Read LEN + LCS
        hdr = self._read_exact_until(2, deadline)
        if len(hdr) < 2:
            raise PN532Error("Timeout reading PN532 frame length")
        buf.extend(hdr)

        if hdr[0] == 0xFF and hdr[1] == 0xFF:
            ext = self._read_exact_until(3, deadline)
            if len(ext) < 3:
                raise PN532Error("Timeout reading extended PN532 frame length")
            buf.extend(ext)
            length = (ext[0] << 8) | ext[1]
        elif hdr[0] == 0x00 and hdr[1] == 0xFF:
            # Stray ACK, recurse once
            return self._read_response_frame(deadline)
        elif hdr[0] == 0xFF and hdr[1] == 0x00:
            raise PN532Error("Received NACK instead of response frame")
        else:
            length = hdr[0]

        rest = self._read_exact_until(length + 2, deadline)
        if len(rest) < length + 2:
            raise PN532Error(f"Timeout reading PN532 frame body (expected {length + 2}, got {len(rest)})")
        buf.extend(rest)

        tfi, payload, _ = parse_pn532_frame(bytes(buf))
        return bytes(buf), tfi, payload

    def send_command(
        self,
        cmd: int,
        params: bytes = b"",
        *,
        timeout: float = 1.0,
        expect_response: bool = True,
        log_summary: str | None = None,
        category: str = "pn532",
    ) -> bytes:
        with self._lock:
            self._ensure_connected()
            payload = bytes([cmd]) + params
            frame = build_pn532_frame(payload)
            cmd_name = COMMAND_NAMES.get(cmd, f"CMD_0x{cmd:02X}")

            self._ser.reset_input_buffer()
            self._ser.write(frame)
            self._ser.flush()

            deadline = time.time() + timeout
            try:
                ack = self._read_ack(deadline)
            except PN532Error as e:
                self.log.add(
                    f"{log_summary or cmd_name} — {e}",
                    level="error",
                    category=category,
                    tx=frame,
                )
                raise

            if not expect_response:
                self.log.add(
                    log_summary or f"{cmd_name} (ACK only)",
                    level="tx",
                    category=category,
                    tx=frame,
                    rx=ack,
                )
                return b""

            try:
                raw_resp, tfi, resp_payload = self._read_response_frame(deadline)
            except PN532Error as e:
                self.log.add(
                    f"{log_summary or cmd_name} — {e}",
                    level="warn" if "Timeout" in str(e) else "error",
                    category=category,
                    tx=frame,
                    rx=ack,
                )
                raise

            if tfi != TFI_PN532_TO_HOST:
                raise PN532Error(f"Unexpected TFI 0x{tfi:02X} (expected 0xD5)")
            if not resp_payload:
                raise PN532Error("Empty PN532 response payload")
            expected_resp_cmd = (cmd + 1) & 0xFF
            if resp_payload[0] != expected_resp_cmd:
                # 0x7F is PN532 application syntax error frame
                if resp_payload[0] == 0x7F:
                    self.log.add(
                        f"{cmd_name} — PN532 syntax error frame (0x7F)",
                        level="error",
                        category=category,
                        tx=frame,
                        rx=ack + raw_resp,
                    )
                    raise PN532Error("PN532 syntax error frame (0x7F)")
                raise PN532Error(
                    f"Unexpected response opcode 0x{resp_payload[0]:02X} (expected 0x{expected_resp_cmd:02X})"
                )

            data = resp_payload[1:]
            self.log.add(
                log_summary or f"{cmd_name} -> OK ({len(data)}B)",
                level="rx",
                category=category,
                tx=frame,
                rx=ack + raw_resp,
                details={"cmd": f"0x{cmd:02X}", "cmd_name": cmd_name},
            )
            return data

    def send_raw_bytes(self, raw: bytes, timeout: float = 1.0) -> bytes:
        """Send arbitrary raw bytes over serial and return whatever comes back."""
        with self._lock:
            self._ensure_connected()
            self._ser.reset_input_buffer()
            self._ser.write(raw)
            self._ser.flush()

            buf = bytearray()
            deadline = time.time() + timeout
            while time.time() < deadline:
                self._ser.timeout = 0.05
                chunk = self._ser.read(256)
                if chunk:
                    buf.extend(chunk)
                elif buf:
                    break
            rx = bytes(buf)
            self.log.add(
                f"Raw serial TX ({len(raw)}B) / RX ({len(rx)}B)",
                level="rx" if rx else "tx",
                category="serial",
                tx=raw,
                rx=rx,
            )
            return rx

    def send_ack(self) -> None:
        """Send an ACK frame (cancels a pending command such as TgInitAsTarget or InListPassiveTarget)."""
        with self._lock:
            if self.connected:
                self._ser.write(ACK_FRAME)
                self._ser.flush()

    # -------------------------------------------------------------------------
    # Miscellaneous Commands
    # -------------------------------------------------------------------------

    def diagnose(self, num_test: int, data: bytes = b"", timeout: float = 2.0) -> bytes:
        return self.send_command(
            CMD_DIAGNOSE,
            bytes([num_test]) + data,
            timeout=timeout,
            log_summary=f"Diagnose test 0x{num_test:02X}",
        )

    def get_firmware_version(self) -> dict[str, Any]:
        resp = self.send_command(CMD_GET_FIRMWARE_VERSION, log_summary="GetFirmwareVersion")
        if len(resp) < 4:
            raise PN532Error("Short GetFirmwareVersion response")
        ic, ver, rev, support = resp[0], resp[1], resp[2], resp[3]
        protocols = []
        if support & 0x01:
            protocols.append("ISO/IEC 14443-A")
        if support & 0x02:
            protocols.append("ISO/IEC 14443-B")
        if support & 0x04:
            protocols.append("ISO 18092")
        return {
            "ic": ic,
            "ic_name": f"PN5{ic:02X}",
            "ver": ver,
            "rev": rev,
            "firmware": f"{ver}.{rev}",
            "support": support,
            "protocols": protocols,
        }

    def get_general_status(self) -> dict[str, Any]:
        resp = self.send_command(CMD_GET_GENERAL_STATUS, log_summary="GetGeneralStatus")
        if len(resp) < 4:
            raise PN532Error("Short GetGeneralStatus response")
        err, field, nb_tg = resp[0], resp[1], resp[2]
        targets = []
        pos = 3
        for _ in range(nb_tg):
            if pos + 4 <= len(resp):
                targets.append({
                    "tg": resp[pos],
                    "br_rx": resp[pos + 1],
                    "br_tx": resp[pos + 2],
                    "type": resp[pos + 3],
                })
                pos += 4
        sam_status = resp[pos] if pos < len(resp) else 0
        return {
            "last_error": err,
            "last_error_text": error_name(err),
            "external_rf_field": bool(field),
            "nb_tg": nb_tg,
            "targets": targets,
            "sam_status": sam_status,
        }

    def read_register(self, addrs: list[int]) -> dict[int, int]:
        params = b"".join(struct.pack(">H", a & 0xFFFF) for a in addrs)
        resp = self.send_command(
            CMD_READ_REGISTER,
            params,
            log_summary=f"ReadRegister ({', '.join(f'0x{a:04X}' for a in addrs)})",
        )
        return {addr: resp[i] for i, addr in enumerate(addrs) if i < len(resp)}

    def write_register(self, addr_vals: list[tuple[int, int]]) -> None:
        params = b"".join(struct.pack(">HB", a & 0xFFFF, v & 0xFF) for a, v in addr_vals)
        self.send_command(
            CMD_WRITE_REGISTER,
            params,
            log_summary=f"WriteRegister ({', '.join(f'0x{a:04X}=0x{v:02X}' for a, v in addr_vals)})",
        )

    def read_gpio(self) -> dict[str, int]:
        resp = self.send_command(CMD_READ_GPIO, log_summary="ReadGPIO")
        if len(resp) < 3:
            raise PN532Error("Short ReadGPIO response")
        return {"p3": resp[0], "p7": resp[1], "i0i1": resp[2]}

    def write_gpio(self, p3: int | None = None, p7: int | None = None) -> None:
        p3_byte = (0x80 | (p3 & 0x3F)) if p3 is not None else 0x00
        p7_byte = (0x80 | (p7 & 0x06)) if p7 is not None else 0x00
        self.send_command(
            CMD_WRITE_GPIO,
            bytes([p3_byte, p7_byte]),
            log_summary=f"WriteGPIO (P3=0x{p3_byte:02X}, P7=0x{p7_byte:02X})",
        )

    def set_serial_baud_rate(self, baudrate: int) -> None:
        if baudrate not in BAUD_RATE_CODES:
            raise ValueError(f"Unsupported baud rate: {baudrate}")
        code = BAUD_RATE_CODES[baudrate]
        self.send_command(CMD_SET_SERIAL_BAUD_RATE, bytes([code]), log_summary=f"SetSerialBaudRate ({baudrate})")
        self.send_ack()
        time.sleep(0.02)
        if hasattr(self._ser, "baudrate"):
            self._ser.baudrate = baudrate
        self.baudrate = baudrate

    def set_parameters(self, flags: int) -> None:
        self.send_command(CMD_SET_PARAMETERS, bytes([flags & 0xFF]), log_summary=f"SetParameters (0x{flags:02X})")

    def sam_configuration(self, mode: int = 0x01, timeout: int = 0x14, irq: int = 0x01) -> None:
        params = bytes([mode]) if mode == 0x01 and timeout is None else bytes([mode, timeout, irq])
        self.send_command(CMD_SAM_CONFIGURATION, params, log_summary=f"SAMConfiguration (mode=0x{mode:02X})")

    def power_down(self, wakeup_enable: int = 0x10, generate_irq: int | None = None) -> int:
        params = bytes([wakeup_enable]) if generate_irq is None else bytes([wakeup_enable, generate_irq])
        resp = self.send_command(CMD_POWER_DOWN, params, log_summary=f"PowerDown (wakeup=0x{wakeup_enable:02X})")
        return resp[0] if resp else 0

    # -------------------------------------------------------------------------
    # RF Communication Commands
    # -------------------------------------------------------------------------

    def rf_configuration(self, cfg_item: int, cfg_data: bytes) -> None:
        self.send_command(
            CMD_RF_CONFIGURATION,
            bytes([cfg_item]) + cfg_data,
            log_summary=f"RFConfiguration (item=0x{cfg_item:02X}, data={fmt_hex(cfg_data)})",
        )
        if cfg_item == 0x01 and cfg_data:
            self.rf_field_on = bool(cfg_data[0] & 0x01)

    def set_rf_field(self, on: bool, auto_rfca: bool = False) -> None:
        val = (0x02 if auto_rfca else 0x00) | (0x01 if on else 0x00)
        self.rf_configuration(0x01, bytes([val]))

    def set_max_retries(self, atr: int = 0xFF, psl: int = 0x01, passive_activation: int = 0x20) -> None:
        self.rf_configuration(0x05, bytes([atr & 0xFF, psl & 0xFF, passive_activation & 0xFF]))

    def rf_regulation_test(self, tx_mode: int) -> None:
        self.send_command(
            CMD_RF_REGULATION_TEST,
            bytes([tx_mode & 0xFF]),
            expect_response=False,
            log_summary=f"RFRegulationTest (tx_mode=0x{tx_mode:02X})",
        )

    # -------------------------------------------------------------------------
    # Initiator Commands
    # -------------------------------------------------------------------------

    def in_list_passive_target(
        self,
        max_tg: int = 1,
        br_ty: int = 0x00,
        initiator_data: bytes = b"",
        timeout: float = 1.0,
    ) -> list[dict[str, Any]]:
        params = bytes([max_tg, br_ty]) + initiator_data
        resp = self.send_command(
            CMD_IN_LIST_PASSIVE_TARGET,
            params,
            timeout=timeout,
            log_summary=f"InListPassiveTarget (BrTy=0x{br_ty:02X})",
            category="tag",
        )
        if not resp or resp[0] == 0:
            return []
        nb_tg = resp[0]
        targets: list[dict[str, Any]] = []
        pos = 1
        for _ in range(nb_tg):
            if pos >= len(resp):
                break
            if br_ty == 0x00:  # ISO14443-A
                tg = resp[pos]
                atqa = resp[pos + 1 : pos + 3]
                sak = resp[pos + 3]
                uid_len = resp[pos + 4]
                uid = resp[pos + 5 : pos + 5 + uid_len]
                pos += 5 + uid_len
                ats = b""
                if pos < len(resp) and (sak & 0x20):
                    ats_len = resp[pos]
                    ats = resp[pos : pos + ats_len]
                    pos += ats_len
                targets.append({
                    "tg": tg,
                    "protocol": "ISO14443-A",
                    "atqa": atqa,
                    "sak": sak,
                    "uid": uid,
                    "ats": ats,
                })
            elif br_ty in (0x01, 0x02):  # FeliCa 212/424
                tg = resp[pos]
                pol_len = resp[pos + 1]
                pol_res = resp[pos + 1 : pos + 1 + pol_len]
                pos += 1 + pol_len
                targets.append({
                    "tg": tg,
                    "protocol": "FeliCa 212k" if br_ty == 0x01 else "FeliCa 424k",
                    "uid": pol_res[2:10] if len(pol_res) >= 10 else pol_res,
                    "pmm": pol_res[10:18] if len(pol_res) >= 18 else b"",
                    "raw": pol_res,
                })
            elif br_ty == 0x03:  # ISO14443-B
                tg = resp[pos]
                atqb = resp[pos + 1 : pos + 13]
                pos += 13
                attrib_len = resp[pos] if pos < len(resp) else 0
                attrib = resp[pos + 1 : pos + 1 + attrib_len]
                pos += 1 + attrib_len
                targets.append({
                    "tg": tg,
                    "protocol": "ISO14443-B",
                    "uid": atqb[1:5] if len(atqb) >= 5 else atqb,
                    "atqb": atqb,
                    "attrib": attrib,
                })
            elif br_ty == 0x04:  # Jewel / Topaz
                tg = resp[pos]
                atqa = resp[pos + 1 : pos + 3]
                uid = resp[pos + 3 : pos + 7]
                pos += 7
                targets.append({
                    "tg": tg,
                    "protocol": "Jewel/Topaz",
                    "atqa": atqa,
                    "uid": uid,
                })
            else:
                targets.append({"tg": resp[pos], "protocol": f"BrTy 0x{br_ty:02X}", "raw": resp[pos:]})
                break
        return targets

    def in_auto_poll(
        self,
        poll_nr: int = 1,
        period: int = 1,
        types: bytes = b"\x00",
        timeout: float = 2.0,
    ) -> list[dict[str, Any]]:
        resp = self.send_command(
            CMD_IN_AUTO_POLL,
            bytes([poll_nr, period]) + types,
            timeout=timeout,
            log_summary=f"InAutoPoll (types={fmt_hex(types)})",
            category="tag",
        )
        if not resp or resp[0] == 0:
            return []
        nb_tg = resp[0]
        pos = 1
        results = []
        for _ in range(nb_tg):
            if pos + 2 > len(resp):
                break
            tg_type = resp[pos]
            ln = resp[pos + 1]
            data = resp[pos + 2 : pos + 2 + ln]
            pos += 2 + ln
            results.append({"type": tg_type, "data": data})
        return results

    def in_data_exchange(self, tg: int, data: bytes, timeout: float = 1.0) -> tuple[int, bytes]:
        resp = self.send_command(
            CMD_IN_DATA_EXCHANGE,
            bytes([tg]) + data,
            timeout=timeout,
            log_summary=f"InDataExchange (tg={tg}, {fmt_hex(data[:6])}{'...' if len(data) > 6 else ''})",
            category="tag",
        )
        if not resp:
            raise PN532Error("Empty InDataExchange response")
        status = resp[0] & 0x3F
        return status, resp[1:]

    def in_communicate_thru(self, data: bytes, timeout: float = 1.0) -> tuple[int, bytes]:
        resp = self.send_command(
            CMD_IN_COMMUNICATE_THRU,
            data,
            timeout=timeout,
            log_summary=f"InCommunicateThru ({fmt_hex(data[:8])})",
            category="tag",
        )
        if not resp:
            raise PN532Error("Empty InCommunicateThru response")
        status = resp[0] & 0x3F
        return status, resp[1:]

    def in_jump_for_dep(
        self,
        act_pass: int = 0x01,
        br: int = 0x02,
        next_flags: int = 0x00,
        passive_data: bytes = b"",
        nfcid3: bytes = b"",
        gi: bytes = b"",
        timeout: float = 2.0,
    ) -> bytes:
        params = bytes([act_pass, br, next_flags]) + passive_data + nfcid3 + gi
        return self.send_command(CMD_IN_JUMP_FOR_DEP, params, timeout=timeout, log_summary="InJumpForDEP")

    def in_jump_for_psl(
        self,
        act_pass: int = 0x01,
        br: int = 0x02,
        next_flags: int = 0x00,
        passive_data: bytes = b"",
        nfcid3: bytes = b"",
        gi: bytes = b"",
        timeout: float = 2.0,
    ) -> bytes:
        params = bytes([act_pass, br, next_flags]) + passive_data + nfcid3 + gi
        return self.send_command(CMD_IN_JUMP_FOR_PSL, params, timeout=timeout, log_summary="InJumpForPSL")

    def in_atr(self, tg: int, next_flags: int = 0x00, nfcid3: bytes = b"", gi: bytes = b"") -> bytes:
        return self.send_command(CMD_IN_ATR, bytes([tg, next_flags]) + nfcid3 + gi, log_summary=f"InATR (tg={tg})")

    def in_psl(self, tg: int, br_it: int, br_ti: int) -> int:
        resp = self.send_command(CMD_IN_PSL, bytes([tg, br_it, br_ti]), log_summary=f"InPSL (tg={tg})")
        return resp[0] if resp else 0

    def in_select(self, tg: int) -> int:
        resp = self.send_command(CMD_IN_SELECT, bytes([tg]), log_summary=f"InSelect (tg={tg})")
        return resp[0] if resp else 0

    def in_deselect(self, tg: int = 0) -> int:
        resp = self.send_command(CMD_IN_DESELECT, bytes([tg]), log_summary=f"InDeselect (tg={tg})")
        return resp[0] if resp else 0

    def in_release(self, tg: int = 0) -> int:
        resp = self.send_command(CMD_IN_RELEASE, bytes([tg]), log_summary=f"InRelease (tg={tg})")
        return resp[0] if resp else 0

    # -------------------------------------------------------------------------
    # Target / Card Emulation Commands
    # -------------------------------------------------------------------------

    def tg_init_as_target(
        self,
        mode: int = 0x05,
        mifare_params: bytes = bytes([0x04, 0x00, 0x12, 0x34, 0x56, 0x20]),
        felica_params: bytes = bytes(
            [0x01, 0xFE, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7]
            + [0xC0, 0xC1, 0xC2, 0xC3, 0xC4, 0xC5, 0xC6, 0xC7]
            + [0xFF, 0xFF]
        ),
        nfcid3t: bytes = bytes([0xAA, 0x99, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11]),
        general_bytes: bytes = b"",
        historical_bytes: bytes = b"",
        timeout: float = 5.0,
    ) -> dict[str, Any]:
        params = (
            bytes([mode])
            + mifare_params[:6].ljust(6, b"\x00")
            + felica_params[:18].ljust(18, b"\x00")
            + nfcid3t[:10].ljust(10, b"\x00")
            + bytes([len(general_bytes)])
            + general_bytes
            + bytes([len(historical_bytes)])
            + historical_bytes
        )
        resp = self.send_command(
            CMD_TG_INIT_AS_TARGET,
            params,
            timeout=timeout,
            log_summary=f"TgInitAsTarget (mode=0x{mode:02X}, SAK=0x{mifare_params[5]:02X})",
            category="emulation",
        )
        if not resp:
            raise PN532Error("Empty TgInitAsTarget response")
        return {"mode": resp[0], "initiator_cmd": resp[1:]}

    def tg_set_general_bytes(self, general_bytes: bytes) -> int:
        resp = self.send_command(CMD_TG_SET_GENERAL_BYTES, general_bytes, log_summary="TgSetGeneralBytes", category="emulation")
        return resp[0] if resp else 0

    def tg_get_data(self, timeout: float = 2.0) -> tuple[int, bytes]:
        resp = self.send_command(CMD_TG_GET_DATA, timeout=timeout, log_summary="TgGetData", category="emulation")
        if not resp:
            raise PN532Error("Empty TgGetData response")
        return resp[0] & 0x3F, resp[1:]

    def tg_set_data(self, data: bytes, timeout: float = 2.0) -> int:
        resp = self.send_command(
            CMD_TG_SET_DATA,
            data,
            timeout=timeout,
            log_summary=f"TgSetData ({fmt_hex(data[:8])}{'...' if len(data) > 8 else ''})",
            category="emulation",
        )
        return (resp[0] & 0x3F) if resp else 0

    def tg_set_meta_data(self, data: bytes, timeout: float = 2.0) -> int:
        resp = self.send_command(CMD_TG_SET_META_DATA, data, timeout=timeout, log_summary="TgSetMetaData", category="emulation")
        return (resp[0] & 0x3F) if resp else 0

    def tg_get_initiator_command(self, timeout: float = 2.0) -> tuple[int, bytes]:
        resp = self.send_command(CMD_TG_GET_INITIATOR_COMMAND, timeout=timeout, log_summary="TgGetInitiatorCommand", category="emulation")
        if not resp:
            raise PN532Error("Empty TgGetInitiatorCommand response")
        return resp[0] & 0x3F, resp[1:]

    def tg_response_to_initiator(self, data: bytes, timeout: float = 2.0) -> int:
        resp = self.send_command(CMD_TG_RESPONSE_TO_INITIATOR, data, timeout=timeout, log_summary="TgResponseToInitiator", category="emulation")
        return (resp[0] & 0x3F) if resp else 0

    def tg_get_target_status(self) -> dict[str, int]:
        resp = self.send_command(CMD_TG_GET_TARGET_STATUS, log_summary="TgGetTargetStatus", category="emulation")
        if len(resp) < 2:
            raise PN532Error("Short TgGetTargetStatus response")
        return {"state": resp[0], "br_rx": (resp[1] >> 4) & 0x07, "br_tx": resp[1] & 0x07}


# =============================================================================
# 4. PURE-PYTHON NDEF ENCODER / DECODER (ALL 14 NFC TOOLS RECORD TYPES)
# =============================================================================

TNF_EMPTY = 0x00
TNF_WELL_KNOWN = 0x01
TNF_MIME = 0x02
TNF_ABSOLUTE_URI = 0x03
TNF_EXTERNAL = 0x04
TNF_UNKNOWN = 0x05
TNF_UNCHANGED = 0x06

WIFI_AUTH_MAP = {
    "open": 0x0001,
    "wpa_personal": 0x0002,
    "shared": 0x0004,
    "wpa_enterprise": 0x0008,
    "wpa2_enterprise": 0x0010,
    "wpa2_personal": 0x0020,
    "wpa_wpa2_personal": 0x0022,
}
WIFI_AUTH_REV = {v: k for k, v in WIFI_AUTH_MAP.items()}

WIFI_ENC_MAP = {
    "none": 0x0001,
    "wep": 0x0002,
    "tkip": 0x0004,
    "aes": 0x0008,
    "aes_tkip": 0x000C,
}
WIFI_ENC_REV = {v: k for k, v in WIFI_ENC_MAP.items()}


@dataclasses.dataclass
class RawNdefRecord:
    tnf: int
    type_bytes: bytes
    payload: bytes
    rec_id: bytes = b""


def encode_raw_ndef_message(records: list[RawNdefRecord]) -> bytes:
    if not records:
        return b""
    out = bytearray()
    total = len(records)
    for i, rec in enumerate(records):
        flags = rec.tnf & 0x07
        if i == 0:
            flags |= 0x80  # MB
        if i == total - 1:
            flags |= 0x40  # ME
        sr = len(rec.payload) <= 255
        if sr:
            flags |= 0x10  # SR
        if rec.rec_id:
            flags |= 0x08  # IL
        out.append(flags)
        out.append(len(rec.type_bytes))
        if sr:
            out.append(len(rec.payload))
        else:
            out.extend(struct.pack(">I", len(rec.payload)))
        if rec.rec_id:
            out.append(len(rec.rec_id))
        out.extend(rec.type_bytes)
        out.extend(rec.rec_id)
        out.extend(rec.payload)
    return bytes(out)


def decode_raw_ndef_message(data: bytes) -> list[RawNdefRecord]:
    records: list[RawNdefRecord] = []
    pos = 0
    n = len(data)
    while pos < n:
        flags = data[pos]
        pos += 1
        me = bool(flags & 0x40)
        sr = bool(flags & 0x10)
        il = bool(flags & 0x08)
        tnf = flags & 0x07

        if pos >= n:
            break
        type_len = data[pos]
        pos += 1

        if sr:
            if pos >= n:
                break
            payload_len = data[pos]
            pos += 1
        else:
            if pos + 4 > n:
                break
            payload_len = struct.unpack(">I", data[pos : pos + 4])[0]
            pos += 4

        id_len = 0
        if il:
            if pos >= n:
                break
            id_len = data[pos]
            pos += 1

        type_bytes = data[pos : pos + type_len]
        pos += type_len
        rec_id = data[pos : pos + id_len]
        pos += id_len
        payload = data[pos : pos + payload_len]
        pos += payload_len

        records.append(RawNdefRecord(tnf=tnf, type_bytes=type_bytes, payload=payload, rec_id=rec_id))
        if me:
            break
    return records


def wrap_ndef_tlv(ndef_bytes: bytes) -> bytes:
    """Wrap an NDEF message in NFC Forum Type 2 TLV (0x03 ... 0xFE)."""
    ln = len(ndef_bytes)
    if ln < 0xFF:
        hdr = bytes([0x03, ln])
    else:
        hdr = bytes([0x03, 0xFF, (ln >> 8) & 0xFF, ln & 0xFF])
    return hdr + ndef_bytes + bytes([0xFE])


def unwrap_ndef_tlv(mem: bytes) -> bytes:
    """Extract the first NDEF Message TLV (0x03) payload from Type 2 user memory."""
    pos = 0
    n = len(mem)
    while pos < n:
        t = mem[pos]
        pos += 1
        if t == 0x00:  # NULL TLV
            continue
        if t == 0xFE:  # Terminator TLV
            break
        if pos >= n:
            break
        ln = mem[pos]
        pos += 1
        if ln == 0xFF:
            if pos + 2 > n:
                break
            ln = (mem[pos] << 8) | mem[pos + 1]
            pos += 2
        val = mem[pos : pos + ln]
        pos += ln
        if t == 0x03:
            return val
    return b""


def _encode_uri_payload(full_uri: str) -> bytes:
    best_code = 0
    best_len = 0
    for code, prefix in enumerate(URI_PREFIXES):
        if code > 0 and full_uri.startswith(prefix) and len(prefix) > best_len:
            best_code = code
            best_len = len(prefix)
    rest = full_uri[best_len:].encode("utf-8")
    return bytes([best_code]) + rest


def _decode_uri_payload(payload: bytes) -> tuple[int, str, str]:
    if not payload:
        return 0, "", ""
    code = payload[0]
    prefix = URI_PREFIXES[code] if code < len(URI_PREFIXES) else ""
    rest = payload[1:].decode("utf-8", errors="replace")
    return code, prefix, prefix + rest


def _encode_wifi_wsc(rec: dict[str, Any]) -> bytes:
    def tlv(attr_id: int, val: bytes) -> bytes:
        return struct.pack(">HH", attr_id, len(val)) + val

    ssid = (rec.get("ssid") or "").encode("utf-8")
    key = (rec.get("password") or "").encode("utf-8")
    auth = WIFI_AUTH_MAP.get(rec.get("auth", "wpa2_personal"), 0x0020)
    enc = WIFI_ENC_MAP.get(rec.get("encryption", "aes"), 0x0008)
    mac_str = rec.get("mac") or "FF:FF:FF:FF:FF:FF"
    try:
        mac = parse_hex_str(mac_str)
        if len(mac) != 6:
            mac = b"\xff" * 6
    except ValueError:
        mac = b"\xff" * 6

    cred = (
        tlv(0x1026, b"\x01")  # Network Index
        + tlv(0x1045, ssid)  # SSID
        + tlv(0x1003, struct.pack(">H", auth))  # Authentication Type
        + tlv(0x100F, struct.pack(">H", enc))  # Encryption Type
        + tlv(0x1027, key)  # Network Key
        + tlv(0x1020, mac)  # MAC Address
    )
    return tlv(0x100E, cred)


def _decode_wifi_wsc(payload: bytes) -> dict[str, Any]:
    out: dict[str, Any] = {"ssid": "", "password": "", "auth": "wpa2_personal", "encryption": "aes", "mac": ""}

    def parse_tlvs(buf: bytes) -> None:
        pos = 0
        while pos + 4 <= len(buf):
            attr, ln = struct.unpack(">HH", buf[pos : pos + 4])
            val = buf[pos + 4 : pos + 4 + ln]
            pos += 4 + ln
            if attr == 0x100E:
                parse_tlvs(val)
            elif attr == 0x1045:
                out["ssid"] = val.decode("utf-8", errors="replace")
            elif attr == 0x1027:
                out["password"] = val.decode("utf-8", errors="replace")
            elif attr == 0x1003 and len(val) == 2:
                out["auth"] = WIFI_AUTH_REV.get(struct.unpack(">H", val)[0], "wpa2_personal")
            elif attr == 0x100F and len(val) == 2:
                out["encryption"] = WIFI_ENC_REV.get(struct.unpack(">H", val)[0], "aes")
            elif attr == 0x1020 and len(val) == 6:
                out["mac"] = ":".join(f"{b:02X}" for b in val)

    parse_tlvs(payload)
    return out


def _encode_vcard(rec: dict[str, Any]) -> bytes:
    lines = ["BEGIN:VCARD", "VERSION:3.0"]
    if rec.get("name"):
        lines.append(f"FN:{rec['name']}")
        lines.append(f"N:;{rec['name']};;;")
    if rec.get("org"):
        lines.append(f"ORG:{rec['org']}")
    if rec.get("title"):
        lines.append(f"TITLE:{rec['title']}")
    if rec.get("phone"):
        lines.append(f"TEL:{rec['phone']}")
    if rec.get("email"):
        lines.append(f"EMAIL:{rec['email']}")
    if rec.get("url"):
        lines.append(f"URL:{rec['url']}")
    if rec.get("address"):
        lines.append(f"ADR:;;{rec['address']};;;;")
    if rec.get("note"):
        lines.append(f"NOTE:{rec['note']}")
    lines.append("END:VCARD")
    return "\r\n".join(lines).encode("utf-8")


def _decode_vcard(payload: bytes) -> dict[str, Any]:
    text = payload.decode("utf-8", errors="replace")
    out = {"name": "", "org": "", "title": "", "phone": "", "email": "", "url": "", "address": "", "note": ""}
    for line in text.splitlines():
        if ":" not in line:
            continue
        k, v = line.split(":", 1)
        key = k.split(";")[0].upper().strip()
        val = v.strip()
        if key == "FN":
            out["name"] = val
        elif key == "ORG":
            out["org"] = val
        elif key == "TITLE":
            out["title"] = val
        elif key == "TEL" and not out["phone"]:
            out["phone"] = val
        elif key == "EMAIL" and not out["email"]:
            out["email"] = val
        elif key == "URL":
            out["url"] = val
        elif key == "ADR":
            out["address"] = val.replace(";", " ").strip()
        elif key == "NOTE":
            out["note"] = val
    return out


def _encode_bluetooth_oob(rec: dict[str, Any]) -> bytes:
    mac = parse_hex_str(rec.get("mac", "00:00:00:00:00:00"))
    if len(mac) != 6:
        raise ValueError("Bluetooth MAC must be 6 bytes (e.g. AA:BB:CC:DD:EE:FF)")
    body = bytearray(reversed(mac))  # Bluetooth OOB stores MAC little-endian
    name = (rec.get("name") or "").encode("utf-8")
    if name:
        body.append(len(name) + 1)
        body.append(0x09)  # Complete Local Name
        body.extend(name)
    cod = rec.get("cod", "").strip()
    if cod:
        cod_b = parse_hex_str(cod)
        if len(cod_b) == 3:
            body.append(4)
            body.append(0x0D)  # Class of Device
            body.extend(cod_b)
    total_len = len(body) + 2
    return struct.pack("<H", total_len) + bytes(body)


def _decode_bluetooth_oob(payload: bytes) -> dict[str, Any]:
    out = {"mac": "", "name": "", "cod": ""}
    if len(payload) < 8:
        return out
    mac = bytes(reversed(payload[2:8]))
    out["mac"] = ":".join(f"{b:02X}" for b in mac)
    pos = 8
    while pos < len(payload):
        ln = payload[pos]
        if ln == 0 or pos + 1 + ln > len(payload):
            break
        eir_type = payload[pos + 1]
        eir_val = payload[pos + 2 : pos + 1 + ln]
        pos += 1 + ln
        if eir_type in (0x08, 0x09):
            out["name"] = eir_val.decode("utf-8", errors="replace")
        elif eir_type == 0x0D:
            out["cod"] = eir_val.hex().upper()
    return out


def encode_record_dict(rec: dict[str, Any]) -> RawNdefRecord:
    """Convert a UI record dict into a RawNdefRecord."""
    kind = rec.get("kind", "text")
    rec_id = (rec.get("id") or "").encode("utf-8") if rec.get("id") else b""

    if kind == "text":
        lang = (rec.get("lang") or "en").encode("ascii", errors="ignore")[:63]
        enc = rec.get("encoding", "utf-8")
        if enc == "utf-16":
            status = 0x80 | len(lang)
            text_bytes = (rec.get("text") or "").encode("utf-16")
        else:
            status = len(lang)
            text_bytes = (rec.get("text") or "").encode("utf-8")
        return RawNdefRecord(TNF_WELL_KNOWN, b"T", bytes([status]) + lang + text_bytes, rec_id)

    if kind == "uri":
        prefix = rec.get("prefix", "")
        uri = rec.get("uri", "")
        full = uri if (not prefix or uri.startswith(prefix)) else (prefix + uri)
        return RawNdefRecord(TNF_WELL_KNOWN, b"U", _encode_uri_payload(full), rec_id)

    if kind == "smart_poster":
        sub_recs: list[RawNdefRecord] = []
        if rec.get("uri"):
            sub_recs.append(RawNdefRecord(TNF_WELL_KNOWN, b"U", _encode_uri_payload(rec["uri"])))
        if rec.get("title"):
            lang = (rec.get("lang") or "en").encode("ascii", errors="ignore")[:63]
            sub_recs.append(RawNdefRecord(TNF_WELL_KNOWN, b"T", bytes([len(lang)]) + lang + rec["title"].encode("utf-8")))
        action = rec.get("action")
        if action in (0, 1, 2, "0", "1", "2"):
            sub_recs.append(RawNdefRecord(TNF_WELL_KNOWN, b"act", bytes([int(action)])))
        if rec.get("mime_type"):
            sub_recs.append(RawNdefRecord(TNF_WELL_KNOWN, b"t", rec["mime_type"].encode("utf-8")))
        return RawNdefRecord(TNF_WELL_KNOWN, b"Sp", encode_raw_ndef_message(sub_recs), rec_id)

    if kind == "wifi":
        return RawNdefRecord(TNF_MIME, b"application/vnd.wfa.wsc", _encode_wifi_wsc(rec), rec_id)

    if kind == "vcard":
        return RawNdefRecord(TNF_MIME, b"text/vcard", _encode_vcard(rec), rec_id)

    if kind == "email":
        to = rec.get("to", "").strip()
        q = {}
        if rec.get("subject"):
            q["subject"] = rec["subject"]
        if rec.get("body"):
            q["body"] = rec["body"]
        uri = f"mailto:{to}" + (f"?{urllib.parse.urlencode(q)}" if q else "")
        return RawNdefRecord(TNF_WELL_KNOWN, b"U", _encode_uri_payload(uri), rec_id)

    if kind == "tel":
        num = rec.get("number", "").strip()
        return RawNdefRecord(TNF_WELL_KNOWN, b"U", _encode_uri_payload(f"tel:{num}"), rec_id)

    if kind == "sms":
        num = rec.get("number", "").strip()
        body = rec.get("body", "")
        uri = f"sms:{num}" + (f"?body={urllib.parse.quote(body)}" if body else "")
        return RawNdefRecord(TNF_WELL_KNOWN, b"U", _encode_uri_payload(uri), rec_id)

    if kind == "geo":
        lat = str(rec.get("lat", "0")).strip()
        lon = str(rec.get("lon", "0")).strip()
        query = rec.get("query", "").strip()
        uri = f"geo:{lat},{lon}" + (f"?q={urllib.parse.quote(query)}" if query else "")
        return RawNdefRecord(TNF_WELL_KNOWN, b"U", _encode_uri_payload(uri), rec_id)

    if kind == "bluetooth":
        return RawNdefRecord(TNF_MIME, b"application/vnd.bluetooth.ep.oob", _encode_bluetooth_oob(rec), rec_id)

    if kind == "aar":
        pkg = (rec.get("package") or "").strip().encode("utf-8")
        return RawNdefRecord(TNF_EXTERNAL, b"android.com:pkg", pkg, rec_id)

    if kind == "mime":
        mime_type = (rec.get("mime_type") or "text/plain").encode("utf-8")
        if rec.get("as_hex"):
            payload = parse_hex_str(rec.get("payload", ""))
        else:
            payload = (rec.get("payload") or "").encode("utf-8")
        return RawNdefRecord(TNF_MIME, mime_type, payload, rec_id)

    if kind == "external":
        ext_type = (rec.get("ext_type") or "example.com:custom").encode("utf-8")
        if rec.get("as_hex"):
            payload = parse_hex_str(rec.get("payload", ""))
        else:
            payload = (rec.get("payload") or "").encode("utf-8")
        return RawNdefRecord(TNF_EXTERNAL, ext_type, payload, rec_id)

    # Raw / Empty / Unknown
    tnf = int(rec.get("tnf", TNF_EMPTY))
    type_bytes = (rec.get("type_str") or "").encode("utf-8")
    payload = parse_hex_str(rec.get("payload_hex", "")) if rec.get("payload_hex") else (rec.get("payload") or "").encode("utf-8")
    return RawNdefRecord(tnf, type_bytes, payload, rec_id)


def decode_record_to_dict(rec: RawNdefRecord) -> dict[str, Any]:
    """Decode a RawNdefRecord into a rich UI-friendly dict."""
    base = {
        "tnf": rec.tnf,
        "type_str": rec.type_bytes.decode("utf-8", errors="replace"),
        "id": rec.rec_id.decode("utf-8", errors="replace"),
        "raw_hex": fmt_hex(rec.payload),
        "byte_len": len(rec.payload),
    }

    if rec.tnf == TNF_WELL_KNOWN and rec.type_bytes == b"T" and rec.payload:
        status = rec.payload[0]
        is_utf16 = bool(status & 0x80)
        lang_len = status & 0x3F
        lang = rec.payload[1 : 1 + lang_len].decode("ascii", errors="replace")
        text = rec.payload[1 + lang_len :].decode("utf-16" if is_utf16 else "utf-8", errors="replace")
        return {**base, "kind": "text", "lang": lang, "encoding": "utf-16" if is_utf16 else "utf-8", "text": text, "summary": text}

    if rec.tnf == TNF_WELL_KNOWN and rec.type_bytes == b"U":
        code, prefix, full = _decode_uri_payload(rec.payload)
        if full.startswith("mailto:"):
            parsed = urllib.parse.urlparse(full)
            qs = urllib.parse.parse_qs(parsed.query)
            return {
                **base,
                "kind": "email",
                "to": parsed.path,
                "subject": qs.get("subject", [""])[0],
                "body": qs.get("body", [""])[0],
                "summary": full,
            }
        if full.startswith("tel:"):
            num = full[4:]
            return {**base, "kind": "tel", "number": num, "summary": full}
        if full.startswith("sms:"):
            parsed = urllib.parse.urlparse(full)
            qs = urllib.parse.parse_qs(parsed.query)
            return {**base, "kind": "sms", "number": parsed.path, "body": qs.get("body", [""])[0], "summary": full}
        if full.startswith("geo:"):
            parsed = urllib.parse.urlparse(full)
            coords = parsed.path.split(",")
            qs = urllib.parse.parse_qs(parsed.query)
            return {
                **base,
                "kind": "geo",
                "lat": coords[0] if len(coords) > 0 else "",
                "lon": coords[1] if len(coords) > 1 else "",
                "query": qs.get("q", [""])[0],
                "summary": full,
            }
        return {**base, "kind": "uri", "prefix": prefix, "uri": full[len(prefix) :], "full_uri": full, "summary": full}

    if rec.tnf == TNF_WELL_KNOWN and rec.type_bytes == b"Sp":
        sub = decode_raw_ndef_message(rec.payload)
        sp: dict[str, Any] = {**base, "kind": "smart_poster", "uri": "", "title": "", "lang": "en", "action": "", "mime_type": ""}
        for sr in sub:
            if sr.tnf == TNF_WELL_KNOWN and sr.type_bytes == b"U":
                _, _, sp["uri"] = _decode_uri_payload(sr.payload)
            elif sr.tnf == TNF_WELL_KNOWN and sr.type_bytes == b"T" and sr.payload:
                ll = sr.payload[0] & 0x3F
                sp["lang"] = sr.payload[1 : 1 + ll].decode("ascii", errors="replace")
                sp["title"] = sr.payload[1 + ll :].decode("utf-8", errors="replace")
            elif sr.tnf == TNF_WELL_KNOWN and sr.type_bytes == b"act" and sr.payload:
                sp["action"] = str(sr.payload[0])
            elif sr.tnf == TNF_WELL_KNOWN and sr.type_bytes == b"t":
                sp["mime_type"] = sr.payload.decode("utf-8", errors="replace")
        sp["summary"] = f"{sp['title']} — {sp['uri']}".strip(" —")
        return sp

    if rec.tnf == TNF_MIME:
        mt = rec.type_bytes.decode("utf-8", errors="replace").lower()
        if mt == "application/vnd.wfa.wsc":
            w = _decode_wifi_wsc(rec.payload)
            return {**base, "kind": "wifi", **w, "summary": f"SSID: {w['ssid']} ({w['auth']})"}
        if mt in ("text/vcard", "text/x-vcard"):
            v = _decode_vcard(rec.payload)
            return {**base, "kind": "vcard", **v, "summary": v["name"] or v["email"] or v["phone"] or "vCard"}
        if mt == "application/vnd.bluetooth.ep.oob":
            b = _decode_bluetooth_oob(rec.payload)
            return {**base, "kind": "bluetooth", **b, "summary": f"{b['name']} ({b['mac']})".strip()}
        try:
            text_val = rec.payload.decode("utf-8")
            as_hex = False
        except UnicodeDecodeError:
            text_val = fmt_hex(rec.payload)
            as_hex = True
        return {**base, "kind": "mime", "mime_type": rec.type_bytes.decode("utf-8", errors="replace"), "payload": text_val, "as_hex": as_hex, "summary": f"{mt}: {text_val[:60]}"}

    if rec.tnf == TNF_EXTERNAL:
        et = rec.type_bytes.decode("utf-8", errors="replace")
        if et == "android.com:pkg":
            pkg = rec.payload.decode("utf-8", errors="replace")
            return {**base, "kind": "aar", "package": pkg, "summary": f"App: {pkg}"}
        try:
            text_val = rec.payload.decode("utf-8")
            as_hex = False
        except UnicodeDecodeError:
            text_val = fmt_hex(rec.payload)
            as_hex = True
        return {**base, "kind": "external", "ext_type": et, "payload": text_val, "as_hex": as_hex, "summary": f"{et}: {text_val[:60]}"}

    return {
        **base,
        "kind": "raw",
        "payload_hex": fmt_hex(rec.payload),
        "summary": f"TNF={rec.tnf} {base['type_str']} ({len(rec.payload)}B)",
    }


def encode_records(records: list[dict[str, Any]]) -> bytes:
    return encode_raw_ndef_message([encode_record_dict(r) for r in records])


def decode_records(ndef_bytes: bytes) -> list[dict[str, Any]]:
    if not ndef_bytes:
        return []
    return [decode_record_to_dict(r) for r in decode_raw_ndef_message(ndef_bytes)]


# =============================================================================
# 5. TAG MANAGER (READ, WRITE, CLONE, ERASE, PASSWORD, GUARDED LOCK)
# =============================================================================

class TagManager:
    """High-level tag operations built on PN532Driver."""

    def __init__(self, driver: PN532Driver):
        self.drv = driver
        self.last_read_tag: dict[str, Any] | None = None

    def _identify_type2_chip(self, tg: int, cc: bytes) -> tuple[str, dict[str, Any], bytes]:
        """Use GET_VERSION (0x60) to identify exact NTAG21x/Ultralight chip, fallback to CC."""
        version_bytes = b""
        try:
            st, resp = self.drv.in_data_exchange(tg, bytes([NTAG_CMD_GET_VERSION]))
            if st == 0 and len(resp) >= 8:
                version_bytes = resp[:8]
                prod_type = resp[2]
                storage = resp[6]
                if prod_type == 0x04:  # NTAG
                    if storage == 0x0F:
                        return "NTAG213", NTAG_PROFILES["NTAG213"], version_bytes
                    if storage == 0x11:
                        return "NTAG215", NTAG_PROFILES["NTAG215"], version_bytes
                    if storage == 0x13:
                        return "NTAG216", NTAG_PROFILES["NTAG216"], version_bytes
                elif prod_type == 0x03:  # Ultralight EV1
                    if storage == 0x0B:
                        return "MIFARE Ultralight EV1 (48B)", NTAG_PROFILES["MIFARE Ultralight EV1 (48B)"], version_bytes
                    if storage == 0x0E:
                        return "MIFARE Ultralight EV1 (128B)", NTAG_PROFILES["MIFARE Ultralight EV1 (128B)"], version_bytes
        except PN532Error:
            pass

        # Fallback to CC byte 2 (NDEF memory size = cc[2] * 8 bytes)
        if len(cc) >= 4 and cc[0] == 0xE1:
            size_b = cc[2]
            if size_b == 0x12:
                return "NTAG213", NTAG_PROFILES["NTAG213"], version_bytes
            if size_b == 0x3E:
                return "NTAG215", NTAG_PROFILES["NTAG215"], version_bytes
            if size_b == 0x6D:
                return "NTAG216", NTAG_PROFILES["NTAG216"], version_bytes
        return "MIFARE Ultralight", NTAG_PROFILES["MIFARE Ultralight"], version_bytes

    def _type2_read_pages(self, tg: int, start_page: int, end_page: int) -> dict[int, bytes]:
        pages: dict[int, bytes] = {}
        # Try FAST_READ in chunks of 32 pages first
        cur = start_page
        fast_ok = True
        while cur <= end_page and fast_ok:
            chunk_end = min(end_page, cur + 31)
            try:
                st, resp = self.drv.in_data_exchange(tg, bytes([NTAG_CMD_FAST_READ, cur, chunk_end]))
                if st == 0 and len(resp) >= (chunk_end - cur + 1) * 4:
                    for i in range(chunk_end - cur + 1):
                        pages[cur + i] = resp[i * 4 : (i + 1) * 4]
                    cur = chunk_end + 1
                    continue
            except PN532Error:
                pass
            fast_ok = False

        # Fallback to standard 4-page READ (0x30)
        while cur <= end_page:
            try:
                st, resp = self.drv.in_data_exchange(tg, bytes([MIFARE_CMD_READ, cur]))
                if st == 0 and len(resp) >= 16:
                    for i in range(4):
                        if cur + i <= end_page:
                            pages[cur + i] = resp[i * 4 : (i + 1) * 4]
                    cur += 4
                else:
                    break
            except PN532Error:
                break
        return pages

    def _type2_write_page(self, tg: int, page: int, data4: bytes) -> None:
        if len(data4) != 4:
            raise ValueError("Type 2 page write requires exactly 4 bytes")
        st, _ = self.drv.in_data_exchange(tg, bytes([MIFARE_CMD_UL_WRITE, page]) + data4)
        if st != 0:
            raise PN532Error(f"Page {page} write failed: {error_name(st)}", code=st)

    def _type2_pwd_auth(self, tg: int, pwd: bytes) -> bytes:
        if len(pwd) != 4:
            raise ValueError("NTAG password must be exactly 4 bytes")
        st, resp = self.drv.in_data_exchange(tg, bytes([NTAG_CMD_PWD_AUTH]) + pwd)
        if st != 0 or len(resp) < 2:
            raise PN532Error(f"Password authentication failed: {error_name(st)}", code=st)
        return resp[:2]

    def read_tag(self, password_hex: str = "", timeout: float = 2.0) -> dict[str, Any]:
        """Poll for a tag, identify it, read its memory & NDEF records."""
        targets = self.drv.in_list_passive_target(max_tg=1, br_ty=0x00, timeout=timeout)
        if not targets:
            # Also try FeliCa and Type B briefly
            for br_ty in (0x01, 0x03, 0x04):
                try:
                    targets = self.drv.in_list_passive_target(max_tg=1, br_ty=br_ty, timeout=0.3)
                    if targets:
                        break
                except PN532Error:
                    pass
        if not targets:
            raise PN532Error("No NFC tag detected — place a tag on the reader and try again")

        t = targets[0]
        tg = t["tg"]
        uid = t.get("uid", b"")
        sak = t.get("sak", 0)
        atqa = t.get("atqa", b"")
        protocol = t.get("protocol", "ISO14443-A")

        result: dict[str, Any] = {
            "protocol": protocol,
            "uid": fmt_hex(uid),
            "uid_compact": uid.hex().upper(),
            "atqa": fmt_hex(atqa),
            "sak": f"0x{sak:02X}",
            "chip": protocol,
            "family": "unknown",
            "user_bytes": 0,
            "used_bytes": 0,
            "writable": False,
            "locked": False,
            "password_protected": False,
            "auth0": None,
            "counter": None,
            "signature": "",
            "cc_hex": "",
            "ndef_hex": "",
            "records": [],
            "pages": [],
            "sectors": [],
            "timestamp": datetime.datetime.now().isoformat(timespec="seconds"),
        }

        if protocol == "ISO14443-A" and sak == 0x00:
            self._read_type2(tg, result, password_hex)
        elif protocol == "ISO14443-A" and (sak & 0x20):
            self._read_type4(tg, result)
        elif protocol == "ISO14443-A" and sak in (0x08, 0x18, 0x09, 0x28, 0x88):
            self._read_mifare_classic(tg, uid, sak, result)
        else:
            result["family"] = protocol

        self.last_read_tag = result
        self.drv.log.add(
            f"Read {result['chip']} (UID: {result['uid']}) — {len(result['records'])} NDEF record(s), {result['used_bytes']}/{result['user_bytes']}B",
            level="tag",
            category="tag",
            details={"uid": result["uid"], "chip": result["chip"], "record_count": len(result["records"])},
        )
        return result

    def _read_type2(self, tg: int, result: dict[str, Any], password_hex: str) -> None:
        result["family"] = "type2"
        if password_hex:
            pwd = parse_hex_str(password_hex)
            self._type2_pwd_auth(tg, pwd)

        # Read pages 0..3 first to inspect UID, static lock, and CC
        hdr_pages = self._type2_read_pages(tg, 0, 3)
        cc = hdr_pages.get(3, b"\x00\x00\x00\x00")
        result["cc_hex"] = fmt_hex(cc)

        chip_name, profile, ver_bytes = self._identify_type2_chip(tg, cc)
        result["chip"] = chip_name
        result["user_bytes"] = profile["user_bytes"]
        result["supports_pwd"] = profile["supports_pwd"]
        if ver_bytes:
            result["version_hex"] = fmt_hex(ver_bytes)

        all_pages = dict(hdr_pages)
        rest_pages = self._type2_read_pages(tg, 4, profile["total_pages"] - 1)
        all_pages.update(rest_pages)

        # Check static lock bytes (page 2 bytes 2..3) & CC read-only nibble
        p2 = all_pages.get(2, b"\x00\x00\x00\x00")
        static_locked = (p2[2] != 0x00) or (p2[3] != 0x00)
        cc_ro = len(cc) >= 4 and cc[0] == 0xE1 and (cc[3] & 0x0F) == 0x0F
        dyn_locked = False
        if profile["dyn_lock_page"] is not None and profile["dyn_lock_page"] in all_pages:
            dl = all_pages[profile["dyn_lock_page"]]
            dyn_locked = (dl[0] != 0x00) or (dl[1] != 0x00) or (dl[2] != 0x00)

        result["locked"] = static_locked or dyn_locked or cc_ro
        result["writable"] = not result["locked"]

        # Check password protection (AUTH0 in cfg0 page byte 3)
        if profile["cfg0_page"] is not None and profile["cfg0_page"] in all_pages:
            cfg0 = all_pages[profile["cfg0_page"]]
            auth0 = cfg0[3]
            result["auth0"] = auth0
            result["password_protected"] = auth0 < profile["total_pages"]

        # Optional NFC counter & ECC signature
        if profile["supports_pwd"]:
            try:
                st, cnt = self.drv.in_data_exchange(tg, bytes([NTAG_CMD_READ_CNT, 0x02]))
                if st == 0 and len(cnt) >= 3:
                    result["counter"] = cnt[0] | (cnt[1] << 8) | (cnt[2] << 16)
            except PN532Error:
                pass
            try:
                st, sig = self.drv.in_data_exchange(tg, bytes([NTAG_CMD_READ_SIG, 0x00]))
                if st == 0 and len(sig) >= 32:
                    result["signature"] = fmt_hex(sig[:32])
            except PN532Error:
                pass

        # Assemble user memory & decode NDEF
        user_mem = bytearray()
        for p in range(profile["user_start"], profile["user_end"] + 1):
            if p in all_pages:
                user_mem.extend(all_pages[p])
        ndef_bytes = unwrap_ndef_tlv(bytes(user_mem))
        result["ndef_hex"] = fmt_hex(ndef_bytes)
        result["used_bytes"] = len(ndef_bytes)
        result["records"] = decode_records(ndef_bytes)

        # Build color-coded page explorer list
        page_rows = []
        for p in range(profile["total_pages"]):
            data = all_pages.get(p)
            if p <= 1:
                region = "uid"
            elif p == 2:
                region = "lock"
            elif p == 3:
                region = "cc"
            elif profile["user_start"] <= p <= profile["user_end"]:
                region = "user"
            elif p == profile["dyn_lock_page"]:
                region = "lock"
            else:
                region = "config"
            ascii_str = "".join(chr(b) if 32 <= b < 127 else "." for b in data) if data else "????"
            page_rows.append({
                "page": p,
                "hex": fmt_hex(data) if data else "-- -- -- --",
                "ascii": ascii_str,
                "region": region,
            })
        result["pages"] = page_rows

    def _read_type4(self, tg: int, result: dict[str, Any]) -> None:
        result["family"] = "type4"
        result["chip"] = "ISO 14443-4 (Type 4 Tag)"
        # SELECT NDEF Tag Application (AID D2760000850101)
        st, resp = self.drv.in_data_exchange(
            tg, bytes.fromhex("00A4040007D276000085010100")
        )
        if st != 0 or not resp.endswith(b"\x90\x00"):
            return
        # SELECT CC (E103)
        st, resp = self.drv.in_data_exchange(tg, bytes.fromhex("00A4000C02E103"))
        if st != 0 or not resp.endswith(b"\x90\x00"):
            return
        st, cc = self.drv.in_data_exchange(tg, bytes.fromhex("00B000000F"))
        if st != 0 or len(cc) < 17 or not cc.endswith(b"\x90\x00"):
            return
        cc_data = cc[:-2]
        result["cc_hex"] = fmt_hex(cc_data)
        ndef_fid = cc_data[9:11]
        max_ndef = struct.unpack(">H", cc_data[11:13])[0]
        write_perm = cc_data[14]
        result["user_bytes"] = max_ndef
        result["writable"] = write_perm == 0x00
        result["locked"] = write_perm == 0xFF

        # SELECT NDEF file
        st, resp = self.drv.in_data_exchange(tg, bytes([0x00, 0xA4, 0x00, 0x0C, 0x02]) + ndef_fid)
        if st != 0 or not resp.endswith(b"\x90\x00"):
            return
        st, nlen_resp = self.drv.in_data_exchange(tg, bytes.fromhex("00B0000002"))
        if st != 0 or len(nlen_resp) < 4 or not nlen_resp.endswith(b"\x90\x00"):
            return
        nlen = struct.unpack(">H", nlen_resp[:2])[0]
        ndef_buf = bytearray()
        offset = 2
        while len(ndef_buf) < nlen:
            chunk = min(0x3B, nlen - len(ndef_buf))
            st, r = self.drv.in_data_exchange(
                tg, bytes([0x00, 0xB0, (offset >> 8) & 0xFF, offset & 0xFF, chunk])
            )
            if st != 0 or not r.endswith(b"\x90\x00"):
                break
            ndef_buf.extend(r[:-2])
            offset += len(r) - 2
        result["ndef_hex"] = fmt_hex(ndef_buf)
        result["used_bytes"] = len(ndef_buf)
        result["records"] = decode_records(bytes(ndef_buf))

    def _read_mifare_classic(self, tg: int, uid: bytes, sak: int, result: dict[str, Any]) -> None:
        result["family"] = "mifare_classic"
        is_4k = sak == 0x18
        num_sectors = 40 if is_4k else 16
        result["chip"] = "MIFARE Classic 4K" if is_4k else "MIFARE Classic 1K"
        result["user_bytes"] = 3440 if is_4k else 752
        result["writable"] = True

        sectors = []
        ndef_stream = bytearray()
        uid4 = uid[-4:] if len(uid) >= 4 else uid.ljust(4, b"\x00")
        for sec in range(min(num_sectors, 16)):  # First 16 sectors (1K) for responsive scan
            first_blk = sec * 4
            authed = False
            used_key = ""
            for key in DEFAULT_MIFARE_KEYS:
                st, _ = self.drv.in_data_exchange(tg, bytes([MIFARE_CMD_AUTH_A, first_blk]) + key + uid4)
                if st == 0:
                    authed = True
                    used_key = key.hex().upper()
                    break
            blocks = []
            if authed:
                for b in range(4):
                    blk_num = first_blk + b
                    st, data = self.drv.in_data_exchange(tg, bytes([MIFARE_CMD_READ, blk_num]))
                    if st == 0 and len(data) >= 16:
                        b16 = data[:16]
                        blocks.append({
                            "block": blk_num,
                            "hex": fmt_hex(b16),
                            "ascii": "".join(chr(x) if 32 <= x < 127 else "." for x in b16),
                            "is_trailer": b == 3,
                        })
                        if sec >= 1 and b < 3:
                            ndef_stream.extend(b16)
            sectors.append({"sector": sec, "authed": authed, "key_a": used_key, "blocks": blocks})

        result["sectors"] = sectors
        ndef_bytes = unwrap_ndef_tlv(bytes(ndef_stream))
        if ndef_bytes:
            result["ndef_hex"] = fmt_hex(ndef_bytes)
            result["used_bytes"] = len(ndef_bytes)
            result["records"] = decode_records(ndef_bytes)

    def write_ndef(
        self,
        records: list[dict[str, Any]],
        *,
        password_hex: str = "",
        verify: bool = True,
        timeout: float = 2.0,
    ) -> dict[str, Any]:
        """Encode NDEF records and write them safely to a tapped Type 2 tag with read-back verification."""
        ndef_bytes = encode_records(records)
        tlv = wrap_ndef_tlv(ndef_bytes)
        # Pad to 4-byte page boundary
        if len(tlv) % 4 != 0:
            tlv += b"\x00" * (4 - (len(tlv) % 4))

        targets = self.drv.in_list_passive_target(max_tg=1, br_ty=0x00, timeout=timeout)
        if not targets:
            raise PN532Error("No NFC tag detected — tap a tag to write")
        t = targets[0]
        tg = t["tg"]
        if t.get("sak", 0) != 0x00:
            raise PN532Error(f"Write currently targets Type 2 (NTAG/Ultralight) tags (detected SAK=0x{t.get('sak', 0):02X})")

        if password_hex:
            self._type2_pwd_auth(tg, parse_hex_str(password_hex))

        hdr = self._type2_read_pages(tg, 0, 3)
        cc = hdr.get(3, b"\x00\x00\x00\x00")
        chip_name, profile, _ = self._identify_type2_chip(tg, cc)

        # Ensure tag is not read-only
        p2 = hdr.get(2, b"\x00\x00\x00\x00")
        if (p2[2] != 0 or p2[3] != 0) or (len(cc) >= 4 and cc[0] == 0xE1 and (cc[3] & 0x0F) == 0x0F):
            raise PN532Error("Tag is write-locked (read-only)")

        if len(tlv) > profile["user_bytes"]:
            raise PN532Error(
                f"NDEF payload ({len(tlv)} bytes with TLV) exceeds {chip_name} capacity ({profile['user_bytes']} bytes)"
            )

        # Initialize CC if blank
        if cc[0] != 0xE1:
            self._type2_write_page(tg, 3, bytes([0xE1, 0x10, profile["cc_size"], 0x00]))

        num_pages = len(tlv) // 4
        for i in range(num_pages):
            page = profile["user_start"] + i
            if page > profile["user_end"]:
                raise PN532Error("Refusing to write past user memory boundary")
            self._type2_write_page(tg, page, tlv[i * 4 : (i + 1) * 4])

        verified = False
        if verify:
            rb = self._type2_read_pages(tg, profile["user_start"], profile["user_start"] + num_pages - 1)
            readback = b"".join(rb.get(profile["user_start"] + i, b"") for i in range(num_pages))
            if readback != tlv:
                raise PN532Error("Write verification mismatch! Read-back bytes did not match written data.")
            verified = True

        self.drv.log.add(
            f"Wrote {len(records)} NDEF record(s) ({len(ndef_bytes)}B) to {chip_name} (UID: {fmt_hex(t['uid'])}) — verified={verified}",
            level="tag",
            category="ndef",
            tx=tlv,
        )
        return {
            "chip": chip_name,
            "uid": fmt_hex(t["uid"]),
            "ndef_bytes": len(ndef_bytes),
            "tlv_bytes": len(tlv),
            "pages_written": num_pages,
            "verified": verified,
        }

    def erase_tag(self, password_hex: str = "", format_ndef: bool = True, timeout: float = 2.0) -> dict[str, Any]:
        """Erase user memory on a Type 2 tag and optionally write a clean empty NDEF TLV."""
        targets = self.drv.in_list_passive_target(max_tg=1, br_ty=0x00, timeout=timeout)
        if not targets:
            raise PN532Error("No NFC tag detected")
        t = targets[0]
        tg = t["tg"]
        if password_hex:
            self._type2_pwd_auth(tg, parse_hex_str(password_hex))
        hdr = self._type2_read_pages(tg, 0, 3)
        cc = hdr.get(3, b"\x00\x00\x00\x00")
        chip_name, profile, _ = self._identify_type2_chip(tg, cc)

        if format_ndef and cc[0] != 0xE1:
            self._type2_write_page(tg, 3, bytes([0xE1, 0x10, profile["cc_size"], 0x00]))

        first_page_data = bytes([0x03, 0x00, 0xFE, 0x00]) if format_ndef else b"\x00\x00\x00\x00"
        self._type2_write_page(tg, profile["user_start"], first_page_data)
        for p in range(profile["user_start"] + 1, profile["user_end"] + 1):
            self._type2_write_page(tg, p, b"\x00\x00\x00\x00")

        self.drv.log.add(f"Erased {chip_name} (UID: {fmt_hex(t['uid'])})", level="tag", category="tag")
        return {"chip": chip_name, "uid": fmt_hex(t["uid"]), "formatted": format_ndef}

    def clone_tag(
        self,
        source_tag: dict[str, Any],
        *,
        mode: str = "ndef",
        password_hex: str = "",
        timeout: float = 2.0,
    ) -> dict[str, Any]:
        """Clone a previously read tag onto a tapped target tag ('ndef' or 'full' user memory)."""
        if mode == "ndef":
            records = source_tag.get("records", [])
            return self.write_ndef(records, password_hex=password_hex, verify=True, timeout=timeout)

        # Full user memory clone (never writes UID, lock, or config pages!)
        src_pages = [p for p in source_tag.get("pages", []) if p.get("region") == "user"]
        if not src_pages:
            raise PN532Error("Source tag has no Type 2 user memory pages to clone")

        targets = self.drv.in_list_passive_target(max_tg=1, br_ty=0x00, timeout=timeout)
        if not targets:
            raise PN532Error("No target NFC tag detected")
        t = targets[0]
        tg = t["tg"]
        if password_hex:
            self._type2_pwd_auth(tg, parse_hex_str(password_hex))
        hdr = self._type2_read_pages(tg, 0, 3)
        cc = hdr.get(3, b"\x00\x00\x00\x00")
        chip_name, profile, _ = self._identify_type2_chip(tg, cc)

        if len(src_pages) * 4 > profile["user_bytes"]:
            raise PN532Error(f"Source user memory ({len(src_pages) * 4}B) exceeds target {chip_name} ({profile['user_bytes']}B)")

        written = 0
        expected = bytearray()
        for p_info in src_pages:
            page = int(p_info["page"])
            if not (profile["user_start"] <= page <= profile["user_end"]):
                continue
            data4 = parse_hex_str(p_info["hex"])
            self._type2_write_page(tg, page, data4)
            expected.extend(data4)
            written += 1

        rb = self._type2_read_pages(tg, profile["user_start"], profile["user_start"] + written - 1)
        readback = b"".join(rb.get(profile["user_start"] + i, b"") for i in range(written))
        if readback != bytes(expected):
            raise PN532Error("Clone verification mismatch")

        self.drv.log.add(
            f"Cloned {written} user pages to {chip_name} (UID: {fmt_hex(t['uid'])})",
            level="tag",
            category="tag",
        )
        return {"chip": chip_name, "uid": fmt_hex(t["uid"]), "pages_written": written, "verified": True}

    def set_password(
        self,
        pwd_hex: str,
        pack_hex: str = "0000",
        *,
        auth0: int = 4,
        protect_read: bool = False,
        auth_limit: int = 0,
        current_pwd_hex: str = "",
        timeout: float = 2.0,
    ) -> dict[str, Any]:
        """Configure NTAG21x password protection (PWD, PACK, ACCESS, AUTH0)."""
        pwd = parse_hex_str(pwd_hex)
        pack = parse_hex_str(pack_hex)
        if len(pwd) != 4:
            raise ValueError("Password (PWD) must be 4 bytes (8 hex chars)")
        if len(pack) != 2:
            raise ValueError("PACK must be 2 bytes (4 hex chars)")

        targets = self.drv.in_list_passive_target(max_tg=1, br_ty=0x00, timeout=timeout)
        if not targets:
            raise PN532Error("No NFC tag detected")
        t = targets[0]
        tg = t["tg"]
        if current_pwd_hex:
            self._type2_pwd_auth(tg, parse_hex_str(current_pwd_hex))

        hdr = self._type2_read_pages(tg, 0, 3)
        chip_name, profile, _ = self._identify_type2_chip(tg, hdr.get(3, b""))
        if not profile["supports_pwd"]:
            raise PN532Error(f"{chip_name} does not support NTAG password protection")

        cfg_pages = self._type2_read_pages(tg, profile["cfg0_page"], profile["cfg1_page"])
        cfg0 = bytearray(cfg_pages.get(profile["cfg0_page"], b"\x04\x00\x00\xFF"))
        cfg1 = bytearray(cfg_pages.get(profile["cfg1_page"], b"\x00\x05\x00\x00"))

        # Write PWD & PACK first before enabling AUTH0
        self._type2_write_page(tg, profile["pwd_page"], pwd)
        self._type2_write_page(tg, profile["pack_page"], pack + b"\x00\x00")

        # ACCESS byte (cfg1[0]): bit 7 = PROT (1=read+write, 0=write-only), bit 6 = CFGLCK (KEEP 0!), bits 2..0 = AUTHLIM
        access = (0x80 if protect_read else 0x00) | (auth_limit & 0x07)
        cfg1[0] = access
        self._type2_write_page(tg, profile["cfg1_page"], bytes(cfg1))

        # AUTH0 (cfg0[3])
        cfg0[3] = auth0 & 0xFF
        self._type2_write_page(tg, profile["cfg0_page"], bytes(cfg0))

        # Verify password auth works immediately
        got_pack = self._type2_pwd_auth(tg, pwd)
        self.drv.log.add(
            f"Password protection enabled on {chip_name} (AUTH0=page {auth0}, read_prot={protect_read})",
            level="warn",
            category="tag",
        )
        return {"chip": chip_name, "uid": fmt_hex(t["uid"]), "auth0": auth0, "pack_verified": got_pack == pack}

    def remove_password(self, current_pwd_hex: str, timeout: float = 2.0) -> dict[str, Any]:
        """Disable NTAG21x password protection by setting AUTH0 = 0xFF."""
        targets = self.drv.in_list_passive_target(max_tg=1, br_ty=0x00, timeout=timeout)
        if not targets:
            raise PN532Error("No NFC tag detected")
        t = targets[0]
        tg = t["tg"]
        if current_pwd_hex:
            self._type2_pwd_auth(tg, parse_hex_str(current_pwd_hex))

        hdr = self._type2_read_pages(tg, 0, 3)
        chip_name, profile, _ = self._identify_type2_chip(tg, hdr.get(3, b""))
        if not profile["supports_pwd"]:
            raise PN532Error(f"{chip_name} does not support NTAG password protection")

        cfg_pages = self._type2_read_pages(tg, profile["cfg0_page"], profile["cfg1_page"])
        cfg0 = bytearray(cfg_pages.get(profile["cfg0_page"], b"\x04\x00\x00\xFF"))
        cfg1 = bytearray(cfg_pages.get(profile["cfg1_page"], b"\x00\x05\x00\x00"))
        cfg0[3] = 0xFF
        cfg1[0] = 0x00
        self._type2_write_page(tg, profile["cfg0_page"], bytes(cfg0))
        self._type2_write_page(tg, profile["cfg1_page"], bytes(cfg1))

        self.drv.log.add(f"Password protection removed from {chip_name}", level="tag", category="tag")
        return {"chip": chip_name, "uid": fmt_hex(t["uid"]), "password_protected": False}

    def preview_lock(self, chip_name: str) -> dict[str, Any]:
        """Dry-run preview of the exact irreversible lock bytes for a Type 2 chip."""
        profile = NTAG_PROFILES.get(chip_name, NTAG_PROFILES["NTAG215"])
        writes = [
            {"page": 2, "bytes": "00 00 FF FF", "desc": "Static lock bytes (pages 3–15)"},
            {"page": 3, "bytes": f"E1 10 {profile['cc_size']:02X} 0F", "desc": "CC byte 3 = 0x0F (NDEF read-only)"},
        ]
        if profile["dyn_lock_page"] is not None:
            writes.append({
                "page": profile["dyn_lock_page"],
                "bytes": "FF FF FF 00",
                "desc": "Dynamic lock bytes (remaining user pages)",
            })
        return {"chip": chip_name, "irreversible": True, "writes": writes}

    def lock_tag(
        self,
        *,
        confirm_irreversible: bool = False,
        confirm_phrase: str = "",
        password_hex: str = "",
        timeout: float = 2.0,
    ) -> dict[str, Any]:
        """
        PERMANENTLY write-lock a Type 2 tag (Make Read-Only).
        Strictly guarded: requires confirm_irreversible=True AND confirm_phrase=='LOCK'.
        """
        if not confirm_irreversible or confirm_phrase.strip() != "LOCK":
            raise PN532Error("Safety guard blocked lock_tag: must pass confirm_irreversible=True and confirm_phrase='LOCK'")

        targets = self.drv.in_list_passive_target(max_tg=1, br_ty=0x00, timeout=timeout)
        if not targets:
            raise PN532Error("No NFC tag detected")
        t = targets[0]
        tg = t["tg"]
        if password_hex:
            self._type2_pwd_auth(tg, parse_hex_str(password_hex))

        hdr = self._type2_read_pages(tg, 0, 3)
        cc = bytearray(hdr.get(3, b"\xE1\x10\x12\x00"))
        chip_name, profile, _ = self._identify_type2_chip(tg, bytes(cc))

        # 1. Set CC read-only nibble
        if cc[0] == 0xE1:
            cc[3] = (cc[3] & 0xF0) | 0x0F
            self._type2_write_page(tg, 3, bytes(cc))
        # 2. Dynamic lock bytes (if applicable)
        if profile["dyn_lock_page"] is not None:
            self._type2_write_page(tg, profile["dyn_lock_page"], bytes([0xFF, 0xFF, 0xFF, 0x00]))
        # 3. Static lock bytes (page 2 bytes 2..3)
        self._type2_write_page(tg, 2, bytes([0x00, 0x00, 0xFF, 0xFF]))

        self.drv.log.add(f"PERMANENTLY LOCKED {chip_name} (UID: {fmt_hex(t['uid'])})", level="warn", category="tag")
        return {"chip": chip_name, "uid": fmt_hex(t["uid"]), "locked": True}


# =============================================================================
# 6. NFC FORUM TYPE 4 TAG CARD EMULATOR (READ-THEN-EMULATE)
# =============================================================================

class CardEmulator:
    """
    Emulates an NFC Forum Type 4 Tag (ISO 14443-4) on the PN532 using
    TgInitAsTarget / TgGetData / TgSetData so any iOS or Android device can
    scan the PN532 and read the emulated NDEF records.
    """

    def __init__(self, driver: PN532Driver):
        self.drv = driver
        self._thread: threading.Thread | None = None
        self._stop_evt = threading.Event()
        self._lock = threading.Lock()
        self.running = False
        self.ndef_bytes: bytes = b""
        self.uid3: bytes = bytes([0x12, 0x34, 0x56])
        self.writable: bool = False
        self.apdu_count: int = 0
        self.tap_count: int = 0
        self.last_event: str = ""

    def build_cc_file(self) -> bytes:
        max_len = max(256, len(self.ndef_bytes) + 64)
        write_perm = 0x00 if self.writable else 0xFF
        return bytes([
            0x00, 0x0F,  # CCLEN = 15
            0x20,        # Mapping version 2.0
            0x00, 0x3B,  # MLe (max R-APDU data size)
            0x00, 0x34,  # MLc (max C-APDU data size)
            0x04, 0x06,  # NDEF File Control TLV (T=04, L=06)
            0xE1, 0x04,  # NDEF File ID
            (max_len >> 8) & 0xFF, max_len & 0xFF,
            0x00,        # Read access without security
            write_perm,  # Write access (0x00=open, 0xFF=read-only)
        ])

    def build_ndef_file(self) -> bytes:
        return struct.pack(">H", len(self.ndef_bytes)) + self.ndef_bytes

    def handle_apdu(self, apdu: bytes, state: dict[str, Any]) -> bytes:
        """Process one Type 4 Tag C-APDU and return the R-APDU."""
        if len(apdu) < 4:
            return b"\x6F\x00"
        cla, ins, p1, p2 = apdu[0], apdu[1], apdu[2], apdu[3]

        # SELECT (0xA4)
        if ins == 0xA4:
            lc = apdu[4] if len(apdu) > 4 else 0
            data = apdu[5 : 5 + lc]
            if p1 == 0x04 and data == bytes.fromhex("D2760000850101"):
                state["selected"] = "app"
                self.drv.log.add("Emulation: Reader selected NDEF Application", level="emu", category="emulation", tx=apdu, rx=b"\x90\x00")
                return b"\x90\x00"
            if p1 == 0x00 and data == b"\xE1\x03":
                state["selected"] = "cc"
                self.drv.log.add("Emulation: Reader selected Capability Container (E103)", level="emu", category="emulation", tx=apdu, rx=b"\x90\x00")
                return b"\x90\x00"
            if p1 == 0x00 and data == b"\xE1\x04":
                state["selected"] = "ndef"
                self.drv.log.add("Emulation: Reader selected NDEF File (E104)", level="emu", category="emulation", tx=apdu, rx=b"\x90\x00")
                return b"\x90\x00"
            return b"\x6A\x82"  # File not found

        # READ BINARY (0xB0)
        if ins == 0xB0:
            offset = (p1 << 8) | p2
            le = apdu[4] if len(apdu) > 4 else 0
            if le == 0:
                le = 256
            src = self.build_cc_file() if state.get("selected") == "cc" else self.build_ndef_file()
            chunk = src[offset : offset + le]
            resp = chunk + b"\x90\x00"
            self.drv.log.add(
                f"Emulation: READ BINARY ({state.get('selected')}, offset={offset}, len={len(chunk)})",
                level="emu",
                category="emulation",
                tx=apdu,
                rx=resp,
            )
            return resp

        # UPDATE BINARY (0xD6)
        if ins == 0xD6:
            if not self.writable or state.get("selected") != "ndef":
                return b"\x69\x82"  # Security status not satisfied
            offset = (p1 << 8) | p2
            lc = apdu[4] if len(apdu) > 4 else 0
            data = apdu[5 : 5 + lc]
            buf = bytearray(self.build_ndef_file())
            if offset + len(data) > len(buf):
                buf.extend(b"\x00" * (offset + len(data) - len(buf)))
            buf[offset : offset + len(data)] = data
            if len(buf) >= 2:
                nlen = struct.unpack(">H", buf[:2])[0]
                if nlen > 0 and len(buf) >= 2 + nlen:
                    self.ndef_bytes = bytes(buf[2 : 2 + nlen])
            self.drv.log.add(f"Emulation: UPDATE BINARY (offset={offset}, len={len(data)})", level="emu", category="emulation", tx=apdu, rx=b"\x90\x00")
            return b"\x90\x00"

        return b"\x6D\x00"  # INS not supported

    def start(self, ndef_bytes: bytes, uid_hex: str = "123456", writable: bool = False) -> dict[str, Any]:
        with self._lock:
            if self.running:
                self.stop()
            self.ndef_bytes = ndef_bytes
            raw_uid = parse_hex_str(uid_hex) if uid_hex else bytes([0x12, 0x34, 0x56])
            self.uid3 = raw_uid[-3:].rjust(3, b"\x00")
            self.writable = writable
            self.apdu_count = 0
            self.tap_count = 0
            self.last_event = "Waiting for an NFC reader (e.g. phone)…"
            self._stop_evt.clear()
            self.running = True
            self._thread = threading.Thread(target=self._run_loop, name="pn532-emulator", daemon=True)
            self._thread.start()
            self.drv.log.add(
                f"Started Type 4 Tag emulation ({len(ndef_bytes)}B NDEF, UID=08 {fmt_hex(self.uid3)}, writable={writable})",
                level="emu",
                category="emulation",
            )
            return self.status()

    def stop(self) -> dict[str, Any]:
        self._stop_evt.set()
        try:
            self.drv.send_ack()
        except Exception:
            pass
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=2.5)
        self.running = False
        self.last_event = "Stopped"
        self.drv.log.add("Stopped card emulation", level="emu", category="emulation")
        return self.status()

    def status(self) -> dict[str, Any]:
        return {
            "running": self.running,
            "uid": "08 " + fmt_hex(self.uid3),
            "ndef_bytes": len(self.ndef_bytes),
            "writable": self.writable,
            "tap_count": self.tap_count,
            "apdu_count": self.apdu_count,
            "last_event": self.last_event,
        }

    def _run_loop(self) -> None:
        mifare_params = bytes([0x04, 0x00]) + self.uid3 + bytes([0x20])  # ATQA=0400, 3B UID, SAK=20 (ISO-DEP)
        while not self._stop_evt.is_set() and self.drv.connected:
            try:
                self.drv.tg_init_as_target(mode=0x05, mifare_params=mifare_params, timeout=1.5)
            except PN532Error:
                continue
            if self._stop_evt.is_set():
                break
            self.tap_count += 1
            self.last_event = f"Reader connected (session #{self.tap_count})"
            state: dict[str, Any] = {"selected": None}
            while not self._stop_evt.is_set():
                try:
                    st, apdu = self.drv.tg_get_data(timeout=1.5)
                except PN532Error:
                    break
                if st != 0:
                    # 0x29 = released by initiator (normal end of tap)
                    break
                self.apdu_count += 1
                resp = self.handle_apdu(apdu, state)
                try:
                    st2 = self.drv.tg_set_data(resp, timeout=1.5)
                    if st2 != 0:
                        break
                except PN532Error:
                    break
        self.running = False


# =============================================================================
# 7. PN532 TERMINAL PRESETS
# =============================================================================

TERMINAL_PRESETS: list[dict[str, str]] = [
    {"name": "GetFirmwareVersion", "payload": "02", "desc": "Read IC, firmware ver/rev & supported protocols"},
    {"name": "GetGeneralStatus", "payload": "04", "desc": "Last error, RF field, active targets, SAM"},
    {"name": "SAMConfiguration (Normal)", "payload": "14 01 14 01", "desc": "Normal mode, timeout 1s, IRQ enabled"},
    {"name": "InListPassiveTarget (Type A)", "payload": "4A 01 00", "desc": "Poll for 1 ISO14443-A tag (106 kbps)"},
    {"name": "InListPassiveTarget (FeliCa 212k)", "payload": "4A 01 01 00 FF FF 00 00", "desc": "Poll for FeliCa 212 kbps"},
    {"name": "InListPassiveTarget (Type B)", "payload": "4A 01 03 00", "desc": "Poll for ISO14443-B tag"},
    {"name": "InAutoPoll (Type A/B/FeliCa)", "payload": "60 01 01 00 03 01", "desc": "Autonomous multi-protocol poll"},
    {"name": "RF Field ON", "payload": "32 01 01", "desc": "Turn RF carrier field ON"},
    {"name": "RF Field OFF", "payload": "32 01 00", "desc": "Turn RF carrier field OFF"},
    {"name": "ReadGPIO", "payload": "0C", "desc": "Read P3, P7, and I0/I1 pins"},
    {"name": "Diagnose: Comm Line", "payload": "00 00 01 02 03 04", "desc": "Loopback test over serial"},
    {"name": "Diagnose: ROM Test", "payload": "00 01", "desc": "Internal ROM checksum self-test"},
    {"name": "Diagnose: RAM Test", "payload": "00 02", "desc": "Internal RAM self-test"},
    {"name": "Diagnose: Antenna", "payload": "00 07 01", "desc": "Self antenna continuity/load test"},
    {"name": "InDataExchange: NTAG GET_VERSION", "payload": "40 01 60", "desc": "Read NTAG21x version bytes (after InListPassiveTarget)"},
    {"name": "InDataExchange: Read Pages 0-3", "payload": "40 01 30 00", "desc": "Read 16 bytes starting at page 0"},
    {"name": "InRelease (All)", "payload": "52 00", "desc": "Release all active targets"},
    {"name": "TgGetTargetStatus", "payload": "8A", "desc": "Query card emulation state"},
]


# =============================================================================
# 8. HTTP + SSE SERVER & ALPINE.JS WEB UI
# =============================================================================

class StudioContext:
    """Shared application state for the HTTP server."""

    def __init__(self, driver: PN532Driver | None = None):
        self.log = driver.log if driver else InteractionLog()
        self.driver = driver or PN532Driver(self.log)
        self.tags = TagManager(self.driver)
        self.emulator = CardEmulator(self.driver)


def make_handler(ctx: StudioContext):
    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:
            # Keep stdout clean; all NFC traffic is in InteractionLog
            pass

        def _send_json(self, obj: Any, status: int = 200) -> None:
            body = json.dumps(obj).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def _read_json(self) -> dict[str, Any]:
            ln = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(ln) if ln > 0 else b"{}"
            return json.loads(raw.decode("utf-8")) if raw else {}

        def do_GET(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path

            if path == "/" or path == "/index.html":
                body = INDEX_HTML.encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return

            if path == "/api/status":
                self._send_json({
                    "connected": ctx.driver.connected,
                    "port": ctx.driver.port,
                    "baudrate": ctx.driver.baudrate,
                    "firmware": ctx.driver.firmware_info,
                    "rf_field_on": ctx.driver.rf_field_on,
                    "ports": PN532Driver.list_ports(),
                    "auto_port": PN532Driver.auto_detect_port(),
                    "emulation": ctx.emulator.status(),
                    "last_tag": ctx.tags.last_read_tag,
                    "presets": TERMINAL_PRESETS,
                    "uri_prefixes": URI_PREFIXES,
                })
                return

            if path == "/api/logs":
                qs = urllib.parse.parse_qs(parsed.query)
                since = int(qs.get("since", ["0"])[0])
                self._send_json({"entries": ctx.log.get_all(since_id=since)})
                return

            if path == "/api/logs/stream":
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Cache-Control", "no-cache")
                self.send_header("Connection", "keep-alive")
                self.end_headers()
                q = ctx.log.subscribe()
                try:
                    # Send initial heartbeat
                    self.wfile.write(b": connected\n\n")
                    self.wfile.flush()
                    while True:
                        try:
                            entry = q.get(timeout=15.0)
                            payload = f"data: {json.dumps(entry)}\n\n".encode("utf-8")
                            self.wfile.write(payload)
                            self.wfile.flush()
                        except queue.Empty:
                            self.wfile.write(b": keepalive\n\n")
                            self.wfile.flush()
                except (BrokenPipeError, ConnectionResetError, OSError):
                    pass
                finally:
                    ctx.log.unsubscribe(q)
                return

            self._send_json({"error": "Not found"}, status=404)

        def do_POST(self) -> None:
            path = urllib.parse.urlparse(self.path).path
            try:
                body = self._read_json()

                if path == "/api/connect":
                    if ctx.emulator.running:
                        ctx.emulator.stop()
                    fw = ctx.driver.connect(port=body.get("port") or None, baudrate=int(body.get("baudrate", 115200)))
                    self._send_json({"ok": True, "firmware": fw, "port": ctx.driver.port})
                    return

                if path == "/api/disconnect":
                    if ctx.emulator.running:
                        ctx.emulator.stop()
                    ctx.driver.disconnect()
                    self._send_json({"ok": True})
                    return

                if path == "/api/tag/read":
                    if ctx.emulator.running:
                        ctx.emulator.stop()
                    tag = ctx.tags.read_tag(password_hex=body.get("password", ""), timeout=float(body.get("timeout", 2.0)))
                    self._send_json({"ok": True, "tag": tag})
                    return

                if path == "/api/ndef/size":
                    recs = body.get("records", [])
                    ndef_b = encode_records(recs)
                    tlv_b = wrap_ndef_tlv(ndef_b)
                    self._send_json({"ok": True, "ndef_bytes": len(ndef_b), "tlv_bytes": len(tlv_b), "ndef_hex": fmt_hex(ndef_b)})
                    return

                if path == "/api/tag/write":
                    if ctx.emulator.running:
                        ctx.emulator.stop()
                    res = ctx.tags.write_ndef(
                        body.get("records", []),
                        password_hex=body.get("password", ""),
                        verify=bool(body.get("verify", True)),
                        timeout=float(body.get("timeout", 2.0)),
                    )
                    self._send_json({"ok": True, "result": res})
                    return

                if path == "/api/tag/clone":
                    if ctx.emulator.running:
                        ctx.emulator.stop()
                    src = body.get("source_tag") or ctx.tags.last_read_tag
                    if not src:
                        raise PN532Error("No source tag loaded — read a source tag first")
                    res = ctx.tags.clone_tag(
                        src,
                        mode=body.get("mode", "ndef"),
                        password_hex=body.get("password", ""),
                        timeout=float(body.get("timeout", 2.0)),
                    )
                    self._send_json({"ok": True, "result": res})
                    return

                if path == "/api/tag/erase":
                    if ctx.emulator.running:
                        ctx.emulator.stop()
                    res = ctx.tags.erase_tag(
                        password_hex=body.get("password", ""),
                        format_ndef=bool(body.get("format_ndef", True)),
                    )
                    self._send_json({"ok": True, "result": res})
                    return

                if path == "/api/tag/password/set":
                    if ctx.emulator.running:
                        ctx.emulator.stop()
                    res = ctx.tags.set_password(
                        body.get("password", ""),
                        body.get("pack", "0000"),
                        auth0=int(body.get("auth0", 4)),
                        protect_read=bool(body.get("protect_read", False)),
                        auth_limit=int(body.get("auth_limit", 0)),
                        current_pwd_hex=body.get("current_password", ""),
                    )
                    self._send_json({"ok": True, "result": res})
                    return

                if path == "/api/tag/password/remove":
                    if ctx.emulator.running:
                        ctx.emulator.stop()
                    res = ctx.tags.remove_password(body.get("current_password", ""))
                    self._send_json({"ok": True, "result": res})
                    return

                if path == "/api/tag/lock/preview":
                    chip = body.get("chip") or (ctx.tags.last_read_tag or {}).get("chip", "NTAG215")
                    self._send_json({"ok": True, "preview": ctx.tags.preview_lock(chip)})
                    return

                if path == "/api/tag/lock":
                    if ctx.emulator.running:
                        ctx.emulator.stop()
                    res = ctx.tags.lock_tag(
                        confirm_irreversible=bool(body.get("confirm_irreversible", False)),
                        confirm_phrase=str(body.get("confirm_phrase", "")),
                        password_hex=body.get("password", ""),
                    )
                    self._send_json({"ok": True, "result": res})
                    return

                if path == "/api/emulate/start":
                    if body.get("records") is not None:
                        ndef_b = encode_records(body["records"])
                    elif body.get("ndef_hex"):
                        ndef_b = parse_hex_str(body["ndef_hex"])
                    elif ctx.tags.last_read_tag and ctx.tags.last_read_tag.get("ndef_hex"):
                        ndef_b = parse_hex_str(ctx.tags.last_read_tag["ndef_hex"])
                    else:
                        ndef_b = b""
                    st = ctx.emulator.start(
                        ndef_b,
                        uid_hex=body.get("uid", "123456"),
                        writable=bool(body.get("writable", False)),
                    )
                    self._send_json({"ok": True, "emulation": st})
                    return

                if path == "/api/emulate/stop":
                    st = ctx.emulator.stop()
                    self._send_json({"ok": True, "emulation": st})
                    return

                if path == "/api/terminal/send":
                    if ctx.emulator.running:
                        ctx.emulator.stop()
                    raw_mode = bool(body.get("raw", False))
                    hex_str = body.get("hex", "")
                    timeout = float(body.get("timeout", 1.5))
                    data = parse_hex_str(hex_str)
                    if not data:
                        raise ValueError("Command hex cannot be empty")
                    if raw_mode:
                        rx = ctx.driver.send_raw_bytes(data, timeout=timeout)
                        self._send_json({
                            "ok": True,
                            "tx_hex": fmt_hex(data),
                            "rx_hex": fmt_hex(rx),
                            "decoded": f"Raw {len(rx)} byte(s) received",
                        })
                    else:
                        cmd = data[0]
                        params = data[1:]
                        frame = build_pn532_frame(data)
                        resp = ctx.driver.send_command(cmd, params, timeout=timeout, category="pn532")
                        cmd_name = COMMAND_NAMES.get(cmd, f"0x{cmd:02X}")
                        status_note = ""
                        if resp and cmd in (CMD_IN_DATA_EXCHANGE, CMD_IN_COMMUNICATE_THRU, CMD_TG_GET_DATA, CMD_TG_SET_DATA, CMD_IN_RELEASE, CMD_IN_DESELECT, CMD_IN_SELECT):
                            status_note = f" | Status: {error_name(resp[0])}"
                        self._send_json({
                            "ok": True,
                            "tx_hex": fmt_hex(frame),
                            "rx_hex": fmt_hex(resp),
                            "decoded": f"{cmd_name} -> 0x{(cmd+1)&0xFF:02X} ({len(resp)}B){status_note}",
                        })
                    return

                if path == "/api/hw/diagnose":
                    if ctx.emulator.running:
                        ctx.emulator.stop()
                    test_id = int(body.get("test_id", 0))
                    extra = parse_hex_str(body.get("data", "")) if body.get("data") else b""
                    if test_id == 0x00 and not extra:
                        extra = bytes([0x01, 0x02, 0x03, 0x04])
                    if test_id == 0x07 and not extra:
                        extra = bytes([0x01])
                    resp = ctx.driver.diagnose(test_id, extra)
                    ok = (resp == bytes([0x00])) if test_id in (0x01, 0x02, 0x07) else (resp == bytes([test_id]) + extra or len(resp) > 0)
                    self._send_json({"ok": True, "passed": ok, "rx_hex": fmt_hex(resp)})
                    return

                if path == "/api/hw/rf":
                    if ctx.emulator.running:
                        ctx.emulator.stop()
                    ctx.driver.set_rf_field(bool(body.get("on", True)))
                    self._send_json({"ok": True, "rf_field_on": ctx.driver.rf_field_on})
                    return

                if path == "/api/hw/general_status":
                    if ctx.emulator.running:
                        ctx.emulator.stop()
                    self._send_json({"ok": True, "status": ctx.driver.get_general_status()})
                    return

                if path == "/api/hw/gpio/read":
                    if ctx.emulator.running:
                        ctx.emulator.stop()
                    self._send_json({"ok": True, "gpio": ctx.driver.read_gpio()})
                    return

                if path == "/api/hw/gpio/write":
                    if ctx.emulator.running:
                        ctx.emulator.stop()
                    p3 = int(body["p3"]) if body.get("p3") is not None else None
                    p7 = int(body["p7"]) if body.get("p7") is not None else None
                    ctx.driver.write_gpio(p3=p3, p7=p7)
                    self._send_json({"ok": True, "gpio": ctx.driver.read_gpio()})
                    return

                if path == "/api/hw/register/read":
                    if ctx.emulator.running:
                        ctx.emulator.stop()
                    addr = int(str(body.get("addr", "6302")).replace("0x", ""), 16)
                    vals = ctx.driver.read_register([addr])
                    self._send_json({"ok": True, "addr": f"0x{addr:04X}", "value": f"0x{vals.get(addr, 0):02X}"})
                    return

                if path == "/api/hw/register/write":
                    if ctx.emulator.running:
                        ctx.emulator.stop()
                    addr = int(str(body.get("addr", "6302")).replace("0x", ""), 16)
                    val = int(str(body.get("value", "00")).replace("0x", ""), 16)
                    ctx.driver.write_register([(addr, val)])
                    self._send_json({"ok": True, "addr": f"0x{addr:04X}", "value": f"0x{val:02X}"})
                    return

                if path == "/api/logs/clear":
                    ctx.log.clear()
                    self._send_json({"ok": True})
                    return

                self._send_json({"error": "Not found"}, status=404)
            except Exception as exc:
                ctx.log.add(f"API error on {path}: {exc}", level="error", category="system")
                self._send_json({"ok": False, "error": str(exc)}, status=400)

    return Handler


class ReusableThreadingHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


# =============================================================================
# 9. EMBEDDED ALPINE.JS WEB UI (NFC TOOLS-INSPIRED)
# =============================================================================

INDEX_HTML = r"""<!DOCTYPE html>
<html lang="en" x-data="app()" x-init="init()" :class="dark ? 'dark' : ''">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>PN532 NFC Studio</title>
<script defer src="https://cdn.jsdelivr.net/npm/alpinejs@3.14.8/dist/cdn.min.js"></script>
<style>
  :root {
    --bg: #f4f6f9; --card: #ffffff; --card2: #f8fafc; --border: #e2e8f0;
    --text: #0f172a; --muted: #64748b; --accent: #f97316; --accent-hover: #ea580c;
    --blue: #2563eb; --green: #16a34a; --red: #dc2626; --amber: #d97706; --purple: #7c3aed;
    --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  }
  .dark {
    --bg: #0b1120; --card: #111827; --card2: #1e293b; --border: #334155;
    --text: #f1f5f9; --muted: #94a3b8; --accent: #fb923c; --accent-hover: #f97316;
  }
  * { box-sizing: border-box; }
  body { margin: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: var(--bg); color: var(--text); font-size: 14px; }
  .topbar { position: sticky; top: 0; z-index: 30; background: var(--card); border-bottom: 1px solid var(--border); padding: 10px 18px; display: flex; flex-wrap: wrap; align-items: center; gap: 10px; justify-content: space-between; }
  .brand { display: flex; align-items: center; gap: 10px; font-weight: 700; font-size: 16px; }
  .brand-badge { width: 32px; height: 32px; border-radius: 9px; background: linear-gradient(135deg, #f97316, #ea580c); color: #fff; display: grid; place-items: center; font-weight: 800; font-size: 13px; }
  .row { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
  .tabs { display: flex; gap: 4px; background: var(--card); border-bottom: 1px solid var(--border); padding: 0 18px; overflow-x: auto; }
  .tab { padding: 11px 16px; cursor: pointer; font-weight: 600; color: var(--muted); border-bottom: 2.5px solid transparent; white-space: nowrap; transition: .15s; background: none; border-top: none; border-left: none; border-right: none; font-size: 13.5px; }
  .tab:hover { color: var(--text); }
  .tab.active { color: var(--accent); border-bottom-color: var(--accent); }
  .container { max-width: 1180px; margin: 18px auto; padding: 0 18px 40px; }
  .card { background: var(--card); border: 1px solid var(--border); border-radius: 12px; padding: 16px; margin-bottom: 16px; box-shadow: 0 1px 2px rgba(0,0,0,.04); }
  .card h3 { margin: 0 0 12px; font-size: 15px; display: flex; align-items: center; justify-content: space-between; gap: 8px; }
  .grid2 { display: grid; grid-template-columns: repeat(auto-fit, minmax(320px, 1fr)); gap: 16px; }
  .grid-kv { display: grid; grid-template-columns: repeat(auto-fill, minmax(170px, 1fr)); gap: 10px; }
  .kv { background: var(--card2); border: 1px solid var(--border); border-radius: 8px; padding: 9px 11px; }
  .kv-label { font-size: 11px; text-transform: uppercase; letter-spacing: .04em; color: var(--muted); margin-bottom: 3px; }
  .kv-val { font-weight: 600; font-family: var(--mono); font-size: 13px; word-break: break-all; }
  button, .btn { background: var(--card2); color: var(--text); border: 1px solid var(--border); border-radius: 8px; padding: 7px 13px; font-size: 13px; font-weight: 600; cursor: pointer; transition: .12s; display: inline-flex; align-items: center; gap: 6px; }
  button:hover:not(:disabled) { border-color: var(--accent); }
  button:disabled { opacity: .48; cursor: not-allowed; }
  .btn-primary { background: var(--accent); border-color: var(--accent); color: #fff; }
  .btn-primary:hover:not(:disabled) { background: var(--accent-hover); border-color: var(--accent-hover); }
  .btn-blue { background: var(--blue); border-color: var(--blue); color: #fff; }
  .btn-green { background: var(--green); border-color: var(--green); color: #fff; }
  .btn-danger { background: var(--red); border-color: var(--red); color: #fff; }
  .btn-sm { padding: 4px 9px; font-size: 12px; }
  input, select, textarea { background: var(--card2); color: var(--text); border: 1px solid var(--border); border-radius: 8px; padding: 7px 10px; font-size: 13px; font-family: inherit; }
  textarea { width: 100%; resize: vertical; }
  input:focus, select:focus, textarea:focus { outline: 2px solid var(--accent); border-color: transparent; }
  .field { display: flex; flex-direction: column; gap: 4px; margin-bottom: 10px; }
  .field label { font-size: 12px; font-weight: 600; color: var(--muted); }
  .pill { display: inline-flex; align-items: center; gap: 5px; padding: 3px 9px; border-radius: 999px; font-size: 11.5px; font-weight: 600; }
  .pill-green { background: rgba(22,163,74,.14); color: var(--green); }
  .pill-red { background: rgba(220,38,38,.14); color: var(--red); }
  .pill-amber { background: rgba(217,119,6,.15); color: var(--amber); }
  .pill-blue { background: rgba(37,99,235,.14); color: var(--blue); }
  .pill-purple { background: rgba(124,58,237,.15); color: var(--purple); }
  .toast { position: fixed; bottom: 18px; right: 18px; z-index: 90; max-width: 440px; padding: 11px 16px; border-radius: 10px; font-weight: 600; box-shadow: 0 8px 24px rgba(0,0,0,.22); color: #fff; }
  .toast-ok { background: #15803d; }
  .toast-err { background: #b91c1c; }
  .toast-info { background: #1d4ed8; }
  .rec-card { display: flex; align-items: center; gap: 10px; padding: 11px 12px; background: var(--card2); border: 1px solid var(--border); border-radius: 10px; margin-bottom: 8px; cursor: grab; transition: .12s; }
  .rec-card.drag-over { border-color: var(--accent); box-shadow: 0 0 0 2px rgba(249,115,22,.3); }
  .rec-icon { width: 34px; height: 34px; border-radius: 8px; background: rgba(249,115,22,.14); color: var(--accent); display: grid; place-items: center; font-weight: 700; font-size: 13px; flex-shrink: 0; }
  .rec-body { flex: 1; min-width: 0; }
  .rec-title { font-weight: 700; font-size: 13px; }
  .rec-sub { color: var(--muted); font-size: 12px; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; font-family: var(--mono); }
  .picker-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(132px, 1fr)); gap: 8px; }
  .picker-btn { display: flex; flex-direction: column; align-items: flex-start; gap: 3px; padding: 10px; border-radius: 10px; background: var(--card2); border: 1px solid var(--border); cursor: pointer; text-align: left; }
  .picker-btn:hover { border-color: var(--accent); background: rgba(249,115,22,.06); }
  .mem-table { width: 100%; border-collapse: collapse; font-family: var(--mono); font-size: 12px; }
  .mem-table th, .mem-table td { padding: 4px 8px; border-bottom: 1px solid var(--border); text-align: left; }
  .reg-uid { color: #2563eb; } .reg-lock { color: #dc2626; font-weight: 700; } .reg-cc { color: #7c3aed; font-weight: 700; } .reg-config { color: #d97706; }
  .log-row { font-family: var(--mono); font-size: 12px; padding: 7px 10px; border-bottom: 1px solid var(--border); display: grid; grid-template-columns: 82px 68px 1fr; gap: 8px; align-items: start; }
  .log-hex { font-size: 11.5px; color: var(--muted); margin-top: 3px; word-break: break-all; }
  .log-tx { color: #2563eb; } .log-rx { color: #16a34a; }
  .bar-wrap { height: 9px; background: var(--border); border-radius: 999px; overflow: hidden; }
  .bar-fill { height: 100%; background: var(--accent); transition: width .2s; }
  .danger-box { border: 1.5px solid var(--red); background: rgba(220,38,38,.05); }
  .modal-bg { position: fixed; inset: 0; background: rgba(0,0,0,.55); z-index: 60; display: grid; place-items: center; padding: 16px; }
  .modal { background: var(--card); border: 1px solid var(--border); border-radius: 14px; max-width: 560px; width: 100%; max-height: 90vh; overflow-y: auto; padding: 18px; }
  .mono { font-family: var(--mono); }
  .muted { color: var(--muted); }
</style>
</head>
<body>

<!-- TOP BAR -->
<div class="topbar">
  <div class="brand">
    <div class="brand-badge">NFC</div>
    <div>
      <div>PN532 NFC Studio</div>
      <div style="font-size:11px;font-weight:500;color:var(--muted)" x-text="connected ? (firmware ? firmware.ic_name + ' FW ' + firmware.firmware + ' · ' + port : port) : 'Not connected'"></div>
    </div>
  </div>
  <div class="row">
    <select x-model="selectedPort" style="min-width:210px">
      <option value="">Auto-detect port</option>
      <template x-for="p in ports" :key="p.device">
        <option :value="p.device" x-text="p.device + (p.description ? ' (' + p.description + ')' : '')"></option>
      </template>
    </select>
    <select x-model.number="baudrate" style="width:105px">
      <option value="115200">115200</option>
      <option value="9600">9600</option>
      <option value="57600">57600</option>
      <option value="230400">230400</option>
    </select>
    <button class="btn-primary" @click="connected ? disconnect() : connect()" :disabled="busy" x-text="connected ? 'Disconnect' : 'Connect'"></button>
    <span class="pill" :class="connected ? 'pill-green' : 'pill-red'" x-text="connected ? '● Online' : '○ Offline'"></span>
    <span class="pill pill-purple" x-show="emulation.running">◉ Emulating</span>
    <button class="btn-sm" @click="dark = !dark" x-text="dark ? '☀ Light' : '☾ Dark'"></button>
  </div>
</div>

<!-- NAVIGATION TABS -->
<div class="tabs">
  <button class="tab" :class="tab==='read' && 'active'" @click="tab='read'">📖 Read</button>
  <button class="tab" :class="tab==='write' && 'active'" @click="tab='write'">✏️ Write <span class="pill pill-amber" x-show="writeRecords.length" x-text="writeRecords.length" style="margin-left:4px"></span></button>
  <button class="tab" :class="tab==='clone' && 'active'" @click="tab='clone'">🧬 Clone &amp; Other</button>
  <button class="tab" :class="tab==='emulate' && 'active'" @click="tab='emulate'">📡 Emulate</button>
  <button class="tab" :class="tab==='terminal' && 'active'" @click="tab='terminal'">⌨️ Terminal</button>
  <button class="tab" :class="tab==='log' && 'active'" @click="tab='log'">📜 Activity Log <span class="pill pill-blue" x-text="logs.length" style="margin-left:4px"></span></button>
  <button class="tab" :class="tab==='hardware' && 'active'" @click="tab='hardware'">⚙️ Hardware</button>
</div>

<div class="container">

  <!-- ==================== TAB 1: READ ==================== -->
  <div x-show="tab==='read'">
    <div class="card">
      <h3>
        <span>Scan &amp; Inspect Tag</span>
        <div class="row">
          <input type="text" x-model="readPassword" placeholder="Optional NTAG PWD (8 hex)" style="width:190px" class="mono">
          <button class="btn-primary" @click="readTag()" :disabled="!connected || busy">
            <span x-text="busy ? 'Scanning…' : '📶 Tap &amp; Read Tag'"></span>
          </button>
        </div>
      </h3>

      <template x-if="!lastTag">
        <div class="muted" style="padding:28px 0;text-align:center">Place an NFC tag on your PN532 reader and click <b>Tap &amp; Read Tag</b>.</div>
      </template>

      <template x-if="lastTag">
        <div>
          <div class="row" style="margin-bottom:12px">
            <span class="pill pill-blue" x-text="lastTag.chip"></span>
            <span class="pill" :class="lastTag.locked ? 'pill-red' : 'pill-green'" x-text="lastTag.locked ? '🔒 Read-Only (Locked)' : '🔓 Writable'"></span>
            <span class="pill pill-amber" x-show="lastTag.password_protected">🔑 Password Protected (AUTH0=<span x-text="lastTag.auth0"></span>)</span>
            <span style="flex:1"></span>
            <button class="btn-sm btn-blue" @click="loadTagToWrite()">✏️ Edit in Write Tab</button>
            <button class="btn-sm btn-green" @click="emulateLastTag()">📡 Emulate This Tag</button>
            <button class="btn-sm" @click="tab='clone'">🧬 Clone</button>
            <button class="btn-sm" @click="exportTagJson()">⬇ Export JSON</button>
          </div>

          <div class="grid-kv">
            <div class="kv"><div class="kv-label">UID / Serial</div><div class="kv-val" x-text="lastTag.uid || '—'"></div></div>
            <div class="kv"><div class="kv-label">Protocol</div><div class="kv-val" x-text="lastTag.protocol"></div></div>
            <div class="kv"><div class="kv-label">ATQA / SAK</div><div class="kv-val" x-text="(lastTag.atqa || '—') + ' / ' + (lastTag.sak || '—')"></div></div>
            <div class="kv"><div class="kv-label">Size</div><div class="kv-val" x-text="lastTag.used_bytes + ' / ' + lastTag.user_bytes + ' bytes'"></div></div>
            <div class="kv"><div class="kv-label">Capability Container</div><div class="kv-val" x-text="lastTag.cc_hex || '—'"></div></div>
            <div class="kv" x-show="lastTag.counter !== null"><div class="kv-label">NFC Counter</div><div class="kv-val" x-text="lastTag.counter"></div></div>
          </div>
        </div>
      </template>
    </div>

    <!-- Decoded NDEF Records -->
    <div class="card" x-show="lastTag">
      <h3>
        <span>NDEF Records (<span x-text="lastTag ? lastTag.records.length : 0"></span>)</span>
        <span class="mono muted" style="font-size:12px" x-show="lastTag && lastTag.ndef_hex" x-text="lastTag ? (lastTag.used_bytes + ' bytes NDEF') : ''"></span>
      </h3>
      <template x-if="lastTag && lastTag.records.length === 0">
        <div class="muted">No NDEF records found on this tag.</div>
      </template>
      <template x-for="(r, idx) in (lastTag ? lastTag.records : [])" :key="idx">
        <div class="rec-card" style="cursor:default">
          <div class="rec-icon" x-text="recordMeta(r.kind).icon"></div>
          <div class="rec-body">
            <div class="rec-title">
              <span x-text="recordMeta(r.kind).label"></span>
              <span class="pill pill-blue" style="margin-left:6px" x-text="r.type_str || ('TNF ' + r.tnf)"></span>
              <span class="muted" style="font-size:11px;margin-left:6px" x-text="r.byte_len + 'B'"></span>
            </div>
            <div class="rec-sub" x-text="r.summary"></div>
          </div>
          <button class="btn-sm" @click="copyText(r.summary)">Copy</button>
        </div>
      </template>
    </div>

    <!-- Memory Explorer -->
    <div class="card" x-show="lastTag && (lastTag.pages.length || lastTag.sectors.length)">
      <h3>
        <span>Memory Explorer</span>
        <div class="row" style="font-size:11.5px">
          <span class="reg-uid">■ UID</span>
          <span class="reg-lock">■ Lock</span>
          <span class="reg-cc">■ CC</span>
          <span>■ User</span>
          <span class="reg-config">■ Config/PWD</span>
        </div>
      </h3>
      <div style="max-height:360px;overflow-y:auto" x-show="lastTag && lastTag.pages.length">
        <table class="mem-table">
          <thead><tr><th>Page</th><th>Hex (4B)</th><th>ASCII</th><th>Region</th></tr></thead>
          <tbody>
            <template x-for="p in (lastTag ? lastTag.pages : [])" :key="p.page">
              <tr :class="'reg-' + p.region">
                <td x-text="String(p.page).padStart(3,'0') + ' (0x' + p.page.toString(16).toUpperCase().padStart(2,'0') + ')'"></td>
                <td x-text="p.hex"></td>
                <td x-text="p.ascii"></td>
                <td x-text="p.region"></td>
              </tr>
            </template>
          </tbody>
        </table>
      </div>
      <div style="max-height:360px;overflow-y:auto" x-show="lastTag && lastTag.sectors.length">
        <template x-for="s in (lastTag ? lastTag.sectors : [])" :key="s.sector">
          <div style="margin-bottom:10px">
            <div style="font-weight:700;font-size:12px;margin-bottom:4px" x-text="'Sector ' + s.sector + (s.authed ? ' (Key A: ' + s.key_a + ')' : ' (Locked / Unknown Key)')"></div>
            <table class="mem-table" x-show="s.blocks.length">
              <template x-for="b in s.blocks" :key="b.block">
                <tr :class="b.is_trailer ? 'reg-config' : ''">
                  <td style="width:58px" x-text="'Blk ' + b.block"></td>
                  <td x-text="b.hex"></td>
                  <td x-text="b.ascii"></td>
                </tr>
              </template>
            </table>
          </div>
        </template>
      </div>
    </div>
  </div>

  <!-- ==================== TAB 2: WRITE ==================== -->
  <div x-show="tab==='write'">
    <div class="card">
      <h3>
        <span>Add an NDEF Record</span>
        <div class="row">
          <button class="btn-sm" @click="saveTemplate()">⬇ Save Layout</button>
          <label class="btn btn-sm" style="margin:0">⬆ Load Layout<input type="file" accept=".json" @change="loadTemplate($event)" style="display:none"></label>
          <button class="btn-sm" @click="writeRecords=[]; updateNdefSize()" x-show="writeRecords.length">Clear All</button>
        </div>
      </h3>
      <div class="picker-grid">
        <template x-for="rt in recordTypes" :key="rt.kind">
          <button class="picker-btn" @click="openNewRecord(rt.kind)">
            <span style="font-size:18px" x-text="rt.icon"></span>
            <span style="font-weight:700;font-size:12.5px" x-text="rt.label"></span>
            <span style="font-size:11px;color:var(--muted)" x-text="rt.hint"></span>
          </button>
        </template>
      </div>
    </div>

    <div class="card">
      <h3>
        <span>Tag Record Layout (Drag to Reorder)</span>
        <div class="row">
          <span class="mono muted" style="font-size:12px" x-text="ndefSize.ndef_bytes + 'B NDEF (' + ndefSize.tlv_bytes + 'B on tag)'"></span>
          <select x-model.number="targetCapacity" style="font-size:12px;padding:4px 8px">
            <option value="144">NTAG213 (144B)</option>
            <option value="504">NTAG215 (504B)</option>
            <option value="888">NTAG216 (888B)</option>
            <option value="48">Ultralight (48B)</option>
          </select>
        </div>
      </h3>
      <div class="bar-wrap" style="margin-bottom:12px">
        <div class="bar-fill" :style="'width:' + Math.min(100, (ndefSize.tlv_bytes / targetCapacity) * 100) + '%;background:' + (ndefSize.tlv_bytes > targetCapacity ? 'var(--red)' : 'var(--accent)')"></div>
      </div>

      <template x-if="writeRecords.length === 0">
        <div class="muted" style="padding:24px 0;text-align:center">No records yet — click any record type above to add one, or load records from the Read tab.</div>
      </template>

      <template x-for="(r, idx) in writeRecords" :key="r._uid">
        <div class="rec-card"
             draggable="true"
             @dragstart="dragIdx = idx"
             @dragover.prevent="dragOverIdx = idx"
             @dragleave="dragOverIdx = -1"
             @drop.prevent="dropRecord(idx)"
             :class="dragOverIdx === idx && 'drag-over'">
          <span class="muted" style="cursor:grab;font-size:16px">⠿</span>
          <div class="rec-icon" x-text="recordMeta(r.kind).icon"></div>
          <div class="rec-body">
            <div class="rec-title" x-text="(idx + 1) + '. ' + recordMeta(r.kind).label"></div>
            <div class="rec-sub" x-text="recordPreview(r)"></div>
          </div>
          <div class="row">
            <button class="btn-sm" @click="moveRecord(idx, -1)" :disabled="idx === 0">↑</button>
            <button class="btn-sm" @click="moveRecord(idx, 1)" :disabled="idx === writeRecords.length - 1">↓</button>
            <button class="btn-sm" @click="openEditRecord(idx)">Edit</button>
            <button class="btn-sm" @click="duplicateRecord(idx)">Dup</button>
            <button class="btn-sm" @click="removeRecord(idx)" style="color:var(--red)">✕</button>
          </div>
        </div>
      </template>

      <div class="row" style="margin-top:14px;justify-content:space-between">
        <div class="row">
          <input type="text" x-model="writePassword" placeholder="Optional PWD (8 hex)" style="width:170px" class="mono">
          <label class="row" style="font-size:12.5px"><input type="checkbox" x-model="writeVerify"> Verify read-back</label>
        </div>
        <div class="row">
          <button class="btn-green" @click="emulateWriteRecords()" :disabled="!connected || !writeRecords.length">📡 Emulate These Records</button>
          <button class="btn-primary" @click="writeToTag()" :disabled="!connected || busy || !writeRecords.length">
            <span x-text="busy ? 'Writing…' : '💾 Write to Tag (' + ndefSize.tlv_bytes + 'B)'"></span>
          </button>
        </div>
      </div>
    </div>
  </div>

  <!-- ==================== TAB 3: CLONE & OTHER ==================== -->
  <div x-show="tab==='clone'">
    <div class="grid2">
      <!-- Clone -->
      <div class="card">
        <h3>🧬 Clone / Duplicate Tag</h3>
        <p class="muted" style="margin-top:0">1. Read a source tag on the Read tab. 2. Place a blank/target tag on the reader and click Clone.</p>
        <div class="kv" style="margin-bottom:12px">
          <div class="kv-label">Loaded Source Tag</div>
          <div class="kv-val" x-text="lastTag ? (lastTag.chip + ' · UID ' + lastTag.uid + ' · ' + lastTag.records.length + ' record(s)') : 'None — read a tag first'"></div>
        </div>
        <div class="field">
          <label>Clone Mode</label>
          <select x-model="cloneMode">
            <option value="ndef">NDEF Records Clone (works across different tag sizes)</option>
            <option value="full">Full User Memory Clone (page-for-page, matching Type 2 chip)</option>
          </select>
        </div>
        <div class="field">
          <label>Target Tag Password (optional, 8 hex)</label>
          <input type="text" x-model="clonePassword" placeholder="Leave empty if unprotected" class="mono">
        </div>
        <button class="btn-primary" @click="cloneTag()" :disabled="!connected || !lastTag || busy">🧬 Tap Target &amp; Clone</button>
      </div>

      <!-- Erase / Format -->
      <div class="card">
        <h3>🧹 Erase / Format Tag</h3>
        <p class="muted" style="margin-top:0">Clears all user memory pages and optionally writes a fresh NFC Forum NDEF Capability Container + empty NDEF TLV.</p>
        <div class="field">
          <label>Tag Password (optional, 8 hex)</label>
          <input type="text" x-model="erasePassword" placeholder="Leave empty if unprotected" class="mono">
        </div>
        <label class="row" style="margin-bottom:12px"><input type="checkbox" x-model="eraseFormat"> Format as clean NDEF tag after erasing</label>
        <button class="btn-blue" @click="eraseTag()" :disabled="!connected || busy">🧹 Erase &amp; Format Tag</button>
      </div>
    </div>

    <div class="grid2">
      <!-- Password Protection -->
      <div class="card">
        <h3>🔑 NTAG21x Password Protection</h3>
        <div class="grid2" style="gap:10px">
          <div class="field"><label>New Password (4 bytes / 8 hex)</label><input type="text" x-model="pwdForm.password" placeholder="e.g. 12345678" class="mono"></div>
          <div class="field"><label>PACK Acknowledge (2 bytes / 4 hex)</label><input type="text" x-model="pwdForm.pack" placeholder="e.g. AABB" class="mono"></div>
          <div class="field"><label>AUTH0 Start Page (4 = all user mem)</label><input type="number" x-model.number="pwdForm.auth0" min="0" max="255"></div>
          <div class="field"><label>Current Password (if already set)</label><input type="text" x-model="pwdForm.current_password" placeholder="Optional 8 hex" class="mono"></div>
        </div>
        <label class="row" style="margin-bottom:12px"><input type="checkbox" x-model="pwdForm.protect_read"> Also require password for reading (unchecked = write-protect only)</label>
        <div class="row">
          <button class="btn-primary" @click="setPassword()" :disabled="!connected || busy">Set Password</button>
          <button @click="removePassword()" :disabled="!connected || busy">Remove Password</button>
        </div>
      </div>

      <!-- Guarded Permanent Write Lock -->
      <div class="card danger-box">
        <h3 style="color:var(--red)">🔒 Permanent Write Lock (Irreversible)</h3>
        <p style="margin-top:0;font-size:12.5px">Making a tag read-only burns OTP lock bits in hardware and <b>cannot be undone</b>. It is disabled by default to prevent accidents.</p>
        <label class="row" style="margin-bottom:10px;font-weight:600">
          <input type="checkbox" x-model="lockArmed" @change="if(lockArmed) fetchLockPreview()">
          I understand this is permanent — arm Lock controls
        </label>
        <div x-show="lockArmed">
          <div class="kv" style="margin-bottom:10px" x-show="lockPreview">
            <div class="kv-label">Exact Lock Bytes Preview (<span x-text="lockPreview ? lockPreview.chip : ''"></span>)</div>
            <template x-for="w in (lockPreview ? lockPreview.writes : [])" :key="w.page">
              <div class="mono" style="font-size:11.5px" x-text="'Page ' + w.page + ': ' + w.bytes + ' (' + w.desc + ')'"></div>
            </template>
          </div>
          <div class="field">
            <label>Type <b>LOCK</b> to enable the button:</label>
            <input type="text" x-model="lockPhrase" placeholder="Type LOCK" class="mono">
          </div>
          <button class="btn-danger" @click="lockTag()" :disabled="!connected || busy || lockPhrase !== 'LOCK'">🔒 Permanently Lock Tag</button>
        </div>
      </div>
    </div>
  </div>

  <!-- ==================== TAB 4: EMULATE ==================== -->
  <div x-show="tab==='emulate'">
    <div class="card">
      <h3>
        <span>📡 NFC Forum Type 4 Tag Emulation (Phone-Scannable)</span>
        <span class="pill" :class="emulation.running ? 'pill-green' : 'pill-amber'" x-text="emulation.running ? '◉ ACTIVE — Tap phone to PN532' : '○ Idle'"></span>
      </h3>
      <p class="muted" style="margin-top:0">Emulates an ISO 14443-4 NDEF Type 4 Tag using PN532 <code>TgInitAsTarget</code> / <code>TgGetData</code> / <code>TgSetData</code>. Read any tag first or build records on the Write tab, then start emulation and scan your PN532 with an iPhone or Android phone.</p>

      <div class="grid2">
        <div>
          <div class="field">
            <label>Emulation Source</label>
            <select x-model="emuSource">
              <option value="last_tag">Last Read Tag (<span x-text="lastTag ? lastTag.records.length + ' records' : 'none'"></span>)</option>
              <option value="write_tab">Write Tab Layout (<span x-text="writeRecords.length + ' records'"></span>)</option>
              <option value="custom_hex">Custom Raw NDEF Hex</option>
            </select>
          </div>
          <div class="field" x-show="emuSource === 'custom_hex'">
            <label>Raw NDEF Message Hex</label>
            <textarea rows="3" x-model="emuCustomHex" class="mono" placeholder="D1 01 0B 55 04 65 78 61 6D 70 6C 65 2E 63 6F 6D"></textarea>
          </div>
          <div class="row">
            <div class="field" style="flex:1"><label>Emulated UID Suffix (3 bytes / 6 hex; PN532 prepends 0x08)</label><input type="text" x-model="emuUid" class="mono" placeholder="123456"></div>
            <label class="row" style="margin-top:12px"><input type="checkbox" x-model="emuWritable"> Allow reader writes</label>
          </div>
          <div class="row" style="margin-top:8px">
            <button class="btn-green" @click="startEmulation()" :disabled="!connected || emulation.running">▶ Start Emulation</button>
            <button class="btn-danger" @click="stopEmulation()" :disabled="!emulation.running">■ Stop Emulation</button>
          </div>
        </div>

        <div class="grid-kv" style="align-content:start">
          <div class="kv"><div class="kv-label">Emulated UID</div><div class="kv-val" x-text="emulation.uid || '—'"></div></div>
          <div class="kv"><div class="kv-label">NDEF Payload</div><div class="kv-val" x-text="(emulation.ndef_bytes || 0) + ' bytes'"></div></div>
          <div class="kv"><div class="kv-label">Reader Taps</div><div class="kv-val" x-text="emulation.tap_count || 0"></div></div>
          <div class="kv"><div class="kv-label">APDUs Served</div><div class="kv-val" x-text="emulation.apdu_count || 0"></div></div>
          <div class="kv" style="grid-column:1/-1"><div class="kv-label">Status</div><div class="kv-val" x-text="emulation.last_event || 'Idle'"></div></div>
        </div>
      </div>
    </div>
  </div>

  <!-- ==================== TAB 5: TERMINAL ==================== -->
  <div x-show="tab==='terminal'">
    <div class="card">
      <h3>⌨️ Manual PN532 Command Terminal</h3>
      <div class="row" style="margin-bottom:10px">
        <select @change="if($event.target.value){ termHex = $event.target.value; termRaw = false; }" style="flex:1;min-width:260px">
          <option value="">— Insert a PN532 Command Preset —</option>
          <template x-for="p in presets" :key="p.name">
            <option :value="p.payload" x-text="p.name + '  [' + p.payload + ']  — ' + p.desc"></option>
          </template>
        </select>
        <label class="row" style="font-size:12.5px"><input type="checkbox" x-model="termRaw"> Raw serial bytes (don't auto-wrap PN532 frame)</label>
      </div>
      <div class="row" style="margin-bottom:12px">
        <input type="text" x-model="termHex" @keydown.enter="sendTerminal()" placeholder="Payload hex, e.g. 02  or  4A 01 00" class="mono" style="flex:1;font-size:14px">
        <button class="btn-primary" @click="sendTerminal()" :disabled="!connected || busy">Send</button>
        <button @click="termHistory=[]">Clear</button>
      </div>
      <div style="font-size:12px;color:var(--muted);margin-bottom:10px" x-show="!termRaw">
        Payload mode automatically wraps <code>00 00 FF LEN LCS D4 &lt;your bytes&gt; DCS 00</code> and validates ACK + response checksums.
      </div>
      <div style="max-height:420px;overflow-y:auto;border:1px solid var(--border);border-radius:8px;background:var(--card2)">
        <template x-if="!termHistory.length"><div class="muted" style="padding:20px;text-align:center">No commands sent yet. Pick a preset or enter hex bytes above.</div></template>
        <template x-for="(h, i) in termHistory" :key="i">
          <div style="padding:9px 12px;border-bottom:1px solid var(--border);font-family:var(--mono);font-size:12px">
            <div style="font-weight:700" :style="h.ok ? 'color:var(--green)' : 'color:var(--red)'" x-text="h.ts + '  ' + h.decoded"></div>
            <div class="log-tx" x-text="'TX → ' + h.tx_hex"></div>
            <div class="log-rx" x-show="h.rx_hex" x-text="'RX ← ' + h.rx_hex"></div>
          </div>
        </template>
      </div>
    </div>
  </div>

  <!-- ==================== TAB 6: ACTIVITY & BYTE LOG ==================== -->
  <div x-show="tab==='log'">
    <div class="card">
      <h3>
        <span>📜 Human-Readable Interaction &amp; Byte Log</span>
        <div class="row">
          <input type="text" x-model="logSearch" placeholder="Filter text or hex…" style="width:190px">
          <select x-model="logCat" style="width:125px">
            <option value="">All Categories</option>
            <option value="tag">Tag</option>
            <option value="ndef">NDEF</option>
            <option value="emulation">Emulation</option>
            <option value="pn532">PN532</option>
            <option value="serial">Serial</option>
            <option value="system">System</option>
          </select>
          <label class="row" style="font-size:12px"><input type="checkbox" x-model="logShowBytes"> Show raw bytes</label>
          <button class="btn-sm" @click="exportLogs()">⬇ Export</button>
          <button class="btn-sm" @click="clearLogs()">Clear</button>
        </div>
      </h3>
      <div style="max-height:540px;overflow-y:auto;border:1px solid var(--border);border-radius:8px;background:var(--card2)">
        <template x-if="filteredLogs().length === 0">
          <div class="muted" style="padding:24px;text-align:center">No log entries yet.</div>
        </template>
        <template x-for="e in filteredLogs()" :key="e.id">
          <div class="log-row">
            <span class="muted" x-text="e.ts"></span>
            <span class="pill" :class="logPillClass(e.level)" x-text="e.category"></span>
            <div>
              <div style="font-family:inherit;font-weight:600" x-text="e.summary"></div>
              <template x-if="logShowBytes && e.tx_hex">
                <div class="log-hex log-tx" x-text="'TX (' + e.tx_len + 'B) → ' + e.tx_hex"></div>
              </template>
              <template x-if="logShowBytes && e.rx_hex">
                <div class="log-hex log-rx" x-text="'RX (' + e.rx_len + 'B) ← ' + e.rx_hex"></div>
              </template>
            </div>
          </div>
        </template>
      </div>
    </div>
  </div>

  <!-- ==================== TAB 7: HARDWARE ==================== -->
  <div x-show="tab==='hardware'">
    <div class="grid2">
      <div class="card">
        <h3>🔬 PN532 Self-Tests (Diagnose 0x00)</h3>
        <div class="row" style="margin-bottom:10px">
          <button @click="runDiagnose(0, 'Comm Line')" :disabled="!connected || busy">Comm Line</button>
          <button @click="runDiagnose(1, 'ROM Test')" :disabled="!connected || busy">ROM Test</button>
          <button @click="runDiagnose(2, 'RAM Test')" :disabled="!connected || busy">RAM Test</button>
          <button @click="runDiagnose(7, 'Antenna Test')" :disabled="!connected || busy">Antenna Test</button>
          <button @click="getGeneralStatus()" :disabled="!connected || busy">General Status</button>
        </div>
        <div class="kv" x-show="hwResult">
          <div class="kv-label">Last Hardware Result</div>
          <div class="kv-val" x-text="hwResult"></div>
        </div>
      </div>

      <div class="card">
        <h3>📶 RF Field &amp; Registers</h3>
        <div class="row" style="margin-bottom:14px">
          <button class="btn-green" @click="setRf(true)" :disabled="!connected || busy">RF Field ON</button>
          <button class="btn-danger" @click="setRf(false)" :disabled="!connected || busy">RF Field OFF</button>
          <span class="pill" :class="rfFieldOn ? 'pill-green' : 'pill-red'" x-text="rfFieldOn ? 'RF ON' : 'RF OFF'"></span>
        </div>
        <div class="row">
          <input type="text" x-model="regAddr" placeholder="Addr e.g. 6302" class="mono" style="width:120px">
          <input type="text" x-model="regVal" placeholder="Val e.g. 80" class="mono" style="width:100px">
          <button @click="readReg()" :disabled="!connected || busy">Read Reg</button>
          <button @click="writeReg()" :disabled="!connected || busy">Write Reg</button>
        </div>
      </div>

      <div class="card">
        <h3>🔌 GPIO Pins (P3 &amp; P7)</h3>
        <div class="row" style="margin-bottom:10px">
          <button @click="readGpio()" :disabled="!connected || busy">Read GPIO</button>
          <span class="mono muted" x-show="gpio" x-text="gpio ? ('P3=0x' + gpio.p3.toString(16).padStart(2,'0') + '  P7=0x' + gpio.p7.toString(16).padStart(2,'0') + '  I0I1=0x' + gpio.i0i1.toString(16).padStart(2,'0')) : ''"></span>
        </div>
        <div class="row" x-show="gpio">
          <template x-for="bit in [0,1,2,3,4,5]" :key="bit">
            <button class="btn-sm" :class="(gpio && (gpio.p3 & (1 << bit))) ? 'btn-green' : ''" @click="toggleGpioP3(bit)" x-text="'P3' + bit"></button>
          </template>
        </div>
      </div>
    </div>
  </div>
</div>

<!-- ==================== RECORD EDITOR MODAL ==================== -->
<div class="modal-bg" x-show="modalOpen" @click.self="modalOpen=false" style="display:none">
  <div class="modal">
    <h3 style="margin-top:0">
      <span x-text="(editIdx === -1 ? 'Add ' : 'Edit ') + recordMeta(draft.kind).label + ' Record'"></span>
      <button class="btn-sm" @click="modalOpen=false">✕</button>
    </h3>

    <!-- TEXT -->
    <template x-if="draft.kind === 'text'">
      <div>
        <div class="field"><label>Text</label><textarea rows="3" x-model="draft.text" placeholder="Hello NFC!"></textarea></div>
        <div class="row">
          <div class="field" style="flex:1"><label>Language Code</label><input type="text" x-model="draft.lang" placeholder="en"></div>
          <div class="field" style="flex:1"><label>Encoding</label><select x-model="draft.encoding"><option value="utf-8">UTF-8</option><option value="utf-16">UTF-16</option></select></div>
        </div>
      </div>
    </template>

    <!-- URI -->
    <template x-if="draft.kind === 'uri'">
      <div>
        <div class="field">
          <label>Prefix</label>
          <select x-model="draft.prefix">
            <template x-for="p in uriPrefixes" :key="p">
              <option :value="p" x-text="p || '(none / custom)'"></option>
            </template>
          </select>
        </div>
        <div class="field"><label>URL / URI</label><input type="text" x-model="draft.uri" placeholder="example.com"></div>
      </div>
    </template>

    <!-- SMART POSTER -->
    <template x-if="draft.kind === 'smart_poster'">
      <div>
        <div class="field"><label>Full URL</label><input type="text" x-model="draft.uri" placeholder="https://example.com"></div>
        <div class="field"><label>Title</label><input type="text" x-model="draft.title" placeholder="Visit Example"></div>
        <div class="row">
          <div class="field" style="flex:1"><label>Language</label><input type="text" x-model="draft.lang" placeholder="en"></div>
          <div class="field" style="flex:1"><label>Action</label><select x-model="draft.action"><option value="">Default</option><option value="0">0 — Do action</option><option value="1">1 — Save for later</option><option value="2">2 — Open for editing</option></select></div>
        </div>
        <div class="field"><label>Optional MIME Type</label><input type="text" x-model="draft.mime_type" placeholder="text/html"></div>
      </div>
    </template>

    <!-- WIFI -->
    <template x-if="draft.kind === 'wifi'">
      <div>
        <div class="field"><label>SSID (Network Name)</label><input type="text" x-model="draft.ssid" placeholder="MyWiFi"></div>
        <div class="field"><label>Password / Key</label><input type="text" x-model="draft.password" placeholder="secretpassword"></div>
        <div class="row">
          <div class="field" style="flex:1"><label>Authentication</label>
            <select x-model="draft.auth">
              <option value="wpa2_personal">WPA2-Personal</option>
              <option value="wpa_wpa2_personal">WPA/WPA2-Personal</option>
              <option value="wpa_personal">WPA-Personal</option>
              <option value="open">Open (No Auth)</option>
              <option value="wpa2_enterprise">WPA2-Enterprise</option>
            </select>
          </div>
          <div class="field" style="flex:1"><label>Encryption</label>
            <select x-model="draft.encryption">
              <option value="aes">AES</option>
              <option value="aes_tkip">AES / TKIP</option>
              <option value="tkip">TKIP</option>
              <option value="wep">WEP</option>
              <option value="none">None</option>
            </select>
          </div>
        </div>
        <div class="field"><label>MAC Address (optional)</label><input type="text" x-model="draft.mac" placeholder="FF:FF:FF:FF:FF:FF" class="mono"></div>
      </div>
    </template>

    <!-- VCARD -->
    <template x-if="draft.kind === 'vcard'">
      <div>
        <div class="row">
          <div class="field" style="flex:1"><label>Full Name</label><input type="text" x-model="draft.name" placeholder="Ada Lovelace"></div>
          <div class="field" style="flex:1"><label>Organization</label><input type="text" x-model="draft.org" placeholder="Acme Corp"></div>
        </div>
        <div class="row">
          <div class="field" style="flex:1"><label>Title</label><input type="text" x-model="draft.title" placeholder="Engineer"></div>
          <div class="field" style="flex:1"><label>Phone</label><input type="text" x-model="draft.phone" placeholder="+15551234567"></div>
        </div>
        <div class="row">
          <div class="field" style="flex:1"><label>Email</label><input type="text" x-model="draft.email" placeholder="ada@example.com"></div>
          <div class="field" style="flex:1"><label>Website</label><input type="text" x-model="draft.url" placeholder="https://example.com"></div>
        </div>
        <div class="field"><label>Address</label><input type="text" x-model="draft.address" placeholder="123 Main St"></div>
        <div class="field"><label>Note</label><input type="text" x-model="draft.note"></div>
      </div>
    </template>

    <!-- EMAIL -->
    <template x-if="draft.kind === 'email'">
      <div>
        <div class="field"><label>To</label><input type="email" x-model="draft.to" placeholder="user@example.com"></div>
        <div class="field"><label>Subject</label><input type="text" x-model="draft.subject"></div>
        <div class="field"><label>Body</label><textarea rows="3" x-model="draft.body"></textarea></div>
      </div>
    </template>

    <!-- TEL -->
    <template x-if="draft.kind === 'tel'">
      <div class="field"><label>Phone Number</label><input type="text" x-model="draft.number" placeholder="+15551234567"></div>
    </template>

    <!-- SMS -->
    <template x-if="draft.kind === 'sms'">
      <div>
        <div class="field"><label>Phone Number</label><input type="text" x-model="draft.number" placeholder="+15551234567"></div>
        <div class="field"><label>Message</label><textarea rows="3" x-model="draft.body"></textarea></div>
      </div>
    </template>

    <!-- GEO -->
    <template x-if="draft.kind === 'geo'">
      <div>
        <div class="row">
          <div class="field" style="flex:1"><label>Latitude</label><input type="text" x-model="draft.lat" placeholder="37.7749"></div>
          <div class="field" style="flex:1"><label>Longitude</label><input type="text" x-model="draft.lon" placeholder="-122.4194"></div>
        </div>
        <div class="field"><label>Optional Label / Query</label><input type="text" x-model="draft.query" placeholder="San Francisco"></div>
      </div>
    </template>

    <!-- BLUETOOTH -->
    <template x-if="draft.kind === 'bluetooth'">
      <div>
        <div class="field"><label>Bluetooth MAC Address</label><input type="text" x-model="draft.mac" placeholder="AA:BB:CC:DD:EE:FF" class="mono"></div>
        <div class="field"><label>Device Name (optional)</label><input type="text" x-model="draft.name" placeholder="My Speaker"></div>
        <div class="field"><label>Class of Device (optional 3 bytes hex)</label><input type="text" x-model="draft.cod" placeholder="240404" class="mono"></div>
      </div>
    </template>

    <!-- ANDROID APP RECORD -->
    <template x-if="draft.kind === 'aar'">
      <div>
        <div class="field"><label>Android Package Name</label><input type="text" x-model="draft.package" placeholder="com.spotify.music" class="mono"></div>
        <div class="row" style="margin-bottom:8px">
          <button class="btn-sm" @click="draft.package='com.spotify.music'">Spotify</button>
          <button class="btn-sm" @click="draft.package='com.android.chrome'">Chrome</button>
          <button class="btn-sm" @click="draft.package='com.google.android.apps.maps'">Maps</button>
          <button class="btn-sm" @click="draft.package='io.homeassistant.companion.android'">Home Assistant</button>
        </div>
      </div>
    </template>

    <!-- MIME -->
    <template x-if="draft.kind === 'mime'">
      <div>
        <div class="field"><label>MIME Type</label><input type="text" x-model="draft.mime_type" placeholder="application/json" class="mono"></div>
        <div class="field"><label>Payload</label><textarea rows="3" x-model="draft.payload" class="mono"></textarea></div>
        <label class="row"><input type="checkbox" x-model="draft.as_hex"> Interpret payload as hex bytes</label>
      </div>
    </template>

    <!-- EXTERNAL -->
    <template x-if="draft.kind === 'external'">
      <div>
        <div class="field"><label>External Type (domain:type)</label><input type="text" x-model="draft.ext_type" placeholder="example.com:mytype" class="mono"></div>
        <div class="field"><label>Payload</label><textarea rows="3" x-model="draft.payload" class="mono"></textarea></div>
        <label class="row"><input type="checkbox" x-model="draft.as_hex"> Interpret payload as hex bytes</label>
      </div>
    </template>

    <!-- RAW -->
    <template x-if="draft.kind === 'raw'">
      <div>
        <div class="row">
          <div class="field" style="flex:1"><label>TNF (0-6)</label><input type="number" x-model.number="draft.tnf" min="0" max="6"></div>
          <div class="field" style="flex:2"><label>Type String</label><input type="text" x-model="draft.type_str" class="mono"></div>
        </div>
        <div class="field"><label>Payload Hex</label><textarea rows="3" x-model="draft.payload_hex" class="mono" placeholder="DE AD BE EF"></textarea></div>
      </div>
    </template>

    <div class="row" style="justify-content:flex-end;margin-top:14px">
      <button @click="modalOpen=false">Cancel</button>
      <button class="btn-primary" @click="saveDraft()">Save Record</button>
    </div>
  </div>
</div>

<!-- TOAST -->
<div class="toast" x-show="toast.show" :class="'toast-' + toast.kind" x-text="toast.msg" style="display:none"></div>

<script>
function app() {
  return {
    dark: window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches,
    tab: 'read',
    connected: false,
    busy: false,
    port: '',
    selectedPort: '',
    baudrate: 115200,
    ports: [],
    firmware: null,
    rfFieldOn: true,
    presets: [],
    uriPrefixes: ['https://', 'http://', 'https://www.', 'http://www.', ''],
    lastTag: null,
    readPassword: '',

    // Write tab
    writeRecords: [],
    writePassword: '',
    writeVerify: true,
    targetCapacity: 504,
    ndefSize: { ndef_bytes: 0, tlv_bytes: 0 },
    dragIdx: -1,
    dragOverIdx: -1,
    modalOpen: false,
    editIdx: -1,
    draft: { kind: 'text' },
    _recSeq: 1,

    // Clone / Other
    cloneMode: 'ndef',
    clonePassword: '',
    erasePassword: '',
    eraseFormat: true,
    pwdForm: { password: '', pack: '0000', auth0: 4, protect_read: false, current_password: '' },
    lockArmed: false,
    lockPhrase: '',
    lockPreview: null,

    // Emulate
    emulation: { running: false, uid: '', ndef_bytes: 0, tap_count: 0, apdu_count: 0, last_event: 'Idle' },
    emuSource: 'last_tag',
    emuCustomHex: '',
    emuUid: '123456',
    emuWritable: false,

    // Terminal
    termHex: '02',
    termRaw: false,
    termHistory: [],

    // Log
    logs: [],
    logSearch: '',
    logCat: '',
    logShowBytes: true,

    // Hardware
    hwResult: '',
    regAddr: '6302',
    regVal: '00',
    gpio: null,

    toast: { show: false, msg: '', kind: 'info', _t: null },

    recordTypes: [
      { kind: 'text', icon: '📝', label: 'Text', hint: 'Plain text + lang' },
      { kind: 'uri', icon: '🔗', label: 'URL / URI', hint: 'Website or link' },
      { kind: 'wifi', icon: '📶', label: 'Wi-Fi', hint: 'Tap to join Wi-Fi' },
      { kind: 'vcard', icon: '👤', label: 'Contact', hint: 'vCard 3.0' },
      { kind: 'smart_poster', icon: '🪧', label: 'Smart Poster', hint: 'URL + title + action' },
      { kind: 'email', icon: '✉️', label: 'Email', hint: 'mailto: link' },
      { kind: 'tel', icon: '📞', label: 'Phone', hint: 'tel: number' },
      { kind: 'sms', icon: '💬', label: 'SMS', hint: 'Number + message' },
      { kind: 'geo', icon: '📍', label: 'Location', hint: 'GPS lat/lon' },
      { kind: 'bluetooth', icon: '🎧', label: 'Bluetooth', hint: 'OOB MAC pairing' },
      { kind: 'aar', icon: '📱', label: 'Launch App', hint: 'Android AAR' },
      { kind: 'mime', icon: '📄', label: 'Custom MIME', hint: 'JSON, XML, etc.' },
      { kind: 'external', icon: '🧩', label: 'External', hint: 'domain:type' },
      { kind: 'raw', icon: '🧱', label: 'Raw / Empty', hint: 'Any TNF & hex' },
    ],

    async init() {
      await this.refreshStatus();
      await this.loadLogs();
      this.startLogStream();
      setInterval(() => { if (this.emulation.running) this.refreshStatus(); }, 1500);
    },

    notify(msg, kind = 'ok') {
      clearTimeout(this.toast._t);
      this.toast = { show: true, msg, kind, _t: setTimeout(() => { this.toast.show = false; }, 3800) };
    },

    async api(url, body = null) {
      const opts = body !== null
        ? { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) }
        : { method: 'GET' };
      const r = await fetch(url, opts);
      const data = await r.json();
      if (!r.ok || data.ok === false) throw new Error(data.error || ('HTTP ' + r.status));
      return data;
    },

    async refreshStatus() {
      try {
        const s = await this.api('/api/status');
        this.connected = s.connected;
        this.port = s.port || '';
        this.ports = s.ports || [];
        if (!this.selectedPort && s.auto_port) this.selectedPort = s.auto_port;
        this.firmware = s.firmware;
        this.rfFieldOn = s.rf_field_on;
        this.emulation = s.emulation || this.emulation;
        this.presets = s.presets || [];
        if (s.uri_prefixes && s.uri_prefixes.length) this.uriPrefixes = s.uri_prefixes;
        if (s.last_tag && !this.lastTag) this.lastTag = s.last_tag;
      } catch (e) {}
    },

    async connect() {
      this.busy = true;
      try {
        const res = await this.api('/api/connect', { port: this.selectedPort, baudrate: this.baudrate });
        this.notify('Connected to ' + res.firmware.ic_name + ' FW ' + res.firmware.firmware);
        await this.refreshStatus();
      } catch (e) { this.notify(e.message, 'err'); }
      finally { this.busy = false; }
    },

    async disconnect() {
      await this.api('/api/disconnect', {});
      this.notify('Disconnected', 'info');
      await this.refreshStatus();
    },

    async readTag() {
      this.busy = true;
      try {
        const res = await this.api('/api/tag/read', { password: this.readPassword });
        this.lastTag = res.tag;
        if (res.tag.user_bytes) this.targetCapacity = res.tag.user_bytes;
        this.notify('Read ' + res.tag.chip + ' (' + res.tag.records.length + ' record' + (res.tag.records.length === 1 ? '' : 's') + ')');
      } catch (e) { this.notify(e.message, 'err'); }
      finally { this.busy = false; }
    },

    loadTagToWrite() {
      if (!this.lastTag) return;
      this.writeRecords = (this.lastTag.records || []).map(r => ({ ...r, _uid: this._recSeq++ }));
      this.tab = 'write';
      this.updateNdefSize();
      this.notify('Loaded ' + this.writeRecords.length + ' record(s) into Write tab', 'info');
    },

    recordMeta(kind) {
      return this.recordTypes.find(t => t.kind === kind) || { icon: '🧱', label: kind || 'Raw', hint: '' };
    },

    recordPreview(r) {
      if (r.kind === 'text') return `[${r.lang || 'en'}] ${r.text || ''}`;
      if (r.kind === 'uri') return (r.prefix || '') + (r.uri || '');
      if (r.kind === 'wifi') return `SSID: ${r.ssid || ''} (${r.auth || 'wpa2_personal'})`;
      if (r.kind === 'vcard') return `${r.name || ''} ${r.email || r.phone || ''}`.trim();
      if (r.kind === 'smart_poster') return `${r.title || ''} — ${r.uri || ''}`;
      if (r.kind === 'email') return `mailto:${r.to || ''}`;
      if (r.kind === 'tel') return `tel:${r.number || ''}`;
      if (r.kind === 'sms') return `sms:${r.number || ''} ${r.body || ''}`;
      if (r.kind === 'geo') return `geo:${r.lat || ''},${r.lon || ''}`;
      if (r.kind === 'bluetooth') return `${r.name || 'BT'} (${r.mac || ''})`;
      if (r.kind === 'aar') return r.package || '';
      if (r.kind === 'mime') return `${r.mime_type || ''}: ${(r.payload || '').slice(0, 60)}`;
      if (r.kind === 'external') return `${r.ext_type || ''}: ${(r.payload || '').slice(0, 60)}`;
      return `TNF=${r.tnf || 0} ${r.type_str || ''} ${r.payload_hex || ''}`;
    },

    openNewRecord(kind) {
      this.editIdx = -1;
      const defaults = {
        text: { kind: 'text', lang: 'en', encoding: 'utf-8', text: '' },
        uri: { kind: 'uri', prefix: 'https://', uri: '' },
        smart_poster: { kind: 'smart_poster', uri: 'https://', title: '', lang: 'en', action: '0', mime_type: '' },
        wifi: { kind: 'wifi', ssid: '', password: '', auth: 'wpa2_personal', encryption: 'aes', mac: '' },
        vcard: { kind: 'vcard', name: '', org: '', title: '', phone: '', email: '', url: '', address: '', note: '' },
        email: { kind: 'email', to: '', subject: '', body: '' },
        tel: { kind: 'tel', number: '' },
        sms: { kind: 'sms', number: '', body: '' },
        geo: { kind: 'geo', lat: '', lon: '', query: '' },
        bluetooth: { kind: 'bluetooth', mac: '', name: '', cod: '' },
        aar: { kind: 'aar', package: '' },
        mime: { kind: 'mime', mime_type: 'application/json', payload: '', as_hex: false },
        external: { kind: 'external', ext_type: 'example.com:custom', payload: '', as_hex: false },
        raw: { kind: 'raw', tnf: 5, type_str: '', payload_hex: '' },
      };
      this.draft = { ...(defaults[kind] || defaults.raw) };
      this.modalOpen = true;
    },

    openEditRecord(idx) {
      this.editIdx = idx;
      this.draft = { ...this.writeRecords[idx] };
      this.modalOpen = true;
    },

    saveDraft() {
      if (this.editIdx === -1) {
        this.writeRecords.push({ ...this.draft, _uid: this._recSeq++ });
      } else {
        this.writeRecords[this.editIdx] = { ...this.draft, _uid: this.writeRecords[this.editIdx]._uid };
      }
      this.modalOpen = false;
      this.updateNdefSize();
    },

    duplicateRecord(idx) {
      this.writeRecords.splice(idx + 1, 0, { ...this.writeRecords[idx], _uid: this._recSeq++ });
      this.updateNdefSize();
    },

    removeRecord(idx) {
      this.writeRecords.splice(idx, 1);
      this.updateNdefSize();
    },

    moveRecord(idx, delta) {
      const ni = idx + delta;
      if (ni < 0 || ni >= this.writeRecords.length) return;
      const [item] = this.writeRecords.splice(idx, 1);
      this.writeRecords.splice(ni, 0, item);
    },

    dropRecord(targetIdx) {
      if (this.dragIdx === -1 || this.dragIdx === targetIdx) { this.dragOverIdx = -1; return; }
      const [item] = this.writeRecords.splice(this.dragIdx, 1);
      this.writeRecords.splice(targetIdx, 0, item);
      this.dragIdx = -1;
      this.dragOverIdx = -1;
    },

    async updateNdefSize() {
      try {
        const res = await this.api('/api/ndef/size', { records: this.writeRecords });
        this.ndefSize = res;
      } catch (e) {}
    },

    async writeToTag() {
      this.busy = true;
      try {
        const res = await this.api('/api/tag/write', { records: this.writeRecords, password: this.writePassword, verify: this.writeVerify });
        this.notify(`Wrote ${res.result.ndef_bytes}B to ${res.result.chip} (verified=${res.result.verified})`);
      } catch (e) { this.notify(e.message, 'err'); }
      finally { this.busy = false; }
    },

    async cloneTag() {
      this.busy = true;
      try {
        const res = await this.api('/api/tag/clone', { source_tag: this.lastTag, mode: this.cloneMode, password: this.clonePassword });
        this.notify(`Cloned to ${res.result.chip} (UID ${res.result.uid})`);
      } catch (e) { this.notify(e.message, 'err'); }
      finally { this.busy = false; }
    },

    async eraseTag() {
      this.busy = true;
      try {
        const res = await this.api('/api/tag/erase', { password: this.erasePassword, format_ndef: this.eraseFormat });
        this.notify(`Erased ${res.result.chip}`);
      } catch (e) { this.notify(e.message, 'err'); }
      finally { this.busy = false; }
    },

    async setPassword() {
      this.busy = true;
      try {
        const res = await this.api('/api/tag/password/set', this.pwdForm);
        this.notify(`Password set on ${res.result.chip} (AUTH0=${res.result.auth0})`);
      } catch (e) { this.notify(e.message, 'err'); }
      finally { this.busy = false; }
    },

    async removePassword() {
      this.busy = true;
      try {
        const res = await this.api('/api/tag/password/remove', { current_password: this.pwdForm.current_password || this.pwdForm.password });
        this.notify(`Password removed from ${res.result.chip}`);
      } catch (e) { this.notify(e.message, 'err'); }
      finally { this.busy = false; }
    },

    async fetchLockPreview() {
      try {
        const res = await this.api('/api/tag/lock/preview', { chip: this.lastTag ? this.lastTag.chip : 'NTAG215' });
        this.lockPreview = res.preview;
      } catch (e) {}
    },

    async lockTag() {
      this.busy = true;
      try {
        const res = await this.api('/api/tag/lock', { confirm_irreversible: true, confirm_phrase: this.lockPhrase, password: this.pwdForm.current_password });
        this.notify(`Permanently locked ${res.result.chip}`, 'info');
        this.lockArmed = false;
        this.lockPhrase = '';
      } catch (e) { this.notify(e.message, 'err'); }
      finally { this.busy = false; }
    },

    async emulateLastTag() {
      this.emuSource = 'last_tag';
      if (this.lastTag && this.lastTag.uid_compact) this.emuUid = this.lastTag.uid_compact.slice(-6);
      this.tab = 'emulate';
      await this.startEmulation();
    },

    async emulateWriteRecords() {
      this.emuSource = 'write_tab';
      this.tab = 'emulate';
      await this.startEmulation();
    },

    async startEmulation() {
      try {
        const payload = { uid: this.emuUid, writable: this.emuWritable };
        if (this.emuSource === 'write_tab') payload.records = this.writeRecords;
        else if (this.emuSource === 'custom_hex') payload.ndef_hex = this.emuCustomHex;
        else if (this.lastTag) payload.ndef_hex = this.lastTag.ndef_hex;
        const res = await this.api('/api/emulate/start', payload);
        this.emulation = res.emulation;
        this.notify('Card emulation started — tap your phone to the PN532!');
      } catch (e) { this.notify(e.message, 'err'); }
    },

    async stopEmulation() {
      const res = await this.api('/api/emulate/stop', {});
      this.emulation = res.emulation;
      this.notify('Card emulation stopped', 'info');
    },

    async sendTerminal() {
      this.busy = true;
      const ts = new Date().toTimeString().slice(0, 8);
      try {
        const res = await this.api('/api/terminal/send', { hex: this.termHex, raw: this.termRaw });
        this.termHistory.unshift({ ts, ok: true, tx_hex: res.tx_hex, rx_hex: res.rx_hex, decoded: res.decoded });
      } catch (e) {
        this.termHistory.unshift({ ts, ok: false, tx_hex: this.termHex, rx_hex: '', decoded: e.message });
      } finally { this.busy = false; }
    },

    async loadLogs() {
      try {
        const res = await this.api('/api/logs');
        this.logs = (res.entries || []).reverse();
      } catch (e) {}
    },

    startLogStream() {
      const es = new EventSource('/api/logs/stream');
      es.onmessage = (ev) => {
        try {
          const entry = JSON.parse(ev.data);
          this.logs.unshift(entry);
          if (this.logs.length > 1500) this.logs.pop();
        } catch (e) {}
      };
    },

    filteredLogs() {
      const q = this.logSearch.trim().toLowerCase();
      return this.logs.filter(e => {
        if (this.logCat && e.category !== this.logCat) return false;
        if (!q) return true;
        return (e.summary || '').toLowerCase().includes(q)
            || (e.tx_hex || '').toLowerCase().includes(q)
            || (e.rx_hex || '').toLowerCase().includes(q);
      });
    },

    logPillClass(lvl) {
      if (lvl === 'error') return 'pill-red';
      if (lvl === 'warn') return 'pill-amber';
      if (lvl === 'tag') return 'pill-green';
      if (lvl === 'emu') return 'pill-purple';
      return 'pill-blue';
    },

    async clearLogs() {
      await this.api('/api/logs/clear', {});
      this.logs = [];
    },

    exportLogs() { this.downloadJson(this.logs, 'pn532-log.json'); },
    exportTagJson() { if (this.lastTag) this.downloadJson(this.lastTag, `tag-${this.lastTag.uid_compact || 'dump'}.json`); },
    saveTemplate() { this.downloadJson(this.writeRecords, 'ndef-layout.json'); },
    loadTemplate(ev) {
      const f = ev.target.files[0];
      if (!f) return;
      const rd = new FileReader();
      rd.onload = () => {
        try {
          const arr = JSON.parse(rd.result);
          this.writeRecords = arr.map(r => ({ ...r, _uid: this._recSeq++ }));
          this.updateNdefSize();
          this.notify('Loaded ' + this.writeRecords.length + ' record(s)');
        } catch (e) { this.notify('Invalid JSON file', 'err'); }
      };
      rd.readAsText(f);
    },

    downloadJson(obj, filename) {
      const blob = new Blob([JSON.stringify(obj, null, 2)], { type: 'application/json' });
      const a = document.createElement('a');
      a.href = URL.createObjectURL(blob);
      a.download = filename;
      a.click();
    },

    copyText(txt) { navigator.clipboard.writeText(txt); this.notify('Copied to clipboard', 'info'); },

    async runDiagnose(id, name) {
      this.busy = true;
      try {
        const res = await this.api('/api/hw/diagnose', { test_id: id });
        this.hwResult = `${name}: ${res.passed ? 'PASS' : 'CHECK'} (RX: ${res.rx_hex})`;
      } catch (e) { this.notify(e.message, 'err'); }
      finally { this.busy = false; }
    },

    async getGeneralStatus() {
      this.busy = true;
      try {
        const res = await this.api('/api/hw/general_status', {});
        this.hwResult = JSON.stringify(res.status);
      } catch (e) { this.notify(e.message, 'err'); }
      finally { this.busy = false; }
    },

    async setRf(on) {
      this.busy = true;
      try {
        const res = await this.api('/api/hw/rf', { on });
        this.rfFieldOn = res.rf_field_on;
        this.notify('RF Field ' + (on ? 'ON' : 'OFF'));
      } catch (e) { this.notify(e.message, 'err'); }
      finally { this.busy = false; }
    },

    async readReg() {
      try {
        const res = await this.api('/api/hw/register/read', { addr: this.regAddr });
        this.regVal = res.value.replace('0x', '');
        this.hwResult = `Register ${res.addr} = ${res.value}`;
      } catch (e) { this.notify(e.message, 'err'); }
    },

    async writeReg() {
      try {
        const res = await this.api('/api/hw/register/write', { addr: this.regAddr, value: this.regVal });
        this.hwResult = `Wrote Register ${res.addr} = ${res.value}`;
      } catch (e) { this.notify(e.message, 'err'); }
    },

    async readGpio() {
      try {
        const res = await this.api('/api/hw/gpio/read', {});
        this.gpio = res.gpio;
      } catch (e) { this.notify(e.message, 'err'); }
    },

    async toggleGpioP3(bit) {
      if (!this.gpio) return;
      const nextP3 = this.gpio.p3 ^ (1 << bit);
      try {
        const res = await this.api('/api/hw/gpio/write', { p3: nextP3 });
        this.gpio = res.gpio;
      } catch (e) { this.notify(e.message, 'err'); }
    },
  };
}
</script>
</body>
</html>
"""


def main() -> int:
    parser = argparse.ArgumentParser(description="PN532 NFC Studio — Single-file PN532 utility & Alpine.js Web UI")
    parser.add_argument("--port", help="Serial port (auto-detected if omitted)")
    parser.add_argument("--baud", type=int, default=115200, help="Serial baud rate (default: 115200)")
    parser.add_argument("--host", default="127.0.0.1", help="Web UI bind host (default: 127.0.0.1)")
    parser.add_argument("--http-port", type=int, default=8765, help="Web UI HTTP port (default: 8765)")
    parser.add_argument("--no-browser", action="store_true", help="Do not open browser automatically")
    parser.add_argument("--no-autoconnect", action="store_true", help="Do not auto-connect serial on startup")
    args = parser.parse_args()

    ctx = StudioContext()
    if not args.no_autoconnect:
        try:
            ctx.driver.connect(port=args.port, baudrate=args.baud)
        except Exception as exc:
            ctx.log.add(f"Startup auto-connect skipped: {exc}", level="warn", category="serial")

    server = ReusableThreadingHTTPServer((args.host, args.http_port), make_handler(ctx))
    url = f"http://{args.host}:{args.http_port}"
    print(f"PN532 NFC Studio running at {url}  (Ctrl+C to stop)")
    if not args.no_browser:
        threading.Timer(0.4, lambda: webbrowser.open(url)).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down PN532 NFC Studio…")
    finally:
        if ctx.emulator.running:
            ctx.emulator.stop()
        ctx.driver.disconnect()
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
