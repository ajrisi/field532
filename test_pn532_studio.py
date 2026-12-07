#!/usr/bin/env python3
"""
Comprehensive test suite for PN532 NFC Studio (pn532_studio.py).

Runs offline against a realistic MockPN532 HSU + NTAG215 simulator by default:
    .venv/bin/python -m unittest -v test_pn532_studio.py

Optional live PN532 hardware verification (never locks real tags!):
    RUN_HARDWARE_TESTS=1 .venv/bin/python -m unittest -v test_pn532_studio.py
    RUN_HARDWARE_TESTS=1 RUN_LIVE_TAG_TESTS=1 .venv/bin/python -m unittest -v test_pn532_studio.py
"""

from __future__ import annotations

import json
import os
import struct
import threading
import unittest
import urllib.error
import urllib.request

import pn532_studio as ps


# =============================================================================
# IN-MEMORY MOCK NTAG215 TAG & MOCK PN532 SERIAL TRANSPORT
# =============================================================================

class MockNTAG215:
    """Simulates a real NXP NTAG215 (135 pages x 4 bytes) with lock & password enforcement."""

    def __init__(self, uid: bytes = bytes.fromhex("04AABBCCDD1122")):
        self.uid = uid
        self.pages: list[bytearray] = [bytearray(4) for _ in range(135)]
        # Pages 0..1: UID
        self.pages[0] = bytearray([uid[0], uid[1], uid[2], 0x88 ^ uid[0] ^ uid[1] ^ uid[2]])
        self.pages[1] = bytearray(uid[3:7])
        # Page 2: internal + static lock bytes (00 00)
        self.pages[2] = bytearray([0x00, 0x48, 0x00, 0x00])
        # Page 3: Capability Container (NTAG215 = 0x3E -> 496B/504B, RW = 0x00)
        self.pages[3] = bytearray([0xE1, 0x10, 0x3E, 0x00])
        # Page 4: empty NDEF TLV
        self.pages[4] = bytearray([0x03, 0x00, 0xFE, 0x00])
        # Page 130: dynamic lock bytes
        self.pages[130] = bytearray([0x00, 0x00, 0x00, 0xBD])
        # Page 131 (CFG0): AUTH0 = 0xFF (password disabled)
        self.pages[131] = bytearray([0x04, 0x00, 0x00, 0xFF])
        # Page 132 (CFG1): ACCESS = 0x00
        self.pages[132] = bytearray([0x00, 0x05, 0x00, 0x00])
        # Page 133 (PWD), 134 (PACK)
        self.pages[133] = bytearray([0xFF, 0xFF, 0xFF, 0xFF])
        self.pages[134] = bytearray([0x00, 0x00, 0x00, 0x00])
        self.authenticated = False
        self.counter = 7
        self.signature = bytes(range(32))

    def _is_protected(self, page: int, is_write: bool) -> bool:
        auth0 = self.pages[131][3]
        if page < auth0:
            return False
        if self.authenticated:
            return False
        prot_read = bool(self.pages[132][0] & 0x80)
        return True if is_write else prot_read

    def _is_locked(self, page: int) -> bool:
        if page == 3 and (self.pages[2][2] & 0x08):
            return True
        if 4 <= page <= 15 and (self.pages[2][2] != 0 or self.pages[2][3] != 0):
            return True
        if 16 <= page <= 129 and (self.pages[130][0] != 0 or self.pages[130][1] != 0 or self.pages[130][2] != 0):
            return True
        return False

    def exchange(self, cmd_bytes: bytes) -> tuple[int, bytes]:
        if not cmd_bytes:
            return 0x13, b""
        op = cmd_bytes[0]

        if op == ps.NTAG_CMD_GET_VERSION:
            # NXP NTAG215 GET_VERSION response (8 bytes)
            return 0x00, bytes([0x00, 0x04, 0x04, 0x02, 0x01, 0x00, 0x11, 0x03])

        if op == ps.MIFARE_CMD_READ and len(cmd_bytes) >= 2:
            p = cmd_bytes[1]
            out = bytearray()
            for i in range(4):
                idx = (p + i) % 135
                if self._is_protected(idx, is_write=False):
                    return 0x01, b""
                out.extend(self.pages[idx])
            return 0x00, bytes(out)

        if op == ps.NTAG_CMD_FAST_READ and len(cmd_bytes) >= 3:
            start, end = cmd_bytes[1], cmd_bytes[2]
            if start > end or end >= 135:
                return 0x10, b""
            out = bytearray()
            for idx in range(start, end + 1):
                if self._is_protected(idx, is_write=False):
                    return 0x01, b""
                out.extend(self.pages[idx])
            return 0x00, bytes(out)

        if op == ps.MIFARE_CMD_UL_WRITE and len(cmd_bytes) >= 6:
            p = cmd_bytes[1]
            data4 = cmd_bytes[2:6]
            if p < 2 or p >= 135:
                return 0x10, b""
            if self._is_protected(p, is_write=True):
                return 0x01, b""
            if self._is_locked(p):
                return 0x01, b""
            if p == 2:
                # Lock bytes are OR-only OTP
                self.pages[2][2] |= data4[2]
                self.pages[2][3] |= data4[3]
            elif p == 3:
                # CC is OR-only OTP
                for i in range(4):
                    self.pages[3][i] |= data4[i]
            elif p == 130:
                for i in range(3):
                    self.pages[130][i] |= data4[i]
            else:
                self.pages[p] = bytearray(data4)
            return 0x00, b""

        if op == ps.NTAG_CMD_PWD_AUTH and len(cmd_bytes) >= 5:
            pwd = cmd_bytes[1:5]
            if pwd == bytes(self.pages[133]):
                self.authenticated = True
                return 0x00, bytes(self.pages[134][:2])
            return 0x14, b""

        if op == ps.NTAG_CMD_READ_CNT:
            c = self.counter
            return 0x00, bytes([c & 0xFF, (c >> 8) & 0xFF, (c >> 16) & 0xFF])

        if op == ps.NTAG_CMD_READ_SIG:
            return 0x00, self.signature

        return 0x01, b""


class MockPN532Transport:
    """In-memory pyserial-compatible transport implementing PN532 HSU protocol."""

    def __init__(self, tag: MockNTAG215 | None = None):
        self.is_open = True
        self.baudrate = 115200
        self.timeout = 0.1
        self._rx = bytearray()
        self.tag: MockNTAG215 | None = tag or MockNTAG215()
        self.registers: dict[int, int] = {0x6302: 0x80, 0x6303: 0x80}
        self.gpio = {"p3": 0x01, "p7": 0x00, "i0i1": 0x00}
        self.rf_field = True
        self.tg_apdu_queue: list[bytes] = []
        self.tg_replies: list[bytes] = []

    def close(self) -> None:
        self.is_open = False

    def reset_input_buffer(self) -> None:
        self._rx.clear()

    def flush(self) -> None:
        pass

    def read(self, n: int = 1) -> bytes:
        if not self._rx:
            return b""
        out = bytes(self._rx[:n])
        del self._rx[:n]
        return out

    def _enqueue_resp(self, cmd: int, data: bytes) -> None:
        self._rx.extend(ps.ACK_FRAME)
        self._rx.extend(ps.build_pn532_frame(bytes([(cmd + 1) & 0xFF]) + data, tfi=ps.TFI_PN532_TO_HOST))

    def write(self, data: bytes) -> int:
        if data == ps.WAKEUP_SEQUENCE or data == ps.ACK_FRAME:
            return len(data)
        try:
            tfi, payload, _ = ps.parse_pn532_frame(data)
        except ps.PN532Error:
            self._rx.extend(ps.NACK_FRAME)
            return len(data)
        if tfi != ps.TFI_HOST_TO_PN532 or not payload:
            self._rx.extend(ps.NACK_FRAME)
            return len(data)

        cmd = payload[0]
        params = payload[1:]

        if cmd == ps.CMD_GET_FIRMWARE_VERSION:
            self._enqueue_resp(cmd, bytes([0x32, 0x01, 0x06, 0x07]))
        elif cmd == ps.CMD_GET_GENERAL_STATUS:
            self._enqueue_resp(cmd, bytes([0x00, 0x00, 0x01 if self.tag else 0x00, 0x01, 0x00, 0x00, 0x00, 0x80]))
        elif cmd == ps.CMD_SAM_CONFIGURATION:
            self._enqueue_resp(cmd, b"")
        elif cmd == ps.CMD_RF_CONFIGURATION:
            if params and params[0] == 0x01 and len(params) > 1:
                self.rf_field = bool(params[1] & 0x01)
            self._enqueue_resp(cmd, b"")
        elif cmd == ps.CMD_DIAGNOSE:
            num_test = params[0]
            if num_test == 0x00:
                self._enqueue_resp(cmd, params)
            else:
                self._enqueue_resp(cmd, bytes([0x00]))
        elif cmd == ps.CMD_READ_REGISTER:
            out = bytearray()
            for i in range(0, len(params), 2):
                addr = struct.unpack(">H", params[i : i + 2])[0]
                out.append(self.registers.get(addr, 0x00))
            self._enqueue_resp(cmd, bytes(out))
        elif cmd == ps.CMD_WRITE_REGISTER:
            for i in range(0, len(params), 3):
                addr = struct.unpack(">H", params[i : i + 2])[0]
                self.registers[addr] = params[i + 2]
            self._enqueue_resp(cmd, b"")
        elif cmd == ps.CMD_READ_GPIO:
            self._enqueue_resp(cmd, bytes([self.gpio["p3"], self.gpio["p7"], self.gpio["i0i1"]]))
        elif cmd == ps.CMD_WRITE_GPIO:
            if params[0] & 0x80:
                self.gpio["p3"] = params[0] & 0x3F
            if len(params) > 1 and (params[1] & 0x80):
                self.gpio["p7"] = params[1] & 0x06
            self._enqueue_resp(cmd, b"")
        elif cmd == ps.CMD_SET_PARAMETERS:
            self._enqueue_resp(cmd, b"")
        elif cmd == ps.CMD_SET_SERIAL_BAUD_RATE:
            self._enqueue_resp(cmd, b"")
        elif cmd == ps.CMD_POWER_DOWN:
            self._enqueue_resp(cmd, bytes([0x00]))
        elif cmd == ps.CMD_IN_LIST_PASSIVE_TARGET:
            br_ty = params[1] if len(params) > 1 else 0x00
            if self.tag is None or br_ty != 0x00:
                self._enqueue_resp(cmd, bytes([0x00]))
            else:
                self.tag.authenticated = False
                uid = self.tag.uid
                self._enqueue_resp(cmd, bytes([0x01, 0x01, 0x00, 0x44, 0x00, len(uid)]) + uid)
        elif cmd == ps.CMD_IN_DATA_EXCHANGE:
            if self.tag is None:
                self._enqueue_resp(cmd, bytes([0x01]))
            else:
                st, resp = self.tag.exchange(params[1:])
                self._enqueue_resp(cmd, bytes([st]) + resp)
        elif cmd == ps.CMD_IN_COMMUNICATE_THRU:
            self._enqueue_resp(cmd, bytes([0x00]) + params)
        elif cmd in (ps.CMD_IN_SELECT, ps.CMD_IN_DESELECT, ps.CMD_IN_RELEASE):
            self._enqueue_resp(cmd, bytes([0x00]))
        elif cmd == ps.CMD_TG_INIT_AS_TARGET:
            self._enqueue_resp(cmd, bytes([0x08, 0xE0, 0x80]))
        elif cmd == ps.CMD_TG_GET_DATA:
            if self.tg_apdu_queue:
                self._enqueue_resp(cmd, bytes([0x00]) + self.tg_apdu_queue.pop(0))
            else:
                self._enqueue_resp(cmd, bytes([0x29]))  # Released by initiator
        elif cmd == ps.CMD_TG_SET_DATA:
            self.tg_replies.append(params)
            self._enqueue_resp(cmd, bytes([0x00]))
        elif cmd == ps.CMD_TG_GET_TARGET_STATUS:
            self._enqueue_resp(cmd, bytes([0x01, 0x00]))
        else:
            self._enqueue_resp(cmd, bytes([0x00]))
        return len(data)


# =============================================================================
# 1. FRAMING & PROTOCOL TESTS
# =============================================================================

class TestPN532Framing(unittest.TestCase):
    def test_normal_frame_roundtrip(self):
        frame = ps.build_pn532_frame(bytes([0x02]))
        self.assertEqual(frame, bytes([0x00, 0x00, 0xFF, 0x02, 0xFE, 0xD4, 0x02, 0x2A, 0x00]))
        tfi, payload, _ = ps.parse_pn532_frame(frame)
        self.assertEqual(tfi, 0xD4)
        self.assertEqual(payload, bytes([0x02]))

    def test_extended_frame_roundtrip(self):
        big = bytes([0x40]) + bytes(range(256))
        frame = ps.build_pn532_frame(big)
        self.assertEqual(frame[3:5], bytes([0xFF, 0xFF]))
        tfi, payload, _ = ps.parse_pn532_frame(frame)
        self.assertEqual(tfi, 0xD4)
        self.assertEqual(payload, big)

    def test_bad_checksums_rejected(self):
        frame = bytearray(ps.build_pn532_frame(bytes([0x02])))
        bad_lcs = bytearray(frame)
        bad_lcs[4] ^= 0x01
        with self.assertRaises(ps.PN532Error):
            ps.parse_pn532_frame(bytes(bad_lcs))

        bad_dcs = bytearray(frame)
        bad_dcs[-2] ^= 0x01
        with self.assertRaises(ps.PN532Error):
            ps.parse_pn532_frame(bytes(bad_dcs))


# =============================================================================
# 2. FULL NDEF CODEC TESTS (ALL 14 RECORD TYPES)
# =============================================================================

class TestNDEFCodec(unittest.TestCase):
    def test_all_14_record_types_roundtrip(self):
        records = [
            {"kind": "text", "lang": "en", "encoding": "utf-8", "text": "Hello PN532!"},
            {"kind": "text", "lang": "ja", "encoding": "utf-16", "text": "こんにちは"},
            {"kind": "uri", "prefix": "https://", "uri": "example.com/nfc?a=1"},
            {"kind": "smart_poster", "uri": "https://wakdev.com", "title": "NFC Tools", "lang": "en", "action": "0", "mime_type": "text/html"},
            {"kind": "wifi", "ssid": "LabWiFi", "password": "SuperSecret123", "auth": "wpa2_personal", "encryption": "aes", "mac": "AA:BB:CC:DD:EE:FF"},
            {"kind": "vcard", "name": "Ada Lovelace", "org": "Analytical Engine", "title": "Architect", "phone": "+15551234567", "email": "ada@example.com", "url": "https://example.com", "address": "123 Main St", "note": "NFC test"},
            {"kind": "email", "to": "nfc@example.com", "subject": "Hi", "body": "Body text"},
            {"kind": "tel", "number": "+15559876543"},
            {"kind": "sms", "number": "+15551112222", "body": "Ping!"},
            {"kind": "geo", "lat": "37.7749", "lon": "-122.4194", "query": "San Francisco"},
            {"kind": "bluetooth", "mac": "11:22:33:44:55:66", "name": "NFC Speaker", "cod": "240404"},
            {"kind": "aar", "package": "com.spotify.music"},
            {"kind": "mime", "mime_type": "application/json", "payload": '{"ok":true}', "as_hex": False},
            {"kind": "external", "ext_type": "example.com:sensor", "payload": "temp=22C", "as_hex": False},
            {"kind": "raw", "tnf": 5, "type_str": "", "payload_hex": "DE AD BE EF"},
        ]
        encoded = ps.encode_records(records)
        decoded = ps.decode_records(encoded)
        self.assertEqual(len(decoded), len(records))

        self.assertEqual(decoded[0]["text"], "Hello PN532!")
        self.assertEqual(decoded[1]["text"], "こんにちは")
        self.assertEqual(decoded[2]["full_uri"], "https://example.com/nfc?a=1")
        self.assertEqual(decoded[3]["title"], "NFC Tools")
        self.assertEqual(decoded[3]["uri"], "https://wakdev.com")
        self.assertEqual(decoded[4]["ssid"], "LabWiFi")
        self.assertEqual(decoded[4]["password"], "SuperSecret123")
        self.assertEqual(decoded[5]["name"], "Ada Lovelace")
        self.assertEqual(decoded[5]["email"], "ada@example.com")
        self.assertEqual(decoded[6]["to"], "nfc@example.com")
        self.assertEqual(decoded[6]["subject"], "Hi")
        self.assertEqual(decoded[7]["number"], "+15559876543")
        self.assertEqual(decoded[8]["body"], "Ping!")
        self.assertEqual(decoded[9]["lat"], "37.7749")
        self.assertEqual(decoded[10]["mac"], "11:22:33:44:55:66")
        self.assertEqual(decoded[10]["name"], "NFC Speaker")
        self.assertEqual(decoded[11]["package"], "com.spotify.music")
        self.assertEqual(decoded[12]["payload"], '{"ok":true}')
        self.assertEqual(decoded[13]["payload"], "temp=22C")
        self.assertEqual(decoded[14]["payload_hex"], "DE AD BE EF")

    def test_long_ndef_tlv_3byte_length(self):
        big_text = "A" * 300
        ndef = ps.encode_records([{"kind": "text", "lang": "en", "text": big_text}])
        tlv = ps.wrap_ndef_tlv(ndef)
        self.assertEqual(tlv[0], 0x03)
        self.assertEqual(tlv[1], 0xFF)
        unwrapped = ps.unwrap_ndef_tlv(tlv)
        self.assertEqual(unwrapped, ndef)
        self.assertEqual(ps.decode_records(unwrapped)[0]["text"], big_text)


# =============================================================================
# 3. TAG READ, WRITE, REORDER, CLONE, ERASE, PASSWORD & LOCK SAFETY TESTS
# =============================================================================

class TestTagOperationsMocked(unittest.TestCase):
    def setUp(self):
        self.tag_a = MockNTAG215(uid=bytes.fromhex("04112233445566"))
        self.transport = MockPN532Transport(tag=self.tag_a)
        self.drv = ps.PN532Driver()
        self.drv.connect(transport=self.transport)
        self.mgr = ps.TagManager(self.drv)

    def test_write_read_reorder_and_verify(self):
        recs = [
            {"kind": "uri", "prefix": "https://", "uri": "github.com"},
            {"kind": "text", "lang": "en", "text": "Second record"},
            {"kind": "wifi", "ssid": "Guest", "password": "pass", "auth": "wpa2_personal", "encryption": "aes"},
        ]
        res = self.mgr.write_ndef(recs, verify=True)
        self.assertTrue(res["verified"])
        self.assertEqual(res["chip"], "NTAG215")

        read_back = self.mgr.read_tag()
        self.assertEqual(read_back["chip"], "NTAG215")
        self.assertEqual(read_back["counter"], 7)
        self.assertEqual(len(read_back["records"]), 3)
        self.assertEqual(read_back["records"][0]["full_uri"], "https://github.com")
        self.assertEqual(read_back["records"][1]["text"], "Second record")
        self.assertEqual(read_back["records"][2]["ssid"], "Guest")

        # Reorder records (swap 0 and 1) and rewrite
        reordered = [recs[1], recs[0], recs[2]]
        self.mgr.write_ndef(reordered, verify=True)
        read2 = self.mgr.read_tag()
        self.assertEqual(read2["records"][0]["text"], "Second record")
        self.assertEqual(read2["records"][1]["full_uri"], "https://github.com")

    def test_clone_ndef_and_full_memory(self):
        recs = [
            {"kind": "text", "lang": "en", "text": "Clone source payload"},
            {"kind": "aar", "package": "com.android.chrome"},
        ]
        self.mgr.write_ndef(recs, verify=True)
        src = self.mgr.read_tag()

        # Swap in blank target tag B and clone NDEF
        tag_b = MockNTAG215(uid=bytes.fromhex("04AABBCCDDEEFF"))
        self.transport.tag = tag_b
        clone_res = self.mgr.clone_tag(src, mode="ndef")
        self.assertTrue(clone_res["verified"])
        read_b = self.mgr.read_tag()
        self.assertEqual(read_b["uid_compact"], "04AABBCCDDEEFF")
        self.assertEqual(read_b["records"][0]["text"], "Clone source payload")
        self.assertEqual(read_b["records"][1]["package"], "com.android.chrome")

        # Swap in blank target tag C and clone FULL user memory
        tag_c = MockNTAG215(uid=bytes.fromhex("04998877665544"))
        self.transport.tag = tag_c
        full_res = self.mgr.clone_tag(src, mode="full")
        self.assertTrue(full_res["verified"])
        self.assertEqual(full_res["pages_written"], 126)
        read_c = self.mgr.read_tag()
        self.assertEqual(read_c["ndef_hex"], src["ndef_hex"])

    def test_erase_and_format(self):
        self.mgr.write_ndef([{"kind": "text", "lang": "en", "text": "Will be erased"}])
        self.mgr.erase_tag(format_ndef=True)
        tag = self.mgr.read_tag()
        self.assertEqual(tag["records"], [])
        self.assertEqual(tag["used_bytes"], 0)

    def test_password_protection_lifecycle(self):
        self.mgr.set_password("12345678", "CAFE", auth0=4, protect_read=False)
        info = self.mgr.read_tag()
        self.assertTrue(info["password_protected"])
        self.assertEqual(info["auth0"], 4)

        # Write without password must fail
        with self.assertRaises(ps.PN532Error):
            self.mgr.write_ndef([{"kind": "text", "lang": "en", "text": "Blocked"}])

        # Write WITH password must succeed
        res = self.mgr.write_ndef([{"kind": "text", "lang": "en", "text": "Allowed"}], password_hex="12345678")
        self.assertTrue(res["verified"])

        # Remove password and verify open write works again
        self.mgr.remove_password("12345678")
        self.assertFalse(self.mgr.read_tag()["password_protected"])
        self.mgr.write_ndef([{"kind": "text", "lang": "en", "text": "Open again"}])

    def test_lock_safety_guards_and_mock_lock(self):
        # Must refuse without confirm_irreversible
        with self.assertRaises(ps.PN532Error):
            self.mgr.lock_tag(confirm_irreversible=False, confirm_phrase="LOCK")
        # Must refuse with wrong phrase
        with self.assertRaises(ps.PN532Error):
            self.mgr.lock_tag(confirm_irreversible=True, confirm_phrase="yes")
        self.assertFalse(self.mgr.read_tag()["locked"])

        # Preview must not mutate tag
        prev = self.mgr.preview_lock("NTAG215")
        self.assertTrue(prev["irreversible"])
        self.assertEqual(len(prev["writes"]), 3)
        self.assertFalse(self.mgr.read_tag()["locked"])

        # Explicit lock on MOCK tag succeeds and blocks future writes
        self.mgr.lock_tag(confirm_irreversible=True, confirm_phrase="LOCK")
        self.assertTrue(self.mgr.read_tag()["locked"])
        with self.assertRaises(ps.PN532Error):
            self.mgr.write_ndef([{"kind": "text", "lang": "en", "text": "Should fail"}])


# =============================================================================
# 4. READ-THEN-EMULATE (TYPE 4 TAG EMULATION) & HARDWARE COMMAND TESTS
# =============================================================================

class TestEmulationAndHardware(unittest.TestCase):
    def setUp(self):
        self.transport = MockPN532Transport(tag=MockNTAG215())
        self.drv = ps.PN532Driver()
        self.drv.connect(transport=self.transport)
        self.mgr = ps.TagManager(self.drv)
        self.emu = ps.CardEmulator(self.drv)

    def test_read_then_emulate_full_apdu_session(self):
        # 1. Write & read a tag
        self.mgr.write_ndef([
            {"kind": "uri", "prefix": "https://", "uri": "example.org/emulated"},
            {"kind": "text", "lang": "en", "text": "Emulated from PN532"},
        ])
        tag = self.mgr.read_tag()
        ndef_bytes = ps.parse_hex_str(tag["ndef_hex"])

        # 2. Load into emulator and simulate a phone reading CC + NDEF
        self.emu.ndef_bytes = ndef_bytes
        self.emu.writable = False
        state: dict = {"selected": None}

        # SELECT NDEF App
        self.assertEqual(self.emu.handle_apdu(bytes.fromhex("00A4040007D276000085010100"), state), b"\x90\x00")
        # SELECT CC
        self.assertEqual(self.emu.handle_apdu(bytes.fromhex("00A4000C02E103"), state), b"\x90\x00")
        # READ BINARY CC (15 bytes)
        cc_resp = self.emu.handle_apdu(bytes.fromhex("00B000000F"), state)
        self.assertTrue(cc_resp.endswith(b"\x90\x00"))
        self.assertEqual(cc_resp[9:11], b"\xE1\x04")
        # SELECT NDEF file
        self.assertEqual(self.emu.handle_apdu(bytes.fromhex("00A4000C02E104"), state), b"\x90\x00")
        # READ NLEN
        nlen_resp = self.emu.handle_apdu(bytes.fromhex("00B0000002"), state)
        nlen = struct.unpack(">H", nlen_resp[:2])[0]
        self.assertEqual(nlen, len(ndef_bytes))
        # READ NDEF payload
        ndef_resp = self.emu.handle_apdu(bytes([0x00, 0xB0, 0x00, 0x02, nlen]), state)
        self.assertEqual(ndef_resp[:-2], ndef_bytes)
        decoded = ps.decode_records(ndef_resp[:-2])
        self.assertEqual(decoded[0]["full_uri"], "https://example.org/emulated")
        self.assertEqual(decoded[1]["text"], "Emulated from PN532")

        # Read-only emulation rejects UPDATE BINARY
        self.assertEqual(self.emu.handle_apdu(bytes.fromhex("00D60000020000"), state), b"\x69\x82")

    def test_hardware_commands(self):
        self.assertEqual(self.drv.diagnose(0x00, b"\xAA\xBB"), b"\x00\xAA\xBB")
        self.assertIn(self.drv.diagnose(0x01), (b"\x00", b"\xff"))  # 0x00=NXP ROM OK, 0xFF=clone ROM checksum
        self.assertEqual(self.drv.get_general_status()["last_error"], 0)
        self.drv.write_register([(0x6302, 0x42)])
        self.assertEqual(self.drv.read_register([0x6302])[0x6302], 0x42)
        self.drv.write_gpio(p3=0x05)
        self.assertEqual(self.drv.read_gpio()["p3"], 0x05)
        self.drv.set_rf_field(False)
        self.assertFalse(self.drv.rf_field_on)
        self.drv.set_rf_field(True)
        self.assertTrue(self.drv.rf_field_on)


# =============================================================================
# 5. HTTP API & INTERACTION LOG INTEGRATION TESTS
# =============================================================================

class TestHTTPServerAPI(unittest.TestCase):
    def setUp(self):
        self.transport = MockPN532Transport(tag=MockNTAG215())
        self.drv = ps.PN532Driver()
        self.drv.connect(transport=self.transport)
        self.ctx = ps.StudioContext(driver=self.drv)
        self.server = ps.ReusableThreadingHTTPServer(("127.0.0.1", 0), ps.make_handler(self.ctx))
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()

    def _req(self, path: str, body: dict | None = None) -> tuple[int, dict]:
        url = f"http://127.0.0.1:{self.port}{path}"
        if body is not None:
            req = urllib.request.Request(url, data=json.dumps(body).encode(), headers={"Content-Type": "application/json"}, method="POST")
        else:
            req = urllib.request.Request(url, method="GET")
        try:
            with urllib.request.urlopen(req) as resp:
                return resp.status, json.loads(resp.read().decode())
        except urllib.error.HTTPError as e:
            body_text = e.read().decode()
            e.close()
            return e.code, json.loads(body_text)

    def test_api_end_to_end(self):
        st, data = self._req("/api/status")
        self.assertEqual(st, 200)
        self.assertTrue(data["connected"])
        self.assertEqual(data["firmware"]["ic_name"], "PN532")

        st, wr = self._req("/api/tag/write", {"records": [{"kind": "text", "lang": "en", "text": "HTTP API works"}]})
        self.assertEqual(st, 200)
        self.assertTrue(wr["result"]["verified"])

        st, rd = self._req("/api/tag/read", {})
        self.assertEqual(st, 200)
        self.assertEqual(rd["tag"]["records"][0]["text"], "HTTP API works")

        st, term = self._req("/api/terminal/send", {"hex": "02", "raw": False})
        self.assertEqual(st, 200)
        self.assertIn("GetFirmwareVersion", term["decoded"])

        # Lock without confirmation must return 400
        st, lk = self._req("/api/tag/lock", {"confirm_irreversible": False, "confirm_phrase": ""})
        self.assertEqual(st, 400)
        self.assertFalse(lk["ok"])

        # Logs should have recorded raw TX/RX hex entries
        st, logs = self._req("/api/logs")
        self.assertEqual(st, 200)
        self.assertTrue(any(e["tx_hex"] and e["rx_hex"] for e in logs["entries"]))


# =============================================================================
# 6. OPTIONAL LIVE HARDWARE TESTS (NON-DESTRUCTIVE; NEVER LOCKS REAL TAGS)
# =============================================================================

@unittest.skipUnless(os.getenv("RUN_HARDWARE_TESTS") == "1", "Set RUN_HARDWARE_TESTS=1 to test against live PN532")
class TestLivePN532Hardware(unittest.TestCase):
    def setUp(self):
        self.drv = ps.PN532Driver()
        self.drv.connect()

    def tearDown(self):
        self.drv.disconnect()

    def test_live_firmware_and_diagnostics(self):
        fw = self.drv.get_firmware_version()
        self.assertEqual(fw["ic"], 0x32)
        gs = self.drv.get_general_status()
        self.assertIn("last_error", gs)
        self.assertIn("external_rf_field", gs)
        self.assertEqual(self.drv.diagnose(0x00, b"\x11\x22\x33"), b"\x00\x11\x22\x33")
        self.assertIn(self.drv.diagnose(0x01), (b"\x00", b"\xff"))  # 0x00=NXP ROM OK, 0xFF=clone ROM checksum
        self.assertEqual(self.drv.diagnose(0x02), b"\x00")
        gpio = self.drv.read_gpio()
        self.assertIn("p3", gpio)

    @unittest.skipUnless(os.getenv("RUN_LIVE_TAG_TESTS") == "1", "Set RUN_LIVE_TAG_TESTS=1 with a writable tag tapped")
    def test_live_tag_read_write_restore(self):
        mgr = ps.TagManager(self.drv)
        original = mgr.read_tag()
        orig_records = original["records"]
        try:
            test_recs = [{"kind": "text", "lang": "en", "text": "PN532 Studio Live Test"}]
            res = mgr.write_ndef(test_recs, verify=True)
            self.assertTrue(res["verified"])
            after = mgr.read_tag()
            self.assertEqual(after["records"][0]["text"], "PN532 Studio Live Test")
        finally:
            # Always restore original tag records
            mgr.write_ndef(orig_records, verify=True)


if __name__ == "__main__":
    unittest.main()
