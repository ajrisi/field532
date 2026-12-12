#!/usr/bin/env python3
"""Safe 12-Point PN532 Hardware Diagnostic & Self-Test CLI Report.

Tests every PN532 subsystem safely over HSU serial without writing to any tag,
toggling GPIO outputs, or changing baud rate. Restores CIU_RFCfg and RF Field
automatically.

Field532 | Created by Adam Risi <ajrisi@gmail.com> | MIT License
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from datetime import datetime, timezone

import serial
from serial.tools import list_ports

WAKEUP = bytes([0x55, 0x55, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00])
ACK = bytes([0x00, 0x00, 0xFF, 0x00, 0xFF, 0x00])


def build_frame(payload: bytes) -> bytes:
    body = bytes([0xD4]) + payload
    length = len(body)
    lcs = (-length) & 0xFF
    dcs = (-sum(body)) & 0xFF
    return bytes([0x00, 0x00, 0xFF, length, lcs]) + body + bytes([dcs, 0x00])


def send_cmd(ser: serial.Serial, cmd: int, params: bytes = b"", timeout: float = 1.5) -> bytes:
    ser.reset_input_buffer()
    ser.write(build_frame(bytes([cmd]) + params))
    ser.flush()
    deadline = time.monotonic() + timeout

    # Read ACK
    buf = bytearray()
    while time.monotonic() < deadline:
        b = ser.read(1)
        if not b:
            continue
        buf.extend(b)
        if len(buf) >= 6 and bytes(buf[-6:]) == ACK:
            break
    else:
        raise TimeoutError(f"Timeout waiting for ACK on cmd 0x{cmd:02X}")

    # Sync 00 FF
    sync = bytearray()
    while time.monotonic() < deadline:
        b = ser.read(1)
        if not b:
            continue
        sync.extend(b)
        if len(sync) >= 2 and sync[-2] == 0x00 and sync[-1] == 0xFF:
            break
    else:
        raise TimeoutError(f"Timeout waiting for response frame on cmd 0x{cmd:02X}")

    hdr = ser.read(2)
    if len(hdr) < 2:
        raise TimeoutError("Truncated response header")
    length, lcs = hdr[0], hdr[1]
    if ((length + lcs) & 0xFF) != 0:
        raise ValueError(f"Bad LCS: len=0x{length:02X} lcs=0x{lcs:02X}")
    rest = ser.read(length + 2)
    if len(rest) < length + 2:
        raise TimeoutError("Truncated response body")
    body = rest[:length]
    dcs = rest[length]
    if ((sum(body) + dcs) & 0xFF) != 0:
        raise ValueError("Bad DCS checksum")
    if body[0] != 0xD5 or body[1] != ((cmd + 1) & 0xFF):
        raise ValueError(f"Unexpected response TFI/CMD: {body[:2].hex()}")
    return bytes(body[2:])


def auto_detect_port() -> str | None:
    ports = list(list_ports.comports())
    for p in ports:
        if p.vid == 0x1A86 and p.pid == 0x55D3:
            return p.device
    for p in ports:
        dev = p.device
        dl = dev.lower()
        if "bluetooth" in dl or "debug-console" in dl:
            continue
        desc = f"{p.description} {p.manufacturer}".lower()
        if dl.startswith("com") or any(k in dl for k in ("usbmodem", "usbserial", "ttyacm", "ttyusb")) or any(
            k in desc for k in ("ch34", "cp210", "ftdi", "pl2303", "pn532", "nulllab", "wch")
        ):
            return dev
    return None


def run_device_check(port: str, baudrate: int = 115200) -> dict:
    started_at = datetime.now(timezone.utc).isoformat()
    checks: list[dict] = []
    firmware: dict | None = None

    with serial.Serial(port, baudrate=baudrate, timeout=0.1) as ser:
        ser.write(WAKEUP)
        ser.flush()
        time.sleep(0.05)

        def run_one(cid: str, name: str, cat: str, fn):
            t0 = time.perf_counter()
            try:
                status, detail = fn()
            except Exception as exc:
                status, detail = "fail", str(exc)
            ms = round((time.perf_counter() - t0) * 1000, 1)
            checks.append({"id": cid, "name": name, "category": cat, "status": status, "detail": detail, "ms": ms})

        # 1. SAMConfiguration (with automatic recovery if PN532 is already active at 230.4k-1.288M Turbo HSU)
        def chk_sam():
            try:
                send_cmd(ser, 0x14, bytes([0x01, 0x14, 0x01]))
                return "pass", f"Normal mode configured at {ser.baudrate:,} bps (IRQ enabled)"
            except Exception as first_exc:
                for cand in (1288000, 921600, 460800, 230400, 115200):
                    if cand == ser.baudrate:
                        continue
                    try:
                        ser.baudrate = cand
                        time.sleep(0.02)
                        ser.reset_input_buffer()
                        ser.write(ACK)
                        ser.flush()
                        time.sleep(0.015)
                        ser.write(WAKEUP)
                        ser.flush()
                        time.sleep(0.025)
                        ser.reset_input_buffer()
                        send_cmd(ser, 0x14, bytes([0x01, 0x14, 0x01]), timeout=0.45)
                        return "pass", f"Auto-recovered active HSU session at {cand:,} bps (Normal mode configured)"
                    except Exception:
                        continue
                ser.baudrate = baudrate
                raise first_exc
        run_one("sam_config", "SAMConfiguration (0x14)", "Serial & Core", chk_sam)

        # 2. GetFirmwareVersion
        def chk_fw():
            nonlocal firmware
            r = send_cmd(ser, 0x02)
            ic, ver, rev, sup = r[0], r[1], r[2], r[3]
            protos = [n for m, n in ((1, "ISO/IEC 14443-A"), (2, "ISO/IEC 14443-B"), (4, "ISO 18092")) if sup & m]
            firmware = {"ic": ic, "icName": f"PN5{ic:02X}", "firmware": f"{ver}.{rev}", "protocols": protos}
            return ("pass" if ic == 0x32 else "warn"), f"{firmware['icName']} (IC=0x{ic:02X}), FW v{ver}.{rev}, Support: {', '.join(protos)}"
        run_one("firmware", "Firmware & IC Identity (0x02)", "Serial & Core", chk_fw)

        # 3. Diagnose Comm Line Echo (0x00)
        def chk_comm():
            pat = bytes([0x55, 0xAA, 0x01, 0x02, 0x03, 0x04, 0xF0, 0x0F])
            r = send_cmd(ser, 0x00, bytes([0x00]) + pat)
            echoed = r[1:] if len(r) == len(pat) + 1 and r[0] == 0x00 else r
            if echoed != pat:
                return "fail", f"Echo mismatch: got {r.hex(' ').upper()}"
            return "pass", f"8-byte bit-exact loopback OK ({pat.hex(' ').upper()})"
        run_one("diag_comm", "Diagnose Comm Line Echo (0x00)", "Diagnostics", chk_comm)

        # 4. Diagnose ROM Test (0x01)
        def chk_rom():
            r = send_cmd(ser, 0x00, bytes([0x01]), timeout=3.5)
            if r and r[0] == 0x00:
                return "pass", "ROM checksum verified against NXP mask ROM (0x00 OK)"
            if r and r[0] == 0xFF:
                return "warn", "ROM checksum mismatch (0xFF) - common on third-party/clone PN532 silicon or patched firmware; non-fatal if Comm Echo & RAM pass"
            return "fail", f"ROM test returned unexpected response {r.hex(' ')}"
        run_one("diag_rom", "Diagnose Internal ROM Test (0x01)", "Diagnostics", chk_rom)

        # 5. Diagnose RAM Test (0x02)
        def chk_ram():
            r = send_cmd(ser, 0x00, bytes([0x02]), timeout=2.5)
            return ("pass", "Internal RAM integrity verified (0x00 OK)") if (r and r[0] == 0x00) else ("fail", f"RAM test returned {r.hex(' ')}")
        run_one("diag_ram", "Diagnose Internal RAM Test (0x02)", "Diagnostics", chk_ram)

        # 6. GetGeneralStatus (0x04)
        def chk_status():
            r = send_cmd(ser, 0x04)
            err, field, nbtg, sam = r[0], r[1], r[2], r[-1]
            return "pass", f"Err=0x{err:02X}, ExtField={field}, Targets={nbtg}, SAM=0x{sam:02X}"
        run_one("gen_status", "General Status Register (0x04)", "Serial & Core", chk_status)

        # 7. CIU Register Read / Safe Write / Verify / Restore (0x6316)
        def chk_ciu():
            orig = send_cmd(ser, 0x06, bytes([0x63, 0x16]))[0]
            test_val = (orig & 0x8F) | (0x40 if (orig & 0x70) == 0x50 else 0x50)
            try:
                send_cmd(ser, 0x08, bytes([0x63, 0x16, test_val]))
                rb = send_cmd(ser, 0x06, bytes([0x63, 0x16]))[0]
                if rb != test_val:
                    return "fail", f"Readback mismatch: wrote 0x{test_val:02X}, read 0x{rb:02X}"
                return "pass", f"CIU_RFCfg 0x6316 verified (orig=0x{orig:02X}, test=0x{test_val:02X}, restored)"
            finally:
                send_cmd(ser, 0x08, bytes([0x63, 0x16, orig]))
        run_one("ciu_reg", "CIU Register Read/Write/Restore (0x6316)", "CIU & Registers", chk_ciu)

        # 8. GPIO Read-Only (0x0C)
        def chk_gpio():
            r = send_cmd(ser, 0x0C)
            return "pass", f"P3=0x{r[0]:02X}, P7=0x{r[1]:02X}, I0I1=0x{r[2]:02X}"
        run_one("gpio_read", "GPIO State Read-Only (0x0C)", "Hardware I/O", chk_gpio)

        # 9. RF Carrier Field Toggle OFF -> ON (0x32)
        def chk_rf():
            try:
                send_cmd(ser, 0x32, bytes([0x01, 0x00]))
                send_cmd(ser, 0x32, bytes([0x01, 0x01]))
                return "pass", "RF carrier cycled OFF -> ON cleanly"
            finally:
                try:
                    send_cmd(ser, 0x32, bytes([0x01, 0x01]))
                except Exception:
                    pass
        run_one("rf_toggle", "RF Carrier Field Toggle (0x32)", "RF Subsystem", chk_rf)

        # 10. Diagnose Antenna Self-Test (0x07)
        def chk_ant():
            r = send_cmd(ser, 0x00, bytes([0x07, 0x11]))
            code = r[0] if r else 0xFF
            if code == 0x00:
                return "pass", "Antenna impedance & driver within normal bounds (0x00)"
            return "warn", f"Antenna threshold flag 0x{code:02X} (often normal without external threshold resistor or with tag on pad)"
        run_one("diag_antenna", "Diagnose Antenna Self-Test (0x07)", "RF Subsystem", chk_ant)

        # 11. Multi-Protocol Passive Poll (InAutoPoll 0x60)
        def chk_poll():
            r = send_cmd(ser, 0x60, bytes([0x01, 0x01, 0x00, 0x03, 0x01, 0x04]), timeout=2.0)
            n = r[0] if r else 0
            if n > 0:
                return "pass", f"Initiator RF active; detected {n} tag(s) on pad (type=0x{r[1]:02X})"
            return "pass", "Initiator RF poll completed cleanly (no tag currently on pad)"
        run_one("rf_poll", "Multi-Protocol RF Poll (InAutoPoll 0x60)", "RF Subsystem", chk_poll)

        # 12. Target Emulation Engine (TgGetTargetStatus 0x8A)
        def chk_tg():
            r = send_cmd(ser, 0x8A)
            st = r[0] if r else 0
            return "pass", f"TgGetTargetStatus responded cleanly (state=0x{st:02X}, rx={r.hex(' ').upper()})"
        run_one("tg_status", "Target Emulation Engine (0x8A)", "Emulation", chk_tg)

    passed = sum(1 for c in checks if c["status"] == "pass")
    warned = sum(1 for c in checks if c["status"] == "warn")
    failed = sum(1 for c in checks if c["status"] == "fail")
    verdict = "FAIL" if failed else ("PASS_WITH_WARNINGS" if warned else "PASS")
    return {
        "tool": "Field532 PN532 Hardware Diagnostic",
        "port": port,
        "baudrate": baudrate,
        "timestamp": started_at,
        "verdict": verdict,
        "summary": {"total": len(checks), "passed": passed, "warned": warned, "failed": failed, "totalMs": round(sum(c["ms"] for c in checks), 1)},
        "firmware": firmware,
        "checks": checks,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="Safe 12-Point PN532 Hardware Self-Test & Report")
    ap.add_argument("--port", default="", help="Serial port (auto-detected if omitted)")
    ap.add_argument("--baudrate", type=int, default=115200)
    ap.add_argument("--json", action="store_true", help="Output raw JSON report")
    args = ap.parse_args()

    port = args.port or auto_detect_port()
    if not port:
        print("ERROR: No USB PN532 serial port detected.", file=sys.stderr)
        return 2

    report = run_device_check(port, args.baudrate)
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print("=" * 64)
        print(" Field532 - PN532 Hardware Diagnostic & Self-Test Report")
        print("=" * 64)
        print(f"Port      : {report['port']} @ {report['baudrate']} bps")
        print(f"Timestamp : {report['timestamp']}")
        print(f"Verdict   : {report['verdict']}")
        s = report["summary"]
        print(f"Summary   : {s['passed']}/{s['total']} passed, {s['warned']} warnings, {s['failed']} failed ({s['totalMs']} ms)")
        if report["firmware"]:
            fw = report["firmware"]
            print(f"Device    : {fw['icName']} FW v{fw['firmware']} ({', '.join(fw['protocols'])})")
        print("-" * 64)
        for c in report["checks"]:
            tag = f"[{c['status'].upper()}]"
            print(f"{tag:6s} {c['name']} ({c['ms']} ms)")
            print(f"       {c['detail']}")
        print("=" * 64)
    return 0 if report["summary"]["failed"] == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
