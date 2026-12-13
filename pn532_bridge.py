#!/usr/bin/env python3
"""
Field532 Serial Bridge & Local Web Server (Optional Companion for Field532).
Created by Adam Risi <ajrisi@gmail.com> | MIT License

- Serves index.html, css/, and js/ locally on http://127.0.0.1:8765
- Exposes a tiny raw-byte serial bridge (/bridge/*) via pyserial so Safari,
  Firefox, or auto-connect workflows work without Web Serial API.
- Chrome/Edge users can also host index.html + css/ + js/ statically on HTTPS
  and connect directly via Web Serial with zero Python installed.
"""

from __future__ import annotations

import argparse
import functools
import http.server
import json
import os
import queue
import socketserver
import sys
import threading
import time
import webbrowser
from typing import Any

import serial
import serial.tools.list_ports


class SerialBridge:
    def __init__(self, auto_connect: bool = False):
        self.auto_connect = auto_connect
        self._ser: serial.Serial | None = None
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._reader_thread: threading.Thread | None = None
        self._subscribers: list[queue.Queue[bytes]] = []
        self.port: str | None = None

    @staticmethod
    def list_ports() -> list[dict[str, str]]:
        return [
            {
                "device": p.device,
                "description": p.description or "",
                "vid": f"{p.vid:04x}" if p.vid is not None else "",
                "pid": f"{p.pid:04x}" if p.pid is not None else "",
            }
            for p in serial.tools.list_ports.comports()
        ]

    @classmethod
    def auto_detect(cls) -> str | None:
        ports = cls.list_ports()
        # Prioritize NULLLAB WCH CH343P (1a86:55d3) and Teyleten V2.0 WCH CH340E (1a86:7523)
        for p in ports:
            if p["vid"] == "1a86" and p["pid"] in ("55d3", "7523"):
                return p["device"]
        preferred = {"1a86", "10c4", "0403", "067b"}
        for p in ports:
            if p["vid"] in preferred:
                return p["device"]
        for p in ports:
            if any(k in p["device"] for k in ("usbmodem", "usbserial", "ttyUSB", "ttyACM")):
                return p["device"]
        return ports[0]["device"] if ports else None

    def open(self, port: str | None = None, baudrate: int = 115200, settle_ms: int = 30) -> str:
        old_thread: threading.Thread | None = None
        with self._lock:
            old_thread = self._close_locked()
        if old_thread is not None and old_thread.is_alive():
            old_thread.join(timeout=0.5)
        with self._lock:
            target = port or self.auto_detect()
            if not target:
                raise RuntimeError("No serial port found")
            # Pre-clear DTR & RTS before opening so CH340E / FTDI / CP210x lines do not pulse PN532 RSTPD_N
            ser = serial.Serial()
            ser.port = target
            ser.baudrate = int(baudrate)
            ser.timeout = 0.015
            try:
                ser.dtr = False
                ser.rts = False
            except Exception:
                pass
            ser.open()
            try:
                ser.dtr = False
                ser.rts = False
            except Exception:
                pass
            if settle_ms > 0:
                time.sleep(min(max(int(settle_ms), 0), 250) / 1000.0)
            try:
                ser.reset_input_buffer()
            except Exception:
                pass
            stop_ev = threading.Event()
            self._ser = ser
            self.port = target
            self._stop = stop_ev
            self._reader_thread = threading.Thread(target=self._read_loop, args=(ser, stop_ev), daemon=True)
            self._reader_thread.start()
            return target

    def pulse_reset(self, pulse_ms: int = 25, boot_ms: int = 45) -> None:
        with self._lock:
            if self._ser is None or not self._ser.is_open:
                raise RuntimeError("Serial port is not open")
            try:
                self._ser.rts = True
                time.sleep(min(max(int(pulse_ms), 5), 250) / 1000.0)
                self._ser.rts = False
                self._ser.dtr = False
            except Exception:
                pass
            time.sleep(min(max(int(boot_ms), 10), 300) / 1000.0)
            try:
                self._ser.reset_input_buffer()
            except Exception:
                pass

    def set_baudrate(self, baudrate: int) -> int:
        with self._lock:
            if self._ser is None or not self._ser.is_open:
                raise RuntimeError("Serial port is not open")
            self._ser.baudrate = int(baudrate)
            return int(self._ser.baudrate)

    def _close_locked(self) -> threading.Thread | None:
        self._stop.set()
        old_thread = self._reader_thread
        self._reader_thread = None
        if self._ser is not None:
            try:
                self._ser.close()
            except Exception:
                pass
            self._ser = None
            self.port = None
        return old_thread

    def close(self) -> None:
        with self._lock:
            old_thread = self._close_locked()
        if old_thread is not None and old_thread.is_alive():
            old_thread.join(timeout=0.5)

    def write(self, data: bytes, flush: bool = False) -> None:
        with self._lock:
            if self._ser is None or not self._ser.is_open:
                raise RuntimeError("Serial port is not open")
            if flush:
                self._ser.reset_input_buffer()
            self._ser.write(data)
            self._ser.flush()

    def flush(self) -> None:
        with self._lock:
            if self._ser is not None and self._ser.is_open:
                self._ser.reset_input_buffer()

    def subscribe(self) -> queue.Queue[bytes]:
        q: queue.Queue[bytes] = queue.Queue(maxsize=512)
        with self._lock:
            self._subscribers.append(q)
        return q

    def unsubscribe(self, q: queue.Queue[bytes]) -> None:
        with self._lock:
            if q in self._subscribers:
                self._subscribers.remove(q)

    def _read_loop(self, ser: Any, stop_ev: threading.Event) -> None:
        while not stop_ev.is_set():
            if ser is None or not ser.is_open:
                break
            try:
                first = ser.read(1)
                if not first:
                    continue
                waiting = ser.in_waiting
                rest = ser.read(min(waiting, 512)) if waiting else b""
                chunk = first + rest
            except Exception:
                break
            if chunk:
                with self._lock:
                    for q in list(self._subscribers):
                        try:
                            q.put_nowait(chunk)
                        except queue.Full:
                            pass


def make_handler(bridge: SerialBridge, web_dir: str):
    class Handler(http.server.SimpleHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def __init__(self, *args: Any, **kwargs: Any):
            super().__init__(*args, directory=web_dir, **kwargs)

        def log_message(self, format: str, *args: Any) -> None:
            pass

        def _send_json(self, obj: Any, status: int = 200) -> None:
            body = json.dumps(obj).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def _read_json(self) -> dict[str, Any]:
            ln = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(ln) if ln > 0 else b"{}"
            return json.loads(raw.decode("utf-8")) if raw else {}

        def do_GET(self) -> None:
            if self.path in ("/", "/index.html"):
                index_path = os.path.join(web_dir, "index.html")
                with open(index_path, encoding="utf-8") as f:
                    html = f.read().replace(
                        "</head>",
                        '<meta name="field532-bridge" content="1">\n</head>',
                        1,
                    )
                body = html.encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(body)
                return
            if self.path == "/bridge/info":
                self._send_json({
                    "bridge": True,
                    "ports": SerialBridge.list_ports(),
                    "auto_port": SerialBridge.auto_detect(),
                    "connected": bridge._ser is not None and bridge._ser.is_open,
                    "port": bridge.port,
                    "auto_connect": bridge.auto_connect,
                })
                return
            if self.path == "/bridge/stream":
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Cache-Control", "no-cache")
                self.send_header("Connection", "keep-alive")
                self.end_headers()
                q = bridge.subscribe()
                try:
                    self.wfile.write(b": ready\n\n")
                    self.wfile.flush()
                    while True:
                        try:
                            chunk = q.get(timeout=15.0)
                            self.wfile.write(f"data: {chunk.hex()}\n\n".encode("ascii"))
                            self.wfile.flush()
                        except queue.Empty:
                            self.wfile.write(b": keepalive\n\n")
                            self.wfile.flush()
                except (BrokenPipeError, ConnectionResetError, OSError):
                    pass
                finally:
                    bridge.unsubscribe(q)
                return
            super().do_GET()

        def do_POST(self) -> None:
            try:
                body = self._read_json()
                if self.path == "/bridge/open":
                    port = bridge.open(port=body.get("port") or None, baudrate=int(body.get("baudrate", 115200)))
                    meta = next((p for p in SerialBridge.list_ports() if p["device"] == port), {})
                    self._send_json({
                        "ok": True,
                        "port": port,
                        "vid": meta.get("vid", ""),
                        "pid": meta.get("pid", ""),
                        "description": meta.get("description", ""),
                    })
                    return
                if self.path == "/bridge/write":
                    bridge.write(bytes.fromhex(body.get("hex", "")), flush=bool(body.get("flush", False)))
                    self._send_json({"ok": True})
                    return
                if self.path == "/bridge/flush":
                    bridge.flush()
                    self._send_json({"ok": True})
                    return
                if self.path == "/bridge/baud":
                    baud = bridge.set_baudrate(int(body.get("baudrate", 115200)))
                    self._send_json({"ok": True, "baudrate": baud})
                    return
                if self.path == "/bridge/reset":
                    bridge.pulse_reset(
                        pulse_ms=int(body.get("pulse_ms", 25)),
                        boot_ms=int(body.get("boot_ms", 45)),
                    )
                    self._send_json({"ok": True})
                    return
                if self.path == "/bridge/close":
                    bridge.close()
                    self._send_json({"ok": True})
                    return
                self._send_json({"ok": False, "error": "Not found"}, status=404)
            except Exception as exc:
                self._send_json({"ok": False, "error": str(exc)}, status=400)

    return Handler


class ReusableThreadingHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def resolve_web_dir() -> str:
    """Resolve static web assets whether running from source or a PyInstaller onefile binary."""
    if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
        return os.path.join(sys._MEIPASS, "web")
    return os.path.dirname(os.path.abspath(__file__))


def main() -> int:
    parser = argparse.ArgumentParser(description="Field532 - Local Web Server & Python Serial Bridge")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--auto-connect", action="store_true", default=True, help="Auto-connect via Python bridge on page load (default: on)")
    parser.add_argument("--no-auto-connect", action="store_false", dest="auto_connect", help="Do not auto-connect via Python bridge")
    parser.add_argument("--no-browser", action="store_true", help="Do not open browser automatically")
    args = parser.parse_args()

    web_dir = resolve_web_dir()
    bridge = SerialBridge(auto_connect=args.auto_connect)
    try:
        server = ReusableThreadingHTTPServer((args.host, args.port), make_handler(bridge, web_dir))
    except OSError:
        server = ReusableThreadingHTTPServer((args.host, 0), make_handler(bridge, web_dir))
    actual_port = server.server_address[1]
    url = f"http://{args.host}:{actual_port}"
    print(f"Field532 (Web + Python Bridge) running at {url}  (Ctrl+C to stop)")
    if not args.no_browser:
        threading.Timer(0.35, lambda: webbrowser.open(url)).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down…")
    finally:
        bridge.close()
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
