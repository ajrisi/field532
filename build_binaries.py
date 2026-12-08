#!/usr/bin/env python3
"""
Build a single-file standalone executable for the current OS/architecture
baking Python + pyserial + the complete Field532 web UI together.
Created by Adam Risi <ajrisi@gmail.com> | MIT License

Usage:
    python3 build_binaries.py

Produces:
    dist/pn532-studio-<os>-<arch>[.exe]
"""

from __future__ import annotations

import argparse
import os
import platform
import subprocess
import sys

from build_singlefile import generate_tier4_js

ROOT = os.path.dirname(os.path.abspath(__file__))


def target_name() -> str:
    sys_name = platform.system().lower()
    if sys_name == "darwin":
        os_tag = "macos"
    elif sys_name == "windows":
        os_tag = "windows"
    else:
        os_tag = "linux"

    arch = platform.machine().lower()
    if arch in ("amd64", "x86_64"):
        arch_tag = "x86_64"
    elif arch in ("arm64", "aarch64"):
        arch_tag = "arm64"
    else:
        arch_tag = arch
    return f"field532-{os_tag}-{arch_tag}"


def main() -> int:
    parser = argparse.ArgumentParser(description="Build standalone Field532 desktop executable.")
    parser.add_argument("--dict", dest="dict_path", default=None, help="Optional .dic/.keys/.nfc path to bake into js/mifare_tier4.js (defaults to key_dicts/merged_all.dic if present).")
    parser.add_argument("--no-tier4", action="store_true", help="Build with an empty 0-key js/mifare_tier4.js stub.")
    args = parser.parse_args()

    generate_tier4_js(dict_path=args.dict_path, no_tier4=args.no_tier4)

    sep = ";" if os.name == "nt" else ":"
    name = target_name()

    assets = [
        ("index.html", "web"),
        ("README.md", "web"),
        ("manifest.webmanifest", "web"),
        ("sw.js", "web"),
        ("css", "web/css"),
        ("js", "web/js"),
        ("icons", "web/icons"),
    ]

    cmd = [
        sys.executable, "-m", "PyInstaller",
        "--onefile",
        "--clean",
        "--noconfirm",
        "--name", name,
        "--distpath", os.path.join(ROOT, "dist"),
        "--workpath", os.path.join(ROOT, "build"),
        "--specpath", os.path.join(ROOT, "build"),
        "--hidden-import", "serial.tools.list_ports",
    ]
    for src, dst in assets:
        cmd.extend(["--add-data", f"{os.path.join(ROOT, src)}{sep}{dst}"])
    sys_name = platform.system().lower()
    if sys_name == "darwin":
        icon_path = os.path.join(ROOT, "icons", "icon.icns")
    elif sys_name == "windows":
        icon_path = os.path.join(ROOT, "icons", "icon.ico")
    else:
        icon_path = None
    if icon_path and os.path.exists(icon_path):
        cmd.extend(["--icon", icon_path])
    cmd.append(os.path.join(ROOT, "pn532_bridge.py"))

    env = os.environ.copy()
    env.setdefault("PYINSTALLER_CONFIG_DIR", os.path.join(ROOT, "build", "pyi_cache"))
    print("Running:", " ".join(cmd))
    subprocess.run(cmd, check=True, env=env)
    ext = ".exe" if os.name == "nt" else ""
    out = os.path.join(ROOT, "dist", name + ext)
    print(f"\nBuilt standalone executable: {out} ({os.path.getsize(out):,} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
