# PN532 NFC Studio

**PN532 NFC Studio** is a complete, zero-build, open-source NFC workbench for the **NXP PN532** contactless controller. Inspired by the ease of use of *NFC Tools Pro* by wakdev, it combines a friendly, reactive **Alpine.js** interface with full low-level access to the PN532 command set, a **self-documenting byte-and-bit memory explorer**, **read-then-emulate** phone-scannable tag emulation, and a **live human-readable & raw-byte interaction log**.

It runs **directly in Chrome/Edge over the Web Serial API** (so you can host it on any HTTPS domain as an installable Progressive Web App with zero downloads), **or** via a tiny **Python Serial Bridge / standalone single-file executable** for Safari, Firefox, and automatic serial connection.

| | |
|---|---|
| **Controller** | NXP PN532 (HSU / UART serial mode, default 115200 8N1) |
| **Transports** | Chrome/Edge Web Serial · Local Python Bridge · Built-in Simulator |
| **Tag Families** | NTAG213/215/216 · MIFARE Ultralight / EV1 / C · MIFARE Classic 1K/4K · ISO 14443-4 Type 4 · FeliCa · ISO 14443-B · Jewel/Topaz |
| **NDEF Types** | 15 record types (Text, URI, Wi-Fi, vCard, Calendar, Smart Poster, Email, Phone, SMS, Geo, Bluetooth, AAR, MIME/File, External, Raw) |
| **Import / Export** | JSON · Raw `.ndef` · Flipper Zero `.nfc` |
| **Architecture** | Pure ES6 modules + Alpine.js (no npm/webpack required) + optional Python 3 bridge |

---

## Contents

1. [Overview & How It Works](#1-overview--how-it-works)
2. [Hardware Setup](#2-hardware-setup)
3. [Quick Start (4 Ways to Run)](#3-quick-start-4-ways-to-run)
4. [Supported Tags & Protocols](#4-supported-tags--protocols)
5. [Supported NDEF Record Types](#5-supported-ndef-record-types)
6. [Using the Interface](#6-using-the-interface)
7. [Complete PN532 Command Reference](#7-complete-pn532-command-reference)
8. [Hosting as an Installable PWA](#8-hosting-as-an-installable-pwa)
9. [Building Standalone Binaries (macOS, Windows, Linux)](#9-building-standalone-binaries-macos-windows-linux)
10. [Testing & Project Layout](#10-testing--project-layout)
11. [Safety Notes](#11-safety-notes)

---

## 1. Overview & How It Works

Unlike many NFC utilities that depend on `libnfc` or platform-specific C drivers, **PN532 NFC Studio implements the entire NXP PN532 HSU (High-Speed UART) protocol, NDEF codec, tag handlers, and Type 4 card emulator in clean, modular JavaScript**.

Only the lowest-level byte pipe is abstracted behind a pluggable transport:

1. **Chrome Web Serial (`WebSerialTransport`)** — Talks straight from Chrome, Edge, Brave, Opera, or Arc to your USB PN532 via `navigator.serial`. Once you grant USB permission the first time, future visits **reconnect automatically**.
2. **Local Python Bridge (`PythonBridgeTransport`)** — A lightweight local HTTP + Server-Sent Events serial bridge (`pn532_bridge.py`) that serves the web app and forwards raw serial bytes via `pyserial`. Works in **Safari, Firefox, and Chromium**, and auto-detects your PN532 port.
3. **Simulator Mode (`MockPN532Transport`)** — A built-in virtual PN532 + NTAG215 tag right inside the browser so you can explore every feature, test NDEF layouts, or demo the app with no hardware plugged in.

---

## 2. Hardware Setup

Most USB PN532 modules consist of an NXP PN532 board paired with a USB-to-UART serial bridge (such as **WCH CH343**, **CH340/CH341**, **Silicon Labs CP2102**, **FTDI FT232**, or **Prolific PL2303**).

1. **Set the PN532 interface switches to HSU (UART) mode:**
   * `SEL0 = 0` (`OFF` / `L`)
   * `SEL1 = 0` (`OFF` / `L`)
2. **Plug the module into USB.**
   * On macOS, CDC-ACM chips like the WCH CH343 appear natively as `/dev/cu.usbmodem*` with no extra drivers.
   * On Linux, it appears as `/dev/ttyACM0` or `/dev/ttyUSB0` (ensure your user is in the `dialout` group).
   * On Windows, it appears as `COMx`.

---

## 3. Quick Start (4 Ways to Run)

### Option A: Hosted HTTPS Web App / Installable PWA (Zero Install)
1. Open the hosted HTTPS URL in **Chrome, Edge, or Brave**.
2. Click **🔌 Connect USB PN532 (Chrome Web Serial)** in the startup prompt and pick your USB serial device.
3. **Auto-Scan** is enabled by default — just tap an NFC tag to your reader!
4. Click **⬇ Install App** in the top bar (or your browser's address-bar install icon) to install PN532 NFC Studio as a standalone offline desktop app.

### Option B: Standalone Single-File Binary (No Python Required)
Download (or build) the single-file executable for your OS from `dist/`:
* **macOS:** `./dist/pn532-studio-macos-x86_64` (or `arm64`)
* **Windows:** `pn532-studio-windows-x86_64.exe`
* **Linux:** `./pn532-studio-linux-x86_64`

Double-click or run it from a terminal. It bundles Python, `pyserial`, and the entire web interface into one file, starts a local web server on `http://127.0.0.1:8765`, opens your browser automatically, and auto-connects to your PN532.

### Option C: Local Python Bridge (from source)
```bash
pip install pyserial
python3 pn532_bridge.py
```
Optional flags:
* `--port 8765` — Choose HTTP port (automatically falls back to a free port if 8765 is busy).
* `--no-browser` — Start the server without opening a browser tab.
* `--no-auto-connect` — Let you pick the transport manually on load.

### Option D: Simulator Mode (No Hardware)
Select **🧪 Simulator Mode (No Hardware)** in the top bar (or startup modal) and click **Connect**. A virtual NTAG215 tag is ready for reading, writing, cloning, password testing, lock-guard testing, and emulation.

---

## 4. Supported Tags & Protocols

| Tag Family | Detection | Read Memory | Write NDEF | Clone | Password / Keys | Write Lock | Byte/Bit Docs |
|---|---|---|---|---|---|---|---|
| **NTAG213 / 215 / 216** | `GET_VERSION` + CC | Full (`FAST_READ` + `READ`) | Yes (verified) | NDEF & Full | `PWD` / `PACK` / `AUTH0` / `AUTHLIM` | Guarded OTP | Every byte & bit |
| **MIFARE Ultralight / EV1 / C** | `GET_VERSION` + CC | Full | Yes (verified) | NDEF & Full | EV1 `PWD`/`AUTH0` | Guarded OTP | Every byte & bit |
| **MIFARE Classic 1K / 4K** | ATQA + SAK | Sector scan (default + custom keys) | — | NDEF | Key A/B scan | — | Block 0 + C1/C2/C3 access bits |
| **ISO 14443-4 (Type 4 Tag)** | SAK `0x20` + AID | CC (`E103`) + NDEF (`E104`) | `UPDATE BINARY` | NDEF | — | — | CC & NDEF |
| **FeliCa 212k / 424k** | `InListPassiveTarget` | IDm / PMm | — | — | — | — | Raw |
| **ISO 14443-B / Jewel-Topaz** | `InListPassiveTarget` | ATQB / UID | — | — | — | — | Raw |

---

## 5. Supported NDEF Record Types

PN532 NFC Studio encodes and decodes all 15 NFC Forum / NFC Tools Pro record types with optional **NDEF Record IDs**:

1. **Text** (`RTD 'T'`) — UTF-8 or UTF-16 with ISO language code (`en`, `fr`, `ja`, etc.).
2. **URL / URI** (`RTD 'U'`) — All 36 official NFC Forum URI prefix codes (`https://`, `http://`, `https://www.`, `tel:`, `mailto:`, `urn:`, custom schemes, etc.).
3. **Wi-Fi Network** (`application/vnd.wfa.wsc`) — Full WSC TLV credentials (SSID, Password, Open/WPA/WPA2/Enterprise auth, None/WEP/TKIP/AES encryption, MAC).
4. **Contact / vCard** (`text/vcard`) — vCard 3.0 with Name, Org, Title, multiple Phones & Emails, Website, Address, Note, plus full raw vCard text view.
5. **Calendar Event** (`text/calendar`) — `VEVENT` with Title, Start/End UTC timestamps, Location, Description.
6. **Smart Poster** (`RTD 'Sp'`) — Nested URL, Title + Language, Action (`Do`, `Save`, `Open`), and optional MIME type.
7. **Email** (`mailto:`) — Recipient, Subject, and Body.
8. **Phone Number** (`tel:`) — Tap to dial.
9. **SMS** (`sms:`) — Recipient phone number + pre-filled message body.
10. **Location / Geo** (`geo:`) — GPS Latitude, Longitude, and optional map query label.
11. **Bluetooth OOB Pairing** (`application/vnd.bluetooth.ep.oob`) — 6-byte MAC address (little-endian encoded), Local Name, and optional Class of Device.
12. **Launch App (Android AAR)** (`android.com:pkg`) — With one-click presets for Spotify, Chrome, Maps, and Home Assistant.
13. **Custom MIME / File Attachment** (`TNF 0x02`) — Any MIME type (`application/json`, etc.) as UTF-8, hex bytes, or loaded directly from a local file.
14. **External Type** (`TNF 0x04`) — `domain:type` with UTF-8 or hex payload.
15. **Raw / Empty** (`TNF 0x00–0x06`) — Full control over TNF, Type string, Record ID, and raw hex payload.

---

## 6. Using the Interface

### 📖 Read Tab
* **Auto-Scan (on by default):** Tap any tag to read it automatically, or click **Tap & Read Tag** manually.
* **Expandable NDEF Record Cards:** Click any decoded record card to expand its full structured fields, clickable un-truncated URLs, raw vCard/Calendar text, TNF/Type metadata, and raw payload hex — all with one-click **Copy** buttons.
* **Self-Documenting Memory Explorer:** Hover over any page/block or **individual hex byte** to see its exact specification meaning and live 8-bit bitfield breakdown in the sticky Inspector panel (click any byte to **pin** it).
  * Validates `BCC0`/`BCC1` checksums live, decodes every `Lock0`/`Lock1`/`DLock` bit, Capability Container nibbles, `CFG0` (`MIRROR_CONF`, `AUTH0`), `CFG1` (`PROT`, `CFGLCK`, `NFC_CNT_EN`, `AUTHLIM`), and MIFARE Classic `C1/C2/C3` sector trailer access bits.
* **Safe Single-Page Edit:** Edit user-memory pages directly; UID, lock, CC, and config pages are protected from accidental overwrites.
* **Tag Diff & Flipper `.nfc`:** Pin any tag to diff against another tag page-by-page, or import/export **Flipper Zero `.nfc`** and **JSON** dumps.

### ✏️ Write Tab
* Click any of the 15 record types to add it via a tailored form.
* **Drag-and-drop** (or use `↑`/`↓`) to reorder records, with a live byte-capacity bar against NTAG213/215/216/Ultralight sizes.
* **Write to Tag** writes and automatically reads back to verify every byte.
* **Batch Write:** Toggle Batch Write to program stacks of tags back-to-back automatically.
* **Saved Profiles:** Store reusable layouts in your browser's library (`localStorage`) or export/import JSON and raw `.ndef` files.

### 🧬 Clone & Other Tab
* **Clone / Duplicate:** Clone the last read tag in **NDEF Mode** (works across different tag sizes) or **Full User Memory Mode** (page-for-page for matching chips), including **Batch Clone**.
* **Erase / Format:** Clears user memory and writes a clean NDEF Capability Container + empty NDEF TLV.
* **NTAG21x Password Protection:** Set, test, or remove 4-byte `PWD`, 2-byte `PACK`, `AUTH0` start page, read/write protection bit, and `AUTHLIM`.
* **Permanent Write Lock (Danger Zone):** Disabled by default behind an explicit arming checkbox, a dry-run preview of the exact lock bytes to be burned, and a typed `LOCK` confirmation.

### 📡 Emulate Tab (Read → Emulate)
* Click **📡 Emulate** from the Read tab (or Write tab) to emulate your tag's NDEF payload as a **phone-scannable NFC Forum Type 4 Tag** (`TgInitAsTarget` + ISO 14443-4 APDU responder).
* Tap an **iPhone or Android phone** to the PN532 antenna — the phone opens the emulated URL/vCard/Wi-Fi record natively, while the app counts taps and logs every `SELECT` / `READ BINARY` / `UPDATE BINARY` APDU live.

### ⌨️ Terminal Tab
* Send any PN532 command manually using the **Preset Dropdown** or raw hex input.
* **Payload Mode (default):** Type just the command + parameters (e.g., `02` or `4A 01 00`) and the app automatically wraps `00 00 FF LEN LCS D4 <payload> DCS 00` and validates ACK + response checksums.
* **Raw Mode:** Send arbitrary raw bytes over serial.

### 📜 Activity & Byte Log Tab
* Real-time chronological log of every interaction in plain English, paired with exact `TX →` and `RX ←` hex bytes, byte counts, and round-trip latency (`ms`). Filter by category, search by text or hex, toggle raw byte visibility, or export to JSON.

### ⚙️ Hardware Tab
* Run PN532 `Diagnose` self-tests (Comm Line, ROM, RAM, Poll Target, Antenna), `InAutoPoll` multi-protocol scanner, `GetGeneralStatus`, toggle the RF carrier field, configure `MaxRetries` / `SetParameters`, read/write 16-bit CIU/SFR registers, and read/toggle GPIO pins `P30–P35`.

---

## 7. Complete PN532 Command Reference

All 32 commands from the NXP PN532 User Manual (UM0701-02) are implemented in [`js/pn532.js`](js/pn532.js):

* **Miscellaneous:** `0x00 Diagnose`, `0x02 GetFirmwareVersion`, `0x04 GetGeneralStatus`, `0x06 ReadRegister`, `0x08 WriteRegister`, `0x0C ReadGPIO`, `0x0E WriteGPIO`, `0x10 SetSerialBaudRate`, `0x12 SetParameters`, `0x14 SAMConfiguration`, `0x16 PowerDown`.
* **RF Subsystem:** `0x32 RFConfiguration`, `0x58 RFRegulationTest`.
* **Initiator:** `0x4A InListPassiveTarget`, `0x60 InAutoPoll`, `0x40 InDataExchange`, `0x42 InCommunicateThru`, `0x56 InJumpForDEP`, `0x46 InJumpForPSL`, `0x50 InATR`, `0x4E InPSL`, `0x54 InSelect`, `0x44 InDeselect`, `0x52 InRelease`.
* **Target / Emulation:** `0x8C TgInitAsTarget`, `0x92 TgSetGeneralBytes`, `0x86 TgGetData`, `0x8E TgSetData`, `0x94 TgSetMetaData`, `0x88 TgGetInitiatorCommand`, `0x90 TgResponseToInitiator`, `0x8A TgGetTargetStatus`.

---

## 8. Hosting as an Installable PWA

Because the app uses pure ES6 modules with no build step, you can host the repository root (`index.html`, `manifest.webmanifest`, `sw.js`, `css/`, `js/`, `icons/`) directly on **GitHub Pages**, **Cloudflare Pages**, **Netlify**, or any HTTPS static server.

* `manifest.webmanifest` + `sw.js` make it an **installable offline Progressive Web App** in Chrome and Edge.
* For single-file static hosting (no separate `js/`/`css/` folders), run:
  ```bash
  python3 build_singlefile.py
  # Produces dist/index.html
  ```

---

## 9. Building Standalone Binaries (macOS, Windows, Linux)

`build_binaries.py` uses **PyInstaller** to bake Python, `pyserial`, `pn532_bridge.py`, and the complete web UI into a single no-install executable:

```bash
pip install pyserial pyinstaller
python3 build_binaries.py
# Produces dist/pn532-studio-<os>-<arch>[.exe]
```

Because PyInstaller freezes the host operating system's Python runtime, **each OS binary must be built on its target OS**. The repository includes a ready-to-use GitHub Actions workflow at [`.github/workflows/release.yml`](.github/workflows/release.yml) that automatically builds and publishes all four native binaries whenever you push a `v*` tag (or trigger it manually):

* `pn532-studio-macos-arm64` (Apple Silicon)
* `pn532-studio-macos-x86_64` (Intel Mac)
* `pn532-studio-windows-x86_64.exe` (Windows)
* `pn532-studio-linux-x86_64` (Linux)
* `pn532-studio-standalone.html` (Single-file web bundle)

---

## 10. Testing & Project Layout

Run the automated JavaScript test suite (uses Node.js built-in `node:test`, zero npm dependencies):
```bash
node --test tests/test_web_core.mjs
```

```text
usb-nfc/
├── index.html                   # Alpine.js PWA shell
├── manifest.webmanifest         # PWA Web App Manifest
├── sw.js                        # Offline Service Worker
├── css/studio.css               # Light/dark theme & inspector styles
├── icons/                       # SVG + 192px/512px PNG PWA icons
├── js/
│   ├── constants.js             # PN532 opcodes, error codes, chip profiles, URI prefixes
│   ├── logger.js                # Human-readable & raw TX/RX byte logger
│   ├── pn532.js                 # Complete NXP UM0701-02 HSU driver
│   ├── transports.js            # WebSerial, PythonBridge, and MockPN532 transports
│   ├── ndef.js                  # Pure-JS NDEF & Type 2 TLV codec (15 record types)
│   ├── tags.js                  # Type 2/4/MIFARE Classic ops, Flipper .nfc, Tag Diff
│   ├── emulator.js              # Read-then-emulate NFC Forum Type 4 Tag engine
│   ├── memdocs.js               # Byte-by-byte & bit-by-bit memory documentation engine
│   └── app.js                   # Alpine.js reactive store & UI actions
├── pn532_bridge.py              # Optional local web server & pyserial bridge
├── build_singlefile.py          # Bundles web UI into dist/index.html
├── build_binaries.py            # Builds single-file standalone executable via PyInstaller
├── tests/test_web_core.mjs      # Automated unit & integration test suite
└── .github/workflows/release.yml# Cross-platform macOS/Windows/Linux CI release pipeline
```

---

## 11. Safety Notes

* **Permanent Write Lock (`Lock0`/`Lock1`/`DLock`/`CC3`):** OTP lock bits can only flip from `0 → 1` and can **never** be undone. The app guards lock operations behind an arming checkbox, a byte preview, a typed `LOCK` confirmation, and an explicit `confirmIrreversible: true` flag in code. Automated tests never run lock operations on real hardware.
* **`CFGLCK` & `AUTHLIM`:** Password setup intentionally keeps `CFGLCK = 0` so you can always change or remove a password later, and defaults `AUTHLIM = 0` (unlimited attempts) to avoid accidentally locking out a tag.
