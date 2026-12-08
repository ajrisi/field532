# Field532

**Field532** is a no-install NFC workbench for the **NXP PN532** contactless controller. It combines an easy-to-use interface with full low-level access to the PN532 command set, a **self-documenting byte-and-bit memory explorer**, **read-then-emulate** phone-scannable tag emulation, and a **live human-readable and raw-byte interaction log**.

It runs directly in Chrome and Edge over USB (and can be installed as an offline desktop app from any HTTPS host), or locally via the standalone executable and Python Serial Bridge for Safari and Firefox.

| | |
|---|---|
| **Author** | Adam Risi (ajrisi@gmail.com) |
| **Controller** | NXP PN532 (HSU / UART serial mode, default 115200 8N1) |
| **Transports** | Chrome/Edge Web Serial · Local Python Bridge · Built-in Simulator |
| **Tag Families** | NTAG203/210/212/213/213 TT/215/216 · NTAG I2C Plus · NTAG 424 DNA (SUN Verify) · MIFARE Ultralight / EV1 (3 Counters) / C (3DES) · MIFARE Classic 1K/4K (MAD1/Gen1a/Gen2) · MIFARE DESFire EV1/EV2/EV3 (AES Auth + R/W) · ISO 14443-4A/4B / EMV / FIDO2 / OpenPGP / PIV / ePassport · FeliCa (212/424k + Services) · Jewel/Topaz |
| **NDEF Types** | 16 record types (Text, URI, Wi-Fi, vCard, Calendar, Smart Poster + Icon/Size, Email, Phone, SMS, Geo, Bluetooth, AAR, MIME/File, External, Absolute URI, Raw) |
| **Import / Export** | Lossless v2 JSON (all families + hidden post-`0xFE` & crypto metadata) · Flipper Zero `.nfc` · Raw `.bin` / `.mfd` / `.ndef` |
| **Offline Ready** | 100% air-gapped offline across PWA, Single-File HTML, and Standalone Binaries (zero external CDNs) |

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
12. [About](#12-about)

---

## 1. Overview & How It Works

Field532 talks directly to the PN532 over HSU serial with no installation or driver required. It supports three connection modes:

1. **Web Serial Interface** - Connects directly from Chrome, Edge, Brave, Opera, or Arc to your USB PN532. After granting USB permission once, future visits reconnect automatically.
2. **Local Python Bridge** - Runs a local server (`pn532_bridge.py`) that auto-detects your PN532 and works in Safari, Firefox, and Chromium.
3. **Simulator Mode** - A built-in virtual PN532 and NTAG215 tag so you can explore every feature with no hardware plugged in.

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
2. Click **Connect USB PN532 (Chrome Web Serial)** in the startup prompt and pick your USB serial device.
3. **Auto-Scan** is enabled by default - just tap an NFC tag to your reader!
4. Click **Install App** in the top bar (or your browser's address-bar install icon) to install Field532 as a standalone offline desktop app.

### Option B: Standalone Single-File Binary (No Python Required)
Download (or build) the single-file executable for your OS from `dist/`:
* **macOS:** `./dist/field532-macos-x86_64` (or `arm64`)
* **Windows:** `field532-windows-x86_64.exe`
* **Linux:** `./field532-linux-x86_64`

Double-click or run it from a terminal. It starts a local server on `http://127.0.0.1:8765`, opens your browser, and connects to your PN532 automatically.

### Option C: Local Python Bridge (from source)
```bash
pip install pyserial
python3 pn532_bridge.py
```
Optional flags:
* `--port 8765` - Choose HTTP port (automatically falls back to a free port if 8765 is busy).
* `--no-browser` - Start the server without opening a browser tab.
* `--no-auto-connect` - Let you pick the transport manually on load.

### Option D: Simulator Mode (No Hardware)
Select **Simulator Mode (No Hardware)** in the top bar (or startup modal) and click **Connect**. A virtual NTAG215 tag is ready for reading, writing, cloning, password testing, lock-guard testing, and emulation.

---

## 4. Supported Tags & Protocols

| Tag Family | Detection | Read Memory | Write NDEF / Data | Clone | Security / Auth / Extras | Write Lock | Byte/Bit Docs |
|---|---|---|---|---|---|---|---|
| **NTAG203 / 210 / 212 / 213 / 213 TT / 215 / 216** | `GET_VERSION` + CC | Full (`FAST_READ` + `READ`) | Yes (verified + post-`0xFE` hidden) | NDEF & Full | `PWD`/`PACK`/`AUTH0`/`AUTHLIM`, Mirror/Counter, **NXP ECDSA `0x3C` Verify**, **213 TT Tamper (`0xA4`)** | Guarded OTP | Every byte & bit |
| **NTAG I2C Plus (`NT3H2111/2211`)** | `GET_VERSION` + CC | Full + Sector Select (`0xC2`) | Yes | NDEF & Full | Sector 0/1/3 (SRAM) switching | Guarded OTP | Every byte & bit |
| **MIFARE Ultralight / EV1 / C** | `GET_VERSION` + CC | Full | Yes (verified) | NDEF & Full | EV1 `PWD` + **3x Counters/Tearing (`0x39`/`0xA5`/`0x3E`)**; UL-C **3DES `0x1A`** | Guarded OTP | Every byte & bit |
| **MIFARE Classic 1K / 4K (incl. Gen1a / Gen2)** | ATQA + SAK | 16/40-sector scan + **Gen1a Backdoor Dump** | NDEF (**MAD1 Formatter**), Raw Block, Value Blocks | NDEF & **Full 1K Magic Clone** | Key A/B + **`.dic` Dictionary**, **Sector Trailer `C1/C2/C3` Builder**, Block 0 Writer | Guarded Trailer | Block 0 + Value Blocks + C1/C2/C3 |
| **MIFARE DESFire EV1/EV2/EV3 & NTAG 424 DNA** | `GetVersion` (`0x60`) | Apps, Files, FreeMemory, SUN params | Type 4 `UPDATE BINARY` + **DESFire `ReadData`/`WriteData`** | NDEF | **AES-128 Mutual Auth (`0xAA`/`0xAF`)**, **NTAG 424 SUN `PICCData` Decrypt + CMAC Verify** | - | Directory & CC |
| **ISO 14443-4A / 4B, EMV & Security Keys** | SAK `0x20` / `BrTy 0x03` + PPSE | PPSE apps + **EMV Public Records** + **FIDO2/OpenPGP/PIV/ePassport** + APDU Console | Type 4A/4B `UPDATE BINARY` | NDEF | `SW1/SW2` + BER-TLV + CTAP2/PGP/PIV | - | SW1/SW2 + BER-TLV |
| **FeliCa (Type 3, 212 / 424 kbps)** | `InListPassiveTarget` (`0x01`/`0x02`) | NDEF (`0x06`) + **System Codes (`0x0C`) & Custom Services** | Yes (`Update 0x08`) | NDEF | **Full 8-byte IDm + PMm Emulation** | - | AIB & NDEF |
| **Jewel / Topaz (Type 1)** | `InListPassiveTarget` (`0x04`) | NDEF (`RALL 0x00`) | Yes (`WRITE-E 0x53`) | NDEF | - | - | CC & NDEF |

---

## 5. Supported NDEF Record Types

Field532 encodes and decodes **all 16 NDEF record types** (plus Chunked NDEF, Handover `Hr`/`Hs`/`Hc`, Signature `Sig`, and optional Record IDs), each with inline modal descriptions and per-field hover documentation:

1. **Text** (`RTD 'T'`) - UTF-8 or UTF-16 with ISO language code (`en`, `fr`, `ja`, etc.).
2. **URL / URI** (`RTD 'U'`) - All 36 official NFC Forum URI prefix codes (`https://`, `http://`, `https://www.`, `tel:`, `mailto:`, `urn:`, custom schemes, etc.).
3. **Wi-Fi Network** (`application/vnd.wfa.wsc`) - Full WSC TLV credentials (SSID, Password, Open/WPA/WPA2/Enterprise auth, None/WEP/TKIP/AES encryption, MAC).
4. **Contact / vCard** (`text/vcard`) - vCard 3.0 with Name, Org, Title, multiple Phones & Emails, Website, Address, Note, plus full raw vCard text view.
5. **Calendar Event** (`text/calendar`) - `VEVENT` with Title, Start/End UTC timestamps, Location, Description.
6. **Smart Poster** (`RTD 'Sp'`) - Nested URL, multi-language Titles, Action (`Do`, `Save`, `Open`), Size (`s`), MIME type (`t`), and optional **Icon** image with live preview.
7. **Email** (`mailto:`) - Recipient, Subject, and Body.
8. **Phone Number** (`tel:`) - Tap to dial.
9. **SMS** (`sms:`) - Recipient phone number + pre-filled message body.
10. **Location / Geo** (`geo:`) - GPS Latitude, Longitude, and optional map query label.
11. **Bluetooth OOB Pairing** (`application/vnd.bluetooth.ep.oob`) - 6-byte MAC address (little-endian encoded), Local Name, and optional Class of Device.
12. **Launch App (Android AAR)** (`android.com:pkg`) - With one-click presets for Spotify, Chrome, Maps, and Home Assistant.
13. **Custom MIME / File Attachment** (`TNF 0x02`) - Any MIME type (`application/json`, etc.) as UTF-8, hex bytes, or loaded directly from a local file.
14. **External Type** (`TNF 0x04`) - `domain:type` with UTF-8 or hex payload.
15. **Absolute URI** (`TNF 0x03`) - Full RFC 3986 URI in the Type field with optional hex payload.
16. **Raw / Empty** (`TNF 0x00–0x06`) - Full control over TNF, Type string, Record ID, and raw hex payload.

---

## 6. Using the Interface

### Read Tab
* **Auto-Scan & Multi-Tag Poll (`MaxTg=2`):** Tap any tag to read it automatically, click **Tap & Read Tag** manually, or click **Multi-Tag (2)** to inspect two simultaneous ISO 14443-A targets.
* **NXP Originality & Security Card Inspectors:** Verifies NTAG21x `READ_SIG (0x3C)` via ECDSA (`secp128r1`) live, inspects DESFire/NTAG 424 DNA & EMV PPSE/public records, and performs read-only inspection of **FIDO2/CTAP2 (AAGUID)**, **OpenPGP (cardholder & fingerprints)**, **NIST PIV (CHUID)**, and **ICAO 9303 ePassports (PACE)**.
* **Expandable NDEF Record Cards:** Click any decoded record card to expand its full structured fields, clickable un-truncated URLs, raw vCard/Calendar text, TNF/Type metadata, and raw payload hex - all with one-click **Copy** buttons.
* **Memory Explorer:** Hover over any page, MIFARE Classic block, or **individual hex byte** to see its exact specification meaning and live 8-bit bitfield breakdown in the sticky Inspector panel (click any byte to **pin** it).
* **Reader Interrogator & Programmable APDU Honeypot (Emulate Tab):** Present the PN532 to wall readers, door locks, kiosks, or smartphones to capture and classify every `SELECT AID`, DESFire command, or APDU they send, detect UID-only fallback downgrades, or reply with scripted `PREFIX -> REPLY` mock smartcard rules.
* **Protocol Sequencer & Boundary QA (Terminal Tab):** Multi-step deterministic APDU/PN532 script runner (`SELECT`, `APDU`, `PN532`, `SLEEP`, `ASSERT SW==/!=`, `ASSERT RX LEN>=/CONTAINS`) plus a 7-vector NDEF/TLV spec-boundary generator for defensive parser testing.
* **Deep Smartcard & DESFire Posture Auditing:** Read-only DESFire `GetKeySettings`/`GetKeyVersion` security audit, Legacy DES/3DES Auth (`0x0A`/`0x1A`), `GetValue (0x6C)`, NTAG 424 DNA SDM `ChangeFileSettings (0x5F)` builder/writer, MIFARE Plus Security Level (`SL0`/`SL1`/`SL3`) audit, NIST PIV public X.509 certificate parser (`5FC105`), FIDO2/CTAP2 pure-JS CBOR decoder + offline AAGUID database, ePassport PACE OID decoder + offline ICAO 9303 MRZ BAC KDF/auth, HID iCLASS SEOS & Calypso public record peek, and offline NXP **AN10922 AES-128 CMAC** / HMAC-SHA256 key diversification.
* **Forensic Chain-of-Custody & Air-Gap Assurance:** Wireshark `.pcap` wire-frame export, SHA-256 Sealed Evidence Bundles with offline tamper verification, multi-card Badge Fleet comparative auditing, Air-Gap runtime integrity verification, and one-click Session Zeroize.
* **MIFARE Classic 1K / 4K Deep Inspector:** Automatic HALT-safe sector key scanning across all 16/40 sectors, Block 0 BCC and silicon/manufacturer fingerprinting, MAD1/MAD2 directory and CRC-8 verification, full C1/C2/C3 sector trailer access-bit decoding, Value Block detection, visual sector access map, and partial-dump `.mfd` / Flipper `.nfc` import/export.
  * Validates `BCC0`/`BCC1` checksums live, decodes every `Lock0`/`Lock1`/`DLock` bit, Capability Container nibbles, `CFG0` (`MIRROR_CONF`, `AUTH0`), `CFG1` (`PROT`, `CFGLCK`, `NFC_CNT_EN`, `AUTHLIM`), and MIFARE Classic `C1/C2/C3` sector trailer access bits.
* **Safe Single-Page Edit:** Edit user-memory pages directly; UID, lock, CC, and config pages are protected from accidental overwrites.
* **Universal Save & Load (v2):** Export and import **lossless Field532 v2 `.json`** (preserving ALL tag families, pages, sectors, DESFire, NTAG 424 DNA, EMV, FIDO2/OpenPGP/PIV/ePassport metadata, **hidden post-`0xFE` trailing data & stego vaults**, FeliCa, EV1 counters, and tamper status), **Flipper Zero `.nfc`**, and **raw binary `.bin` / `.mfd` / `.ndef`** dumps.
* **Hidden Post-`0xFE` Detection & Writing:** Automatically detects non-zero trailing bytes and Field532 AES-128 stego vaults (`0xF532`) hidden after the NDEF `0xFE` terminator on Read, `.bin`, and `.nfc` import, with inline Read-tab decryption and optional post-`0xFE` hidden writing right on the Write tab.

### Write Tab
* Click any of the **16 record types** to add it via a documented form with per-field hover tooltips.
* **Drag-and-drop** (or use `↑`/`↓`) to reorder records, with a live byte-capacity bar against NTAG213/215/216/Ultralight sizes.
* **Optional Hidden Trailing Data (Post-`0xFE`):** Embed an AES-128 encrypted stego vault or raw hidden bytes strictly after the `0xFE` NDEF terminator on Type 2 tags while keeping visible NDEF records intact.
* **Write to Tag** writes and automatically reads back to verify every byte.
* **Batch Write:** Toggle Batch Write to program stacks of tags back-to-back automatically.
* **Saved Profiles:** Store reusable layouts in your browser library, or export/import JSON and raw `.ndef` files.

### Clone & Other Tab
* **Clone / Duplicate:** Clone the last read tag in **NDEF Mode** (works across different tag sizes) or **Full User Memory Mode** (page-for-page for matching chips), including **Batch Clone**.
* **Erase / Format:** Clears user memory and writes a clean NDEF Capability Container + empty NDEF TLV.
* **NTAG21x Password Protection:** Set, test, or remove 4-byte `PWD`, 2-byte `PACK`, `AUTH0` start page, read/write protection bit, and `AUTHLIM`.
* **MIFARE Classic Custom Keys, Dictionaries, MAD1 & Sector Trailer Builder:** Import `.dic`/`.keys`/Flipper key dictionaries, format blank 1K cards as phone-readable NFC Forum MAD1 NDEF tags, build valid `C1/C2/C3` sector trailers visually, and format/increment/decrement/restore Value Blocks.
* **MIFARE Ultralight EV1, Ultralight C & NTAG I2C Plus:** Read/increment EV1 3x 24-bit counters & tearing flags (`0x39`/`0xA5`/`0x3E`), authenticate Ultralight C with 3DES `0x1A`, and switch NTAG I2C Plus sectors (`0xC2`).
* **DESFire AES-128 Auth / File R/W & NTAG 424 DNA SUN Verifier:** Perform AES-128 mutual auth (`0xAA`/`0xAF`), read/write DESFire files (`0xBD`/`0x3D`), and decrypt NTAG 424 DNA `PICCData` + verify truncated AES-CMAC locally.
* **Magic Card (Gen1a / Gen2 CUID) Block 0 Writer, 1-Click Full 1K Clone & Raw Block Editor:** Probe the Gen1a 7-bit `0x40` + `0x43` CIU backdoor, dump all 64 blocks without keys, clone an entire 1K dump (Block 0 UID + all 64 blocks) in one click, or write any individual block (Key A/B or Gen1a backdoor).
* **Permanent Write Lock & Destructive Action Guards:** Every potentially destructive operation (OTP Write Lock, NTAG21x Password/AUTHLIM, Ultralight C 3DES Key, Magic Block 0, MIFARE Sector Trailers, Erase Tag, Register Write, High-Speed Baud Switch, and GPIO Toggle) displays inline safety warnings and explicit confirmation prompts before writing.

### Emulate Tab (Read → Emulate)
* Click **Emulate** from the Read tab (or Write tab) to emulate your tag's NDEF payload as a **phone-scannable NFC Forum Type 4 Tag** (`TgInitAsTarget` + ISO 14443-4 APDU responder), or switch to **FeliCa Target Mode** to emulate any custom 8-byte IDm and 8-byte PMm.
* Tap an **iPhone or Android phone** to the PN532 antenna - the phone opens the emulated URL/vCard/Wi-Fi record natively, while the app counts taps and logs every `SELECT` / `READ BINARY` / `UPDATE BINARY` APDU live.

### Terminal Tab
* Send any PN532 command manually using the **Preset Dropdown** or raw hex input.
* **PN532 Command Mode (default):** Type just the command + parameters (e.g., `02` or `4A 01 00`) and the app automatically wraps `00 00 FF LEN LCS D4 <payload> DCS 00` and validates ACK + response checksums.
* **ISO 7816-4 APDU Mode:** Send APDUs directly to Type 4 / DESFire / EMV cards with automatic `SW1/SW2` status decoding and BER-TLV inspection.
* **Raw ISO 14443-A (CIU) Mode:** Transmit custom unframed ISO 14443-A RF frames with manual `TxCRC`, `RxCRC`, and `TxLastBits` (1-8) control via `CIU_TxMode`/`CIU_RxMode`/`CIU_BitFraming`.
* **Raw Serial Mode:** Send arbitrary raw bytes over HSU serial.

### Activity & Byte Log Tab
* Real-time chronological log of every interaction in plain English, paired with exact `TX →` and `RX ←` hex bytes, byte counts, and round-trip latency (`ms`). Filter by category, search by text or hex, toggle raw byte visibility, or export to JSON.

### Hardware Tab
* **Full 12-Point Safe PN532 Device Health Check & Report:** One-click non-destructive diagnostic suite testing HSU serial framing, Firmware, Comm Line echo, ROM, RAM, General Status, CIU register read/write/restore (`0x6316`), GPIO read-only, RF carrier toggle, Antenna self-test, `InAutoPoll`, and Target Emulation readiness, with `.txt` and `.json` report export (also runnable from CLI via `python3 pn532_device_check.py`).
* Run individual PN532 `Diagnose` self-tests, `InAutoPoll`, `GetGeneralStatus`, toggle the RF carrier field, configure `MaxRetries` / `SetParameters` / `SAMConfiguration` / `RFConfiguration` analog profiles, test `PowerDown`, `RFRegulationTest`, P2P `InJumpForDEP`, read/write 16-bit CIU/SFR registers, and read/toggle GPIO pins `P30–P35`.
* **PN532 CIU Power Tricks:** Boost RF Receiver Gain (`CIU_RFCfg 0x6316`, 18 dB to 48 dB) for weak micro-tags or implants, and switch HSU serial speed (`SetSerialBaudRate 0x10`) up to 921,600 bps.

### Labs Tab (RF, Forensics & 2-Unit Experiments)
All 21 Lab tools are full-width collapsible cards (collapsed by default with `+`/`-` toggles and **Expand All / Collapse All** controls):

| # | Tool | How It Works | Why / Use Case |
|---|---|---|---|
| **1** | **Passive RF Field Sniffer & Geiger** | Turns TX OFF (`0x32`) and samples `GetGeneralStatus` + `CIU_Status1 (0x6307)` at ~20 Hz with optional Web Audio clicks. | Spot active 13.56 MHz door readers, phones, or rogue skimmers hands-free. |
| **2** | **13.56 MHz OOK Radio & Morse** | Keys the 13.56 MHz carrier ON/OFF for ITU Morse or 8N1 OOK bytes; includes passive **Listen & Decode OOK**. | Short-range CW/data experiments with an SDR, AM radio, or a second PN532. |
| **3** | **Proximity Radar & Watchdog** | Sweeps `Diagnose 0x07` across 16 antenna impedance thresholds + polls UID enter/leave with chimes, clipboard copy, and HTTP POST webhooks. | Detect nearby metal/phones/hands or turn any tag/ring into a physical desktop macro button. |
| **4** | **Wireless Power & LED Dimmer** | Modulates `CIU_CWGsP (0x6318)` across 64 conductance levels while holding the carrier ON. | Wirelessly power, dim, or breathe passive NFC LED stickers and energy-harvesting sensors. |
| **5** | **NTAG I2C Plus SRAM Bridge** | Reads/writes the 64-byte volatile SRAM pass-through buffer (`Pages 0xF0-0xFF`) on `NT3H2111/2211`. | Battery-free, waterproof, galvanically isolated wireless serial tunnel across glass or enclosures. |
| **6** | **Zero-Arduino GPIO Rules** | Drives `P30-P35` via `WriteGPIO (0x0E)` when the Watchdog or Dual-Key sees a matching UID (3.3V CMOS, armed). | Trigger external LEDs, buzzers, or transistor-driven relays directly from Chrome with no MCU. |
| **7** | **Smartcard Hardware TRNG** | Requests fresh `RndB` challenges from DESFire (`0xAA`) or Ultralight C (`0x1A`) with no key required and scores Shannon entropy. | Harvest certified hardware random bytes (Hex/Base64) from any spare smartcard on your desk. |
| **8** | **RF Benchmarker & Wallet Tester** | Sweeps `CIU_RFCfg` (`33-48 dB`) for poll success/latency and tests `MaxTg=2` + `InAutoPoll` at `48 dB`. | Tune DIY antennas/implants and test whether RFID-blocking wallets actually shield or clash stacked cards. |
| **9** | **NTAG 213 TT Tamper Loop** | Sends NXP `READ_TT_STATUS (0xA4)` to read physical tamper-loop continuity (`0x00` closed vs `0x01` open). | Verify factory-sealed vs opened tamper-evident NFC seals on enclosures or packages. |
| **10** | **Apple ECP 1.0 & 2.0 Tooling** | Builds, decodes, and sends raw `0x6A` Apple Enhanced Contactless Polling frames + continuous `ECP + Poll` wakeup loop. | Test Apple Wallet Express Transit, HomeKey, CarKey, Student ID, GymKit, or VAS wakeup behavior. |
| **11** | **Post-`0xFE` Stego Dead-Drop** | Encrypts secrets with AES-128-CBC + CMAC (`0xF532`) into Type 2 trailing pages strictly after the `0xFE` NDEF terminator. | Hide encrypted notes on a normal decoy URL tag (phones stop at `0xFE` and never see the vault). |
| **12** | **Peak Forensics Scanner** | Read-only 3-sample timing/jitter, rotating UID, ISO 7816-6 vendor, ECDSA `0x3C`, hidden data, Gen1a/BCC, DESFire, EMV, FIDO2/OpenPGP/PIV/ePassport/HomeKey/Calypso sweep + `.txt`/`.json` report. | Distinguish genuine NXP silicon from clones or active phone HCE wallets and audit installed card applets. |
| **13** | **FeliCa Transit Decoder** | Reads public unencrypted Service `0x090F` blocks (`Check 0x06`) and decodes date, type, and little-endian Yen balance. | Inspect remaining balance and recent ride/purchase history on Suica, PASMO, and ICOCA cards. |
| **14** | **Dynamic Rotating Emulator** | Hooks `CardEmulator.onTapComplete` to advance through a multi-line URL/text queue (`{{COUNT}}`, `{{TIME}}`) on every tap. | Serve a fresh clue, coupon, URL, or ticket counter every time someone taps their phone. |
| **15** | **Dual-Card Launch Key** | Polls `InListPassiveTarget (MaxTg=2)` to require two specific tags stacked on the coil simultaneously. | True 2-factor / 2-person physical unlock to fire webhooks, chimes, or armed GPIO rules. |
| **16** | **Harmonic FM/AM Transmitter** | Keys the 13.56 MHz carrier ON/OFF to radiate harmonics (e.g., `94.92 MHz` FM band) as ITU Morse or CRC-8 framed packets (`0xAA 0x53`). | Short-range radio/SDR demonstrations and audible Morse reception on an ordinary FM/AM radio. |
| **17** | **Harmonic Radio RX Decoder** | Listens passively with TX OFF to lock onto `0xAA 0x53` CRC-8 packets or classify Morse ON/OFF pulse timings back into text. | Receive and verify framed packets or Morse sent by a second PN532 over 13.56 MHz. |
| **18** | **2-Unit NFC AirDrop, Chat & Docking** | Uses ISO 18092 NFC-DEP (`InJumpForDEP` <-> `TgInitAsTarget`) at 106/212/424 kbps with 196B chunks, CRC-32, optional AES-128, chat, ping benchmark, and continuous docking alignment meter. | Transfer files or encrypted chat between two air-gapped computers (or two tabs) and measure live coil alignment. |
| **19** | **MIFARE Classic Key Dictionary Scanner & Tier 5 KDF (Offline)** | Cancellable, HALT-safe sector key scanner with bundled Tier 1-3 public defaults (33 keys), Tier 4 merged offline dictionary (`key_dicts/merged_all.dic`), local `.dic`/`.keys`/`.nfc` upload/paste, Tier 5 AN10922 AES-CMAC & HMAC-SHA256 key diversification, live progress/ETA, and one-click handoff to Read. | Audit locked MIFARE Classic sectors and UID-diversified lab keys in air-gapped security research facilities without slowing down normal Tap & Read Tag. |
| **20** | **Forensic Case Workspace, Badge Fleet & Sealed Bundles** | Collects scanned cards into a Case Fleet for comparative auditing (duplicate UIDs, shared static keys, mixed silicon, factory-default exposure), seals case metadata + dumps + logs + honeypot captures with SHA-256 digests, verifies bundles offline, exports Wireshark `.pcap`, and zeroizes sessions. | Produce tamper-evident, reproducible forensic evidence packages and audit badge fleets in air-gapped labs. |
| **21** | **Relay Timing Profiler, 2D RF Shmoo & Perimeter Logger** | Runs multi-sample statistical RTT histograms (min/p50/p95/jitter), 48-cell 2D TX-power (`0x6318`) x RX-gain (`0x6316`) Shmoo heatmaps, and unattended CSV/JSONL RF perimeter anomaly monitoring. | Fingerprint native silicon vs HCE vs NFC relay proxies, measure exact Faraday shielding attenuation in dB, and monitor 13.56 MHz perimeter anomalies offline. |

---

## 7. Complete PN532 Command Reference

All 32 commands from the NXP PN532 User Manual (UM0701-02) are supported:

* **Miscellaneous:** `0x00 Diagnose`, `0x02 GetFirmwareVersion`, `0x04 GetGeneralStatus`, `0x06 ReadRegister`, `0x08 WriteRegister`, `0x0C ReadGPIO`, `0x0E WriteGPIO`, `0x10 SetSerialBaudRate`, `0x12 SetParameters`, `0x14 SAMConfiguration`, `0x16 PowerDown`.
* **RF Subsystem:** `0x32 RFConfiguration`, `0x58 RFRegulationTest`.
* **Initiator:** `0x4A InListPassiveTarget`, `0x60 InAutoPoll`, `0x40 InDataExchange`, `0x42 InCommunicateThru`, `0x56 InJumpForDEP`, `0x46 InJumpForPSL`, `0x50 InATR`, `0x4E InPSL`, `0x54 InSelect`, `0x44 InDeselect`, `0x52 InRelease`.
* **Target / Emulation:** `0x8C TgInitAsTarget`, `0x92 TgSetGeneralBytes`, `0x86 TgGetData`, `0x8E TgSetData`, `0x94 TgSetMetaData`, `0x88 TgGetInitiatorCommand`, `0x90 TgResponseToInitiator`, `0x8A TgGetTargetStatus`.

---

## 8. Hosting as an Installable PWA

Host the repository files (`index.html`, `manifest.webmanifest`, `sw.js`, `css/`, `js/`, `icons/`, `README.md`) on **GitHub Pages**, **Cloudflare Pages**, **Netlify**, or any HTTPS static server.

* Chrome and Edge will offer to install Field532 as an offline standalone app. All assets (including Alpine.js) are locally bundled with zero external CDN requests, so the installed PWA and single-file bundle run 100% air-gapped offline.
* To bundle everything into a single HTML file, run:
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
# Produces dist/field532-<os>-<arch>[.exe]
```

Each OS executable is built on its target platform. Pushing a `v*` tag (or running the release workflow manually in GitHub Actions) automatically builds and publishes all four binaries:

* `field532-macos-arm64` (Apple Silicon)
* `field532-macos-x86_64` (Intel Mac)
* `field532-windows-x86_64.exe` (Windows)
* `field532-linux-x86_64` (Linux)
* `field532-standalone.html` (Single-file web bundle)

---

## 10. Testing & Project Layout

Run the automated JavaScript test suite (45 tests across 20 suites):
```bash
node --test tests/test_web_core.mjs
```

Run the standalone 12-point safe PN532 hardware check over USB serial:
```bash
python3 pn532_device_check.py
```

```text
field532/
├── index.html                   # Alpine.js PWA shell (offline-ready)
├── manifest.webmanifest         # PWA Web App Manifest
├── sw.js                        # Offline Service Worker (100% air-gapped; zero external CDNs)
├── css/studio.css               # Light/dark theme & inspector styles
├── icons/                       # SVG + 192px/512px PNG + ICNS/ICO icons
├── js/
│   ├── vendor/alpine.min.js     # Locally vendored Alpine.js 3.14.8 (100% offline-ready)
│   ├── constants.js             # PN532 opcodes, error codes, chip profiles, URI prefixes
│   ├── logger.js                # Human-readable & raw TX/RX byte logger
│   ├── pn532.js                 # Complete NXP UM0701-02 HSU driver (all 32 opcodes)
│   ├── transports.js            # WebSerial, PythonBridge, and MockPN532 transports
│   ├── ndef.js                  # Pure-JS NDEF & Type 2 TLV codec (all 16 record types)
│   ├── des3.js                  # Pure-JS 2-key 3DES-CBC (Ultralight C 0x1A auth)
│   ├── crypto_extra.js          # Pure-JS AES-128, RFC 4493 AES-CMAC, ECDSA secp128r1
│   ├── mifare_tier4.js          # Baked offline Tier 4 dictionary (2,511+ keys from key_dicts/merged_all.dic)
│   ├── mifare_tools.js          # Sector Trailer C1/C2/C3 builder/decoder, MAD1/2 parser, Block 0 fingerprint, .dic parser
│   ├── desfire.js               # DESFire EV1/2/3 inspector, AES auth, file R/W, NTAG 424 SUN
│   ├── iso7816.js               # ISO 7816-4 SW1/SW2, BER-TLV, EMV PPSE & public records
│   ├── security_cards.js        # Deep read-only FIDO2/CTAP2, OpenPGP, PIV & ePassport inspector
│   ├── ciuhacks.js              # RF Gain Boost, Gen1a/Gen2 Magic UID, Raw ISO 14443-A
│   ├── selftest.js              # 12-point safe PN532 hardware diagnostic & report engine
│   ├── labs.js                  # RF sniffer, OOK radio, radar, dimmer, SRAM, TRNG, benchmarker
│   ├── labs_strange.js          # Apple ECP 1.0/2.0, stego vault, transit decoder, dual-key, beacons
│   ├── labs_radio.js            # Harmonic FM/AM Morse & CRC-8 framed data TX/RX decoder
│   ├── tags.js                  # Multi-protocol tag engine + universal .json/.nfc/.bin/.mfd
│   ├── forensics.js             # Peak read-only multi-layer silicon/timing/applet forensics engine
│   ├── p2p_link.js              # 2-Unit air-gapped NFC-DEP file transfer, encrypted chat & link test
│   ├── emulator.js              # Read-then-emulate Type 4 Tag & FeliCa IDm/PMm engine
│   ├── memdocs.js               # Byte-by-byte & bit-by-bit memory documentation engine
│   ├── ndefdocs.js              # Complete NDEF modal & per-field hover documentation
│   ├── markdown.js              # Lightweight in-app Markdown renderer
│   └── app.js                   # Alpine.js reactive store & UI actions
├── pn532_bridge.py              # Optional local web server & pyserial bridge
├── pn532_device_check.py        # Standalone CLI 12-point safe PN532 hardware check
├── build_singlefile.py          # Bundles web UI into dist/index.html
├── build_binaries.py            # Builds single-file standalone executable via PyInstaller
├── tests/test_web_core.mjs      # Automated unit & integration test suite (45 tests)
└── .github/workflows/           # GitHub Pages & cross-platform macOS/Windows/Linux CI
```

---

## 11. Safety Notes

* **Permanent Write Lock (`Lock0`/`Lock1`/`DLock`/`CC3`):** OTP lock bits can only flip from `0` to `1` and cannot be undone. Field532 requires arming the lock control, reviewing a byte preview, and typing `LOCK` before writing.
* **`CFGLCK` & `AUTHLIM`:** Password setup leaves `CFGLCK = 0` so you can change or remove the password later, and defaults `AUTHLIM = 0` (unlimited attempts) to avoid locking out a tag.
* **Magic Card Block 0 & MIFARE Sector Trailers:** Writing Block 0 to an OTP FUID card or writing invalid access bits to a MIFARE Classic sector trailer can permanently brick the card or sector; Field532 auto-calculates Block 0 BCC and guards sector trailers with explicit warnings.
* **GPIO Pins (`P30–P35`):** PN532 GPIO outputs are 3.3V CMOS logic only (low current, ~10 mA max). Outputs must be explicitly armed before toggling; never drive relays, motors, or 5V loads directly without a transistor/MOSFET driver.
* **RF / Harmonic Experiments:** 13.56 MHz OOK, Harmonic FM/AM, and `RFRegulationTest` features are strictly for ultra-short-range bench and near-field testing.

---

## 12. About

**Field532** was created by **Adam Risi** ([ajrisi@gmail.com](mailto:ajrisi@gmail.com)) for install-free work with **NXP PN532** USB NFC readers. It runs zero-install in Chrome/Edge via Web Serial, or locally via the Python Serial Bridge, and is released under the MIT license.
