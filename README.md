# Field532

**Field532** is a 100% air-gapped, no-install NFC and contactless research workbench for the **NXP PN532** controller. It combines an approachable tag/NDEF interface with full low-level access to all 32 PN532 commands, a **self-documenting byte-and-bit memory explorer**, **Type 4/FeliCa tag emulation and external reader protocol analysis**, deep smartcard/MIFARE/DESFire auditing, **Tag UID GET/POST Webhooks**, **Wireshark `.pcap` and SHA-256 sealed forensic bundles**, a **live wire-byte log**, and **28 RF, PRNG posture, cryptographic keypair, and hardware lab tools**.

It runs directly in Chrome and Edge over USB Web Serial (installable as an offline desktop PWA or opened as a single self-contained HTML file with zero external CDNs), or locally via the standalone desktop executable and Python Serial Bridge for Safari and Firefox.

| Overview | Details |
| --- | --- |
| **Author** | Adam Risi (ajrisi@gmail.com) |
| **Controller** | NXP PN532 (HSU / UART serial mode, default 115,200 8N1 up to **1,288,000 bps Turbo HSU** with auto-negotiation & auto-baud reconnect) |
| **Transports** | Chrome/Edge Web Serial · Local Python Bridge · Built-in Simulator |
| **Tag Families** | NTAG203/210/210u/212/213/213 TT/213F/215/216/216F · **NTAG 223 DNA / NTAG 224 DNA (incl. StatusDetect: `SUN-CMAC`, 224 AES-128 Auth `0x1A`, 48B `secp192r1` `0x3C`, `0xA4` Conductive/Capacitive pF)** · NTAG I2C & I2C Plus (1K/2K) · **NTAG 413 DNA & NTAG 424 DNA / TagTamper** (EV2 Auth `0x71`, `GetTTStatus 0xF7`, Zero-Math `{PICC}`/`{TT}` SUN Provisioner, Key Rotation `0xC4`, Replay Verifier & Tap Simulator) · MIFARE Ultralight / Nano / EV1 (3 Counters) / C (3DES) / **AES (`MF0AES20` 3-Pass AES-128 `0x1A` + `CMAC_PROT` Secure Messaging)** · Infineon my-d move/NFC · STMicro ST25TN512/01K, **ST25TB (`SRI512`/`SRIX4K`) & SR176** · **ASK CTS256B/512B** · **Atmel CryptoRF (`AT88RF04C`)** · **Innovatron ISO 14443-B' (B-Prime)** · **Kovio / Thinfilm NFC Barcodes (128b/256b)** · HID iCLASS / PicoPass (14B + `.picopass`) · MIFARE Classic Mini/1K/2K/4K (MAD1/MAD2, **Magic Gen1a/Gen2/Gen3/Gen4**, **Sega Aime / Banapassport BCD**) · MIFARE Plus (SL0-SL3) · **MIFARE DESFire MF3ICD40 / Light / EV1 / EV2 / EV3** · ISO 14443-4A/4B / EMV / FIDO2 / OpenPGP / PIV (X.509) / ePassport (PACE + BAC) / **OSPT CIPURSE** / **Apple VAS** / **Google Smart Tap** / **Singapore CEPAS 2.0** / **Korea T-money** / HID SEOS / Calypso · FeliCa (212/424k + Services) · Jewel (IRT5001) / Topaz 96 / Topaz 512 · **NFCIP-1 P2P (LLCP 1.1 + SNEP v1.0)** |
| **NDEF Types** | 32 record types (Text, URI, Wi-Fi, vCard, Calendar, Smart Poster, BLE/BT OOB, Matter, Wi-Fi DPP, NDPP, 3D Filament, TOTP, Handover, Sig, Field532 Crypto, AAR, MIME, External, Raw, etc.) |
| **Import / Export** | Lossless v2 JSON · Proxmark3 & Metrodroid JSON (`.json`/`.pm3json`/`.mdjson`) · **Proxmark3 `.trace` RF Wire Captures (with Timeline & Wireshark `.pcap` Export) & `.dfc` DESFire Credentials** · **NFCIP-1 LLCP 1.1 + SNEP v1.0 `.bin` Captures** · SHA-256 Sealed Evidence Bundles · Wireshark `.pcap` (`DLT_USER0`) · Flipper Zero `.nfc` (v1-v4 + Auxiliary Resources) & `.picopass` · MifareClassicTool `.mct` & `.eml` · Raw `.bin` / `.mfd` / `.mfc` / `.ndef` · Multi-Width `.dic`/`.keys`/`.farebotkeys` Dictionaries |
| **Offline Ready** | 100% air-gapped offline across PWA, Single-File HTML, and Standalone Binaries (zero external CDNs; built-in Air-Gap Integrity Audit) |

---

## Contents

1. [Overview & How It Works](#1-overview--how-it-works)
2. [Hardware Setup](#2-hardware-setup)
3. [Quick Start (5 Ways to Run)](#3-quick-start-5-ways-to-run)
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

1. **Web Serial Interface** - Connects directly from Chrome, Edge, Brave, Opera, or Arc to your USB PN532 with automatic USB hot-plug detection (`connect`/`disconnect` events) and **cross-tab hardware handover** (`BroadcastChannel` + `localStorage`, so focusing an active Field532 tab automatically releases the serial port from background tabs). After granting USB permission once, future visits reconnect automatically.
2. **Local Python Bridge** - Runs a local server (`pn532_bridge.py`) with non-blocking `<1 ms` `in_waiting` SSE streaming, atomic flush-on-write, full USB-UART hardware profiling (NULLLAB CH343P, Teyleten CH340E, WCH CH341A/CH9102, CP210x, FTDI FT232, Prolific PL2303), and optional PC/SC **ACS ACR122U** CCID bridging that works in Safari, Firefox, and Chromium.
3. **Simulator Mode** - A built-in virtual PN532 and NTAG215 tag so you can explore every feature with no hardware plugged in.

---

## 2. Hardware Setup

Most USB PN532 modules consist of an NXP PN532 / PN5321 controller paired with a USB-to-UART serial bridge - including the **NULLLAB PN532 USB-C module (`1a86:55d3`, WCH CH343P 6 Mbps)**, the **Teyleten Robot PN532 V2.0 USB-C module (`1a86:7523`, WCH CH340E 12 MHz RC, hardwired HSU)**, **WCH CH343/CH9102**, **CH341A**, **Silicon Labs CP2102/CP2104**, **FTDI FT232R/FT232H/FT231X**, **Prolific PL2303**, or **ACS ACR122U (PN532 over USB CCID)**. Field532 automatically fingerprints USB `VID:PID` hardware profiles on connect, connects immediately at **115,200 bps** (keeping CDC-ACM `DTR` active on CH343P/CH9102 while de-asserting `DTR#`/`RTS#` on CH340/Teyleten so `RSTPD_N` is not glitched during crystal boot), supports opt-in **1,288,000 bps Turbo HSU** (CH343P/FTDI) and **64-byte burst-verified 921,600 / 460,800 bps Turbo HSU** (CH340E) with fail-fast sync recovery, and ships built-in **WebUSB drivers for WCH CH343P/CDC-ACM, WCH CH340E/CH341A, Silicon Labs CP210x, FTDI FT232, Prolific PL2303, and ACS ACR122U (CCID)** for direct USB access across desktop Chrome/Edge, driverless Linux, and Android USB OTG.

1. **Set the PN532 interface switches to HSU (UART) mode:**
   * `SEL0 = 0` (`OFF` / `L`)
   * `SEL1 = 0` (`OFF` / `L`)
2. **Plug the module into USB.**
   * On macOS, CDC-ACM chips like the WCH CH343 appear natively as `/dev/cu.usbmodem*` with no extra drivers.
   * On Linux, it appears as `/dev/ttyACM0` or `/dev/ttyUSB0` (ensure your user is in the `dialout` group).
   * On Windows, it appears as `COMx`.

---

## 3. Quick Start (5 Ways to Run)

### Option A: Hosted HTTPS Web App / Installable PWA (Zero Install)

1. Open the hosted HTTPS URL in **Chrome, Edge, or Brave**.
2. Click **Connect Web Serial** (OS serial port on desktop Chrome/Edge/Brave) or **Connect WebUSB (Direct USB)** (direct USB across desktop, driverless Linux, ACR122U CCID, and Android USB OTG via built-in drivers) in the startup prompt and pick your USB PN532 / ACR122U device.
3. **Auto-Scan** is enabled by default; tap an NFC tag to the reader to inspect it.
4. Click **Install App** in the top bar (or your browser's address-bar install icon) to install Field532 as a standalone offline desktop app.

### Option B: Single-File Offline HTML Bundle (Air-Gapped)

Download `field532-standalone.html` (or build `dist/index.html` via `python3 build_singlefile.py`) and open it directly in **Chrome or Edge** on any air-gapped machine. All JavaScript, CSS, icons, documentation, and offline MIFARE key dictionaries are embedded in one HTML file with zero network requests.

### Option C: Standalone Single-File Binary (No Python Required)

Download (or build) the single-file executable for your OS from `dist/`:

* **macOS:** `./dist/field532-macos-x86_64` (or `arm64`)
* **Windows:** `field532-windows-x86_64.exe`
* **Linux:** `./field532-linux-x86_64`

Double-click or run it from a terminal. It starts a local server on `http://127.0.0.1:8765`, opens your browser, and connects to your PN532 automatically.

### Option D: Local Python Bridge (from source)

```bash
pip install pyserial
python3 pn532_bridge.py
```

Optional flags:

* `--port 8765` - Choose HTTP port (automatically falls back to a free port if 8765 is busy).
* `--no-browser` - Start the server without opening a browser tab.
* `--no-auto-connect` - Let you pick the transport manually on load.

### Option E: Simulator Mode (No Hardware)

Select **Simulator Mode (No Hardware)** in the top bar (or startup modal) and click **Connect**. A virtual NTAG215 tag is ready for reading, writing, cloning, password testing, lock-guard testing, and emulation.

---

## 4. Supported Tags & Protocols

| Tag Family | Detection | Read Memory | Write NDEF / Data | Clone | Security / Auth / Extras | Write Lock | Byte/Bit Docs |
| --- | --- | --- | --- | --- | --- | --- | --- |
| **NTAG203 / 210 / 210u / 212 / 213 / 213 TT / 213F / 215 / 216 / 216F, Infineon my-d & ST25TN** | `GET_VERSION` + UID Mfg + CC | Full (`FAST_READ` + `READ`) | Yes (verified + post-`0xFE` hidden) | NDEF & Full | `PWD`/`PACK`/`AUTH0`/`AUTHLIM`, Mirror/Counter, **NXP ECDSA `secp128r1` (`0x3C`) Verify**, **213 TT Tamper (`0xA4`)** | Guarded OTP | Every byte & bit |
| **NTAG 223 DNA / NTAG 224 DNA (incl. StatusDetect)** | `GET_VERSION` (`0x60`) + CC (`0x12`/`0x1A`) | Full (`60p` 144B / `76p` 208B) + **`READ_TT_STATUS (0xA4)`** | Yes (verified + auto-`MIRROR_EN` clear) + **Zero-Math Type 2 SUN Provisioner** | NDEF & Full | **38B/49B AES-128 `SUN-CMAC` Mirror**, **NTAG 224 3-Pass AES-128 Auth (`0x1A`)** / 223 `PWD_AUTH`, **48B ECDSA `secp192r1` (`0x3C`) Verify**, **Conductive & Capacitive (`pF`) StatusDetect** | Guarded OTP (`2p`/`4p` DLock) | Every byte & bit |
| **NTAG I2C & I2C Plus (`NT3H1101/1201/2111/2211`)** | `GET_VERSION` + CC | Full (1K & 2K) + Sector Select (`0xC2`) | Yes | NDEF & Full | Sector 0/1/3 (64B SRAM) switching + 2K Amiibo detection | Guarded OTP | Every byte & bit |
| **MIFARE Ultralight / Nano / EV1 / C / AES** | `GET_VERSION` + CC | Full (`14p`-`60p`) | Yes (verified + `CMAC_PROT`) | NDEF & Full | Nano **32B `READ_SIG`**; EV1 `PWD` + **3x Counters/Tearing (`0x39`/`0xA5`/`0x3E`)**; UL-C **3DES `0x1A`**; **UL-AES 3-Pass AES-128 (`0x1A <0..2>`) + `CMAC_PROT` Secure Messaging & 48B `secp192r1` `READ_SIG`** | Guarded OTP | Every byte & bit |
| **MIFARE Classic Mini / 1K / 2K / 4K & MIFARE Plus (incl. Magic Gen1a/Gen2/Gen3/Gen4)** | ATQA + SAK + ATS/SL + Magic Probe | 5/16/32/40-sector HALT-safe scan + **Gen1a & Gen4 GTU Dumps** + **Plus SL0-SL3 Audit** | NDEF (**MAD1 Formatter**), Raw Block, Value Blocks, **Sega Aime 20-Digit BCD** | NDEF & **Full Mini/1K/2K/4K Magic Clone** | Key A/B + **Offline Tier 1-4 & `.farebotkeys` Dictionaries + Tier 5 AN10922 KDF**, **Sector Trailer `C1/C2/C3` Builder**, **4B/7B Gen1a/Gen2/Gen3/Gen4 Block 0 Writer** | Guarded Trailer | Block 0 + MAD1/2 + Value + Sega Aime + C1/C2/C3 |
| **MIFARE DESFire (`MF3ICD40` / Light / EV1-3), NTAG 413 DNA & NTAG 424 DNA (incl. TagTamper)** | `GetVersion` (`0x60`) + `.dfc` Import | Apps, Files (`0..4` on Light), FreeMemory, KeySettings (`0x45`), KeyVersion (`0x64`), Value (`0x6C`), File `02h` SDM (`0xF5`), **`GetTTStatus (0xF7)`** | Type 4 `UPDATE BINARY` + **EV2 `WriteData (0x8D)`** + **DESFire `ReadData`/`WriteData`** + **Zero-Math `{PICC}`/`{TT}` SUN Provisioner (`0x5F`)** | NDEF | **EV2 First Auth (`0x71`)**, **AES-128 (`0xAA`) / DES (`0x0A`) / 3DES (`0x1A`)**, **ChangeKey (`0xC4`)**, **`GetCardUID (0x51)`**, **SUN Verifier & Live Tap Simulator** | Guarded Access (`00E0`) | 28B GetVersion, Files, SDM, `0xF7` & CC |
| **ISO 14443-4A / 4B, EMV, Transit & Security Smartcards** | SAK `0x20` / `BrTy 0x03` + AID Sweep | PPSE + **EMV Public Records** + **FIDO2 / OpenPGP / PIV (X.509) / ePassport (PACE/BAC) / OSPT CIPURSE / Apple VAS / Google Smart Tap / Singapore CEPAS 2.0 / Korea T-money / HID SEOS / Calypso** | Type 4A/4B & **OSPT CIPURSE `UPDATE BINARY` (`#12`)** | NDEF | **OSPT CIPURSE 3-Pass AES-128 Mutual Auth (`00 84`/`00 82`)**, ICAO 9303 BAC, CBOR, ASN.1 X.509 | - | Files, Purse, SW1/SW2 & BER-TLV |
| **FeliCa (Type 3, 212 / 424 kbps)** | `InListPassiveTarget` (`0x01`/`0x02`) | NDEF (`0x06`) + **System Codes (`0x0C`) & Custom Services** | Yes (`Update 0x08`) | NDEF | **Full 8-byte IDm + PMm Emulation** | - | AIB & NDEF |
| **Jewel / Topaz (Type 1)** | `InListPassiveTarget` (`0x04`) | NDEF (`RALL 0x00`) | Yes (`WRITE-E 0x53`) | NDEF | - | - | CC & NDEF |
| **ISO 14443-2B / B' / PicoPass & Kovio RF Barcode (`InCommunicateThru`)** | Dedicated CIU Thru Poll (`#15`) | **ST25TB (`512`/`X4K`), SR176 (`32B`), ASK CTS (`256B`/`512B`), PicoPass 14B, CryptoRF (`AT88RF04C`), Innovatron B' (`APGEN`), Kovio (`128b`/`256b`)** | ST25TB NDEF & Block R/W across ST25TB, SR176, ASK CTS, PicoPass, CryptoRF | Full User Blocks | Raw Type-B `10% ASK BPSK` & unframed Type-A Miller bitstream via `0x42` | OTP / Sys | Page & Block Explorer |
| **NFCIP-1 Peer-to-Peer (`ISO 18092` LLCP 1.1 + SNEP v1.0)** | `InJumpForDEP` (`0x56`) / `TgInitAsTarget` (`0x8C`) | Receive SNEP `PUT` Beam (single & multi-fragment `0x80` -> `0x81`) + `.bin` Import | Beam NDEF via SNEP `PUT` at `106 / 212 / 424 kbps` (`#16`) | NDEF Beam | LLCP `46 66 6D` General Bytes, SAP `0x04` (`urn:nfc:sn:snep`), MIU negotiation | - | Every LLCP, SNEP & NDEF bit |
| **ISO 15693 (Type 5 Vicinity)** | Offline `.nfc`/`.json` dump import (live RF not supported on PN532 silicon) | Imported ICODE SLIX / Type 5 NDEF & blocks | - | - | PN532 RF front-end supports ISO 14443-A/B, B', FeliCa, NFCIP-1 DEP, and Jewel/Topaz (live Type 5 RF requires PN5180/ST25R3916) | - | CC & Blocks |

---

## 5. Supported NDEF Record Types

Field532 encodes and decodes **all 32 NDEF record types** (plus Chunked NDEF and optional Record IDs), each with inline modal descriptions and per-field hover documentation:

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
11. **Street Address** (`geo:0,0?q=...`) - Encodes a physical street address so phones open it directly in maps.
12. **Bluetooth Classic OOB Pairing** (`application/vnd.bluetooth.ep.oob`) - 6-byte MAC address (little-endian encoded), Local Name, and optional Class of Device.
13. **Bluetooth Low Energy (BLE) OOB Pairing** (`application/vnd.bluetooth.le.oob`) - Bluetooth SIG AD structures for LE Device Address (Public/Random), LE Role, Complete Local Name, and optional 16-byte Security Manager TK.
14. **Social Profile** (`RTD 'U'`) - Platform picker (GitHub, Instagram, X, LinkedIn, YouTube, TikTok, Bluesky, Facebook, Telegram, Reddit, Discord) + username.
15. **FaceTime** (`facetime://` / `facetime-audio://`) - Video or audio FaceTime call trigger by phone number or Apple ID.
16. **Apple Shortcut** (`shortcuts://run-shortcut`) - Runs a named Apple Shortcut with optional text input.
17. **Crypto Payment URI** (`RTD 'U'`) - Bitcoin (`bitcoin:`), Ethereum (`ethereum:`), Solana (`solana:`), and Litecoin (`litecoin:`) with optional amount and label.
18. **Web Search** (`RTD 'U'`) - Pre-filled search query for Google, DuckDuckGo, Bing, Wikipedia, or YouTube.
19. **TOTP / 2FA Seed** (`otpauth://totp/...`) - RFC 6238 authenticator seed backup (Issuer, Account, Base32 Secret, Digits, Period).
20. **Matter Smart Home Setup** (`MT:...`) - CSA Matter tap-to-commission onboarding payload URI.
21. **Wi-Fi Easy Connect (DPP)** (`DPP:...;;`) - Wi-Fi Alliance Device Provisioning Protocol public-key onboarding URI (Channel, MAC, Info, Bootstrapping Key).
22. **NFC Digital Product Passport (NDPP)** (`text/ndpp`) - Structured JSON sustainability, GTIN, serial, material, and compliance passport metadata.
23. **3D Printer Filament** (`application/json` OpenSpool & `application/opentag3d` OpenTag3D) - Structured NDEF filament spool specifications (brand, material, subtype, RGB color, nozzle/bed/drying temperatures, diameter, weight, length, SKU) with polymer presets, plus automatic Read decoding for `application/vnd.openprinttag` (CBOR) and one-click redirect to **Clone & Tools #4** for non-NDEF raw/MIFARE filament formats.
24. **Windows LaunchApp** (`windows.com:LaunchApp`) - Microsoft Windows app launcher (Platform, Package Family Name / App ID, Arguments).
25. **NFC Forum Connection Handover** (`RTD 'Hs'` / `'Hr'`) - Static Handover Select / Request referencing Alternative Carrier (`ac`) Record IDs and Carrier Power State.
26. **NFC Forum RTD Signature** (`RTD 'Sig'`) - Standard NDEF digital signature record (version, signature algorithm code, hex signature).
27. **Launch App (Android AAR)** (`android.com:pkg`) - With one-click presets for Spotify, Chrome, Maps, and Home Assistant.
28. **Custom MIME / File Attachment** (`TNF 0x02`) - Any MIME type (`application/json`, etc.) as UTF-8, hex bytes, or loaded directly from a local file.
29. **External Type** (`TNF 0x04`) - `domain:type` with UTF-8 or hex payload.
30. **Field532 Crypto Card** (`TNF 0x04`, `field532:crypto`) - Compact binary record for Private Key (optional PBKDF2 + AES-256-GCM password), Public Key, Signed Data, Key-Sealed Data (Private -> Public), or Encrypted Data (Public -> Private) that mixes cleanly with any other NDEF records on the same tag (or can be hidden after `0xFE` as `0xF534`).
31. **Absolute URI** (`TNF 0x03`) - Full RFC 3986 URI in the Type field with optional hex payload.
32. **Raw / Empty** (`TNF 0x00-0x06`) - Full control over TNF, Type string, Record ID, and raw hex payload.

### NDEF Record IDs & Cross-References (`cid:` and Handover `ac`)

Every record modal includes an **Optional NDEF Record ID** field (sets the `IL` flag in the NDEF header). Leave it blank for normal tags, or use it to link records inside the same NDEF message:

* **URI Cross-References (`cid:<id>`, RFC 2392 / NFC Forum NDEF):**
  1. Add the target payload record (for example, a **MIME / File**, **Text**, or **External** record) and set its **Optional NDEF Record ID** to a short identifier such as `img1` or `doc1`.
  2. Add a **URL / URI** record (with prefix `(none / custom scheme)`) or a **Smart Poster** record and set its URI to `cid:img1`.
  3. Readers that support internal NDEF references resolve `cid:img1` directly to the record carrying ID `img1` in the same message.
* **Connection Handover (`Hs` -> `ac` Carrier References):**
  1. Add one or more carrier records (such as **Bluetooth Classic OOB**, **Bluetooth LE OOB**, or **Wi-Fi**) and assign each a short **Optional NDEF Record ID** (for example, `bt0` and `wifi0`).
  2. Add an **NFC Forum Connection Handover** (`Hs`) record **first** in the message (drag it to the top) and set **Carrier Record ID(s)** to `bt0` (or `bt0,wifi0`).

### NFC Field Notes (Practical Protocol Behavior)

* **Multi-Record Ordering on Phones:** Most smartphones (especially iOS) auto-dispatch only the **first** NDEF record (for example, a URL or Smart Poster) and ignore trailing records such as `field532:crypto` or `text/ndpp`. Put your phone-facing URL first and custom/crypto records second, or hide crypto records after `0xFE`.
* **Type 2 `0xFE` TLV Terminator & Post-`0xFE` Magic Headers:** Standard phone readers stop parsing Type 2 tags at the `0xFE` terminator byte. Field532 uses non-colliding magic prefixes in trailing memory: `0xF532` (AES-128 encrypted vault), `0xF533` (unencrypted vault), and `0xF534` (hidden `field532:crypto` card record).
* **High-Cadence (`~20 Hz`) Auto-Scan, `HALT` Recovery & Stacked Cards (`MaxTg=2`):** While the coil is empty, Field532 keeps the 13.56 MHz carrier continuously energized, polls `MaxTg=1` (`MxRtyPassiveActivation=0x01`) for `<50 ms` ISO 14443-A contact response (displaying an instant `Tag Detected - Reading Memory...` UID/protocol banner before full dump completion), and interleaves one secondary modulation (FeliCa 212k/424k, Type B, Jewel/Topaz) every second idle tick. Once a card is held on the coil, periodic `25 ms` cold RF resets wake any `HALT`ed second stacked card so `MaxTg=2` anti-collision discovers co-present targets cleanly.
* **NTAG21x `AUTH0`, `PROT`, and `AUTHLIM`:** `AUTH0` sets the first password-protected page (keep `>= 4` so UID/CC remain readable), `PROT=0` protects writes only while `PROT=1` protects reads and writes, and `AUTHLIM` (`1..7`) permanently locks the tag after that many failed password attempts (`0` = unlimited).
* **MIFARE Classic `Key B` Readability & `MAD1`:** If a Sector Trailer's access bits make `Key B` readable by `Key A` (such as factory transport config), the card rejects `Key B` for authentication. For `MAD1` NDEF formatting, Sector 0 holds the directory (`A0A1A2A3A4A5`) and Sectors 1-15 hold NDEF (`D3F7D3F7D3F7`).
* **NTAG 223 / 224 DNA Type 2 SUN-CMAC, Reversed Key Pages & StatusDetect:** Unlike NTAG21x (`MIRROR_BYTE` in `CFG0` bits `5:4`), NTAG 223/224 DNA places `MIRROR_EN` in `CFG_B0` bit `7` and `MIRROR_BYTE` in bits `4:3`, injecting `<14-hex UID>x<6-hex Counter>[x<10-char TT>]x<16-hex SUN-CMAC>` (`38B` or `49B`) signed directly under `SUNCMAC_KEY` over `UID (7B) || Counter_MSB (3B) [|| TTS,TT3,TT2,TT1,TT0 (5B)]` (odd-byte CMAC truncation, no `SV2`). Both `SUNCMAC_KEY` and NTAG 224 `AES_KEY` are written **byte-reversed** across 4 pages (`K15..K00`), and NTAG 224's 3-pass AES-128 mutual auth (`0x1A 0x00` + `0xAF`) uses an all-zero `IV` on every pass. Writing static NDEF automatically clears `MIRROR_EN`.
* **NTAG 424 DNA SUN Offsets, Endianness & Static Overwrites:** NTAG 424 DNA File `02h` (`E104`) begins with a 2-byte big-endian `NLEN` (`+0..+1`), a 4-byte NDEF Short-Record header (`+2..+5`), and a 1-byte URI prefix code (`+6`, e.g. `0x04` = `https://`), shifting all SDM ASCII offsets relative to the visible URL string. Inside cryptographic `PICCData` and `SV2` (`3CC300010080 || UID || SDMReadCtr`), the 24-bit tap counter is **LSB-first**, whereas plain ASCII counter mirroring (`SDMMetaRead = 0xE`) transmits **MSB-first** hex. Writing static NDEF from the **Write** tab automatically disables active SDM mirroring so leftover offsets never overwrite static payloads.
* **MIFARE Ultralight AES (`MF0AES20`) Reversed Keys & `CMAC_PROT`:** Ultralight AES supports three 16-byte AES-128 key slots (`0x00 DataProtKey` at Pages `48..51`, `0x01 UIDRetrKey` at Pages `52..55`, `0x02 OriginalityKey`), stored least-significant-byte first (`K15..K00`). When `CMAC_PROT` (`CFG1` byte 0 bit 5) is set, every post-auth command appends an 8-byte odd-indexed AES-CMAC (`Cmd || Addr || Data`) under `SesAuthMACKey` and verifies the tag's 8-byte response CMAC.
* **Raw `InCommunicateThru` (`0x42`) CIU Framing & Restore:** Non-ISO-DEP Layer-2/3 targets (ST25TB, SR176, ASK CTS, PicoPass 14B, CryptoRF, Innovatron B', and anticollision-less Kovio RF barcodes) bypass `InListPassiveTarget` (`0x4A`). Field532 programs `CIU_TxMode (0x6302)`, `CIU_RxMode (0x6303)`, `CIU_TxAuto (0x6305)` / `CIU_TxASK (0x6315)` (`Force100ASK` cleared for 10% ASK Type-B vs set for 100% ASK Type-A), and `CIU_BitFraming (0x633D)` (`TxLastBits=7` for short frames like `REQA`/`WUPA`/Gen1a `0x40`) directly, restoring all modified CIU registers in a `finally` block so subsequent Type-A Auto-Scan polls never stall.
* **NFCIP-1 LLCP 1.1, SNEP v1.0 & Android Beam File-Sharing Architecture:** Peer-to-peer NDEF exchange over ISO 18092 (`InJumpForDEP 0x56` / `TgInitAsTarget 0x8C`) advertises LLCP magic `46 66 6D` in `ATR_REQ`/`ATR_RES` General Bytes, connects via SAP `0x04` or SDP SAP `0x01` (`SN="urn:nfc:sn:snep"`), handles connection-oriented `I-PDU` + connectionless `UI-PDU` + `PAX` frames, and supports both `SNEP v1.0 PUT (0x02)` (with `MIU` fragmentation via `Continue 0x80` -> `Success 0x81`) and `SNEP GET (0x01)`. This exchanges NDEF records (URLs, Text, vCards, Wi-Fi, AAR, and small `MIME / File` NDEF payloads) bidirectionally with **Android 4.0-9.0 Beam** devices, `nfcpy`/`libnfc`, or a second PN532. Note that Google removed Android Beam in **Android 10+**, and legacy Android photo/APK shares connected to `urn:nfc:sn:handover` to transfer files out-of-band over Bluetooth Classic OBEX (`OPP`) rather than SNEP; use **Emulate -> Type 4 NDEF Tag** to tap payloads into modern Android 10+ / iOS phones, or **Lab #23** for direct PN532-to-PN532 encrypted file and multi-file bundle transfers.

---

## 6. Using the Interface

### Read Tab

* **Auto-Scan, 224/UL-AES Auth, Decryption Keys, Multi-Tag (`MaxTg=2`), Clear & Universal Import:** Tap any tag to read it automatically (with automatic `InCommunicateThru` fallback for Type-B ST25TB/SR176/CTS/CryptoRF/PicoPass, Innovatron B', and Kovio barcodes on **Tap & Read Tag**), toggle **224/UL AES** for authenticated NTAG 224 DNA & Ultralight AES (`CMAC_PROT`) reads, click **Import Tag** (`.json`, `.pm3json`, `.mdjson`, `.nfc`, `.picopass`, `.dfc`, `.trace`, `.mct`, `.eml`, `.bin`, `.mfd`, `.dmp`, `.ndef`), toggle **Keys** to manage browser-persisted decryption keys, or click **Multi-Tag (2)** to inspect two simultaneous ISO 14443-A targets.
* **3D Printer Filament Spool, Gaming / Arcade, Multi-Tag `.bin` Bundle Browser & Decryption Key Vault:** Automatically unlocks and decodes **Bambu Lab RFID** (HKDF-SHA256 UID sector keys + RSA-2048 signature check), **OpenSpool** (`application/json`), **OpenTag3D** (`application/opentag3d`), **OpenPrintTag** (`application/vnd.openprinttag`), **Anycubic ACE Pro**, and **Creality CFS**, plus air-gapped gaming/arcade tag classification (**Nintendo Amiibo** NTAG215 & **Kirby Air Riders** NTAG I2C Plus 2K `NT3H2211` with SRAM Machine IDs, **Pokemon Rumble U** NTAG203 & Topaz 512, **Sega Aime / Bandai Namco Banapassport** Classic 1K `"WCCFv2"` Key A + 20-digit BCD Access Code, **Skylanders**, **Disney Infinity**, and **LEGO Dimensions**). Importing concatenated multi-tag `.bin` archives opens the lazy-decoded **Multi-Tag Bundle Browser** (instant filter by series, character hex ID, vehicle/machine, or UID + single-slot **Export Slot `.bin`**), and loading user-supplied retail keys into the browser-persisted **Decryption Key Vault** unlocks automatic HMAC verification and a live **View Decrypted Pages / Viewing Decrypted Plaintext** toggle in the Memory Explorer.
* **NXP Originality, StatusDetect / TagTamper & Deep Smartcard Inspectors:** Verifies `32B secp128r1` (NTAG21x / Ultralight Nano / EV1) and `48B secp192r1` (NTAG 223/224 DNA & Ultralight AES) `READ_SIG (0x3C)` signatures live; inspects **NTAG 223/224 DNA StatusDetect (`0xA4`)** & **NTAG 424 DNA TagTamper (`0xF7`)** sensors and live inline SUN cryptograms; inspects **DESFire (`MF3ICD40` / Light / EV1-3 & `.dfc`)** files and key posture; audits **MIFARE Plus (`SL0`-`SL3`)**; reads EMV PPSE/public records; and inspects **FIDO2/CTAP2**, **OpenPGP**, **NIST PIV (X.509)**, **ICAO 9303 ePassports**, **OSPT CIPURSE Rev2**, **Apple Wallet VAS (`OSE.VAS.01`)**, **Google Smart Tap 2.1**, **Singapore CEPAS 2.0** (SGD balance, CAN & tx log), **Korea T-money (`KS X 6924`)** (KRW balance), **HID iCLASS SEOS**, and **Calypso**.
* **RF Packet Trace Timeline (`.trace` -> Wireshark `.pcap`):** Importing a Proxmark3 `.trace` capture renders a cycle-accurate (`13.56 MHz`) filterable `Reader -> Tag` / `Tag -> Reader` packet timeline decoding ISO 14443-A/B framing, Apple ECP, UL-AES, MIFARE Plus SL3, DESFire, Seos, and ISO 7816-4 APDUs, linked directly to the bit-level Memory Explorer and 1-click **Export Wireshark `.pcap`**.
* **MIFARE Classic 1K / 4K Deep Inspector:** Automatic HALT-safe sector key scanning across all 16/40 sectors, Block 0 BCC and silicon/manufacturer fingerprinting, MAD1/MAD2 directory and CRC-8 verification, full `C1/C2/C3` sector trailer access-bit decoding, Value Block detection, visual sector access map, one-click **Try Public Keys (33)** quick audit, and direct handoff to Lab #1 for deep dictionary scanning.
* **Expandable NDEF Record Cards:** Click any decoded record card to expand its full structured fields (including decoded **OpenSpool**, **OpenTag3D**, and **OpenPrintTag** filament properties), clickable un-truncated URLs, raw vCard/Calendar text, TNF/Type metadata, and raw payload hex - all with one-click **Copy** buttons.
* **Memory Explorer (Type 1-5, Type-B / B' / PicoPass / Kovio, DESFire, LLCP/SNEP & RF Traces):** Hover over any page, MIFARE Classic block, ST25TB/SR176/CTS/PicoPass/CryptoRF/Kovio block, DESFire silicon descriptor/file, Type 4 elementary file (`E103` CC, `E104` File `02h` NDEF + live **NTAG 424 DNA SDM/TagTamper mirror spans**, `0xF5`/`0xF7` registers, CEPAS/T-money/CIPURSE files), FeliCa block, **NFCIP-1 LLCP I-PDU + SNEP v1.0 frame**, **`.trace` RF packet**, or **individual hex byte** to inspect its specification meaning and live 8-bit bitfield breakdown (click to **pin**).
* **Safe Inline Page & Block Edit:** Edit user-memory pages and writable **ST25TB, SR176, ASK CTS, PicoPass, and CryptoRF** blocks directly in the Memory Explorer (including Ultralight AES `CMAC_PROT` authenticated page writes); UID, OTP, lock, counter, CC, and config regions are guarded against accidental overwrites.
* **Universal Lossless Save & Load (v2) & Case Fleet:** Export and import **100% lossless Field532 v2 `.json`** (preserving raw binary images/remainders, partial `??` masks, Type 4 CC/Proprietary files, >96B DESFire files/records, smartcard FCI/CBOR/DER, multi-card FareBot `multi_card_fleet` exports, Proxmark3 `mfu`/`iclass`/`mfdes` `proxmark3_card` metadata, and dual ISO 7816 + CEPAS Metrodroid trees), **Proxmark3 & Metrodroid `.json`/`.pm3json`/`.mdjson`**, **Flipper Zero `.nfc` (v1-v4) & `.picopass`**, **Proxmark3 `.trace` & `.dfc`**, **MifareClassicTool `.mct`/`.eml`**, and **raw binary `.bin` / `.mfd` / `.ndef`** dumps, or add any scanned card directly to the **Lab #4 Case Fleet**.
* **Hidden Post-`0xFE` Detection & Writing:** Automatically detects non-zero trailing bytes and Field532 post-`0xFE` vaults (`0xF533` unencrypted or `0xF532` AES-128 encrypted) stored after the NDEF `0xFE` terminator on Read, `.bin`, and `.nfc` import, with automatic Read-tab display (or inline decryption when password-protected) and optional post-`0xFE` writing right on the Write tab.

### Write Tab

* Click any of the **32 record types** to add it via a documented form with modal summaries and per-field hover tooltips (including **3D Printer Filament** for NDEF spool formats, with a direct link to **Clone & Tools #4** for raw/MIFARE spool formats).
* **Drag-and-drop** (or use `↑`/`↓`) to reorder records, with a live byte-capacity bar across NTAG213 / 223 DNA / UL-AES (`144B`), NTAG 413 DNA / ST25TN01K (`160B`), NTAG 224 DNA (`208B`), NTAG 424 DNA (`256B`), ST25TB04K / SRIX4K (`484B`), NTAG215 (`504B`), NTAG216 (`888B`), and Ultralight (`48B`).
* **Optional Hidden Trailing Data (Post-`0xFE`):** Embed a password-optional post-`0xFE` vault (`0xF533` unencrypted or `0xF532` AES-128-CBC + CMAC encrypted) or raw hidden bytes strictly after the `0xFE` NDEF terminator on Type 2 tags while keeping visible NDEF records intact.
* **Optional Factory Lock Control TLV (`0x01`):** Prepend the chip-matched 5-byte NXP factory Lock Control TLV (`0x01 0x03 ...`) at Page 4 before the `0x03` NDEF TLV (off by default; automatically detected on Read, decoded bit-by-bit in Memory Explorer, and preserved on **Edit in Write** / **Clone**) for embedded readers that hardcode factory `+5B` NDEF byte offsets.
* **Write to Tag (Type 1-4, MIFARE Classic, ST25TB, Ultralight AES & NTAG 224/424 DNA):** Writes and verifies Type 1-4, MIFARE Classic MAD1, and Type-B **ST25TB** tags, supporting **NTAG 224 DNA (208B)** & **MIFARE Ultralight AES (144B `CMAC_PROT`)** 3-pass AES-128 mutual auth (`0x1A 0x00`) and **NTAG 424 DNA** App Key #0 (`AuthenticateEV2First 0x71` + `WriteData 0x8D`), automatically clearing stale Type 2 `MIRROR_EN` or Type 4 SDM mirror offsets on static NDEF writes, and detecting `{UID}x{CTR}x{CMAC}` / `{PICC}` / `{TT}` templates with one-click jumps to **Clone & Tools #6** or **#13**.
* **Batch Write:** Toggle Batch Write to program stacks of tags back-to-back automatically.
* **Saved Profiles:** Store reusable layouts in your browser library, or export/import JSON and raw `.ndef` files.

### Clone & Tools Tab

Organized as **17 full-width collapsible cards** (**#1 Clone / Duplicate** and **#2 Erase / Format** open by default, with **Expand All / Collapse All** controls):

* **#1 Clone / Duplicate:** Clone the last read tag in **NDEF Mode** (works across different tag sizes) or **Full User Memory Mode** (page-for-page for matching chips, including automatic **Amiibo UID Re-Keying** to the target NTAG215's 7-byte UID + derived `PWD`/`PACK` when retail Amiibo keys are loaded in **Decryption Keys**), plus **Batch Clone**.
* **#2 Erase / Format:** Clears user memory and writes a clean NDEF Capability Container + empty NDEF TLV.
* **#3 Permanent Write Lock & Destructive Action Guards:** Burns hardware OTP static/dynamic lock bits only after double-arming, reviewing exact lock-byte previews, and typing `LOCK`. Every potentially destructive operation across Field532 displays inline safety warnings and explicit confirmation prompts before writing.
* **#4 3D Printer Filament Spool Writer:** Encode, write directly over PN532, or download ready-to-flash `.bin`/`.ndef` images for **Bambu Lab RFID** (MIFARE Classic 1K Blocks 1-16 with HKDF-SHA256 UID-derived sector keys), **Anycubic ACE Pro** (raw Type 2 Pages 4-31), **Creality CFS** (MIFARE Classic 1K Sector 1 Blocks 4-6), **OpenSpool** (NDEF JSON), and **OpenTag3D** (NDEF binary) with quick polymer presets.
* **#5-#6 NTAG21x Password Protection, Type 2 ASCII Mirroring & NTAG 223/224 DNA SUN Provisioner:** Set, test, or remove `PWD`/`PACK`/`AUTH0`/`AUTHLIM` (#5), and in #6 toggle between **NTAG21x plain UID/Counter mirroring** and the **Zero-Math NTAG 223/224 DNA (and StatusDetect) SUN-CMAC Provisioner** (`{UID}x{CTR}[x{TT}]x{CMAC}` auto-`MIRROR_PAGE`/`MIRROR_BYTE` calculator, reversed-byte `SUNCMAC_KEY` & NTAG 224 `AES_KEY` writer with mandatory JSON backup receipt, `0x1A` mutual auth tester, test URL generator, StatusDetect + monotonic replay verifier, and live per-tap SUN simulator).
* **#7-#8 Ultralight EV1, NTAG I2C Plus, Ultralight C (3DES) & Ultralight AES (`0x1A`):** Read/increment EV1 3x 24-bit counters & tearing flags (`0x39`/`0xA5`/`0x3E`) and switch NTAG I2C Plus sectors (`0xC2`) (#7); in #8 authenticate and provision either **MIFARE Ultralight C** (2-key 3DES-CBC at Pages `44-47`) or **MIFARE Ultralight AES** (3-pass AES-128 `DataProtKey` reversed `K15..K00` at Pages `48-51` with pre-commit mutual-auth verification, `AUTH0`, `PROT`, and `CMAC_PROT` secure messaging).
* **#9-#11 MIFARE Classic Keys & Sega Aime (#9), Gen1a-Gen4 Magic Card Workbench (#10) & Sector Trailer Builder (#11):** Pin custom 6-byte keys, import `.dic`/`.keys`/`.farebotkeys`/Flipper key lists, format MAD1 NDEF, modify Value Blocks, and provision **Sega Aime / Bandai Namco Banapassport** 20-digit BCD Access Codes (`Sector 0 Block 2` + `"WCCFv2"` Key A `574343467632`) (#9); run non-destructive **Auto-Detect Magic Gen** across **Gen4 GTU** (`CF <pwd4> 33`), **Gen3 APDU** (`90 FB CC CC` / `90 F0 CC CC 10`), **Gen1a** (`7-bit 0x40 + 0x43`), and **Gen2 CUID**, dump Gen1a/Gen4 without sector keys, configure Gen4 4B/7B UID & Shadow Mode, write Block 0 with auto-BCC, clone full Mini/1K/2K/4K dumps, or write raw blocks (#10); and compute valid `C1/C2/C3` sector trailers visually (#11).
* **#12-#14 DESFire & OSPT CIPURSE Workbench (#12), NTAG 424 DNA / TagTamper Provisioner (#13) & ICAO 9303 BAC (#14):** Authenticate DESFire (`MF3ICD40` / Light / EV1-3) via EV2 (`0x71`), AES-128 (`0xAA`), 2K3DES (`0x1A`), or Legacy DES (`0x0A`) for file/value R/W (`0xBD`/`0x3D`/`0x6C`), or run **OSPT CIPURSE Rev2** 3-pass AES-128 mutual auth (`00 84` + `00 82`) and `READ BINARY`/`UPDATE BINARY` (#12); provision NTAG 424 DNA & **TagTamper** tags with Zero-Math `{PICC}`/`{UID}`/`{CTR}`/`{TT}`/`{CMAC}` templates, `GetTTStatus (0xF7)` sensing, `ChangeKey 0xC4` rotation with JSON backup receipt, `GetCardUID 0x51` real UID recovery, monotonic replay verification, and live Type 4 SUN tap simulation (#13); and derive/test offline **ICAO 9303 ePassport MRZ BAC** keys (#14).
* **#15 Raw Type-B / B-Prime / PicoPass & Kovio Barcode Transceiver (`InCommunicateThru`):** Auto-probe, read, write, verify, and clone **STMicro ST25TB (`SRI512`/`SRIX4K`)**, **STMicro SR176 (`16 x 2B`)**, **ASK CTS256B/CTS512B C-Ticket**, **HID iCLASS / PicoPass 14B** (with optional 8B `Kd` & 4B `UPDATE` MAC), **Atmel CryptoRF (`AT88RF04C`)**, **Innovatron ISO 14443-B' (`APGEN`)**, and **Kovio / Thinfilm 128b/256b NFC Barcodes** over direct PN532 CIU register framing (`0x6302`/`0x6303`).
* **#16 NFCIP-1 Peer-to-Peer LLCP / SNEP NDEF Beam & Receiver:** Push or receive NDEF messages over **ISO/IEC 18092 NFC-DEP** (`InJumpForDEP 0x56` / `TgInitAsTarget 0x8C` at `106 / 212 / 424 kbps`, Active or Passive DEP) using **NFC Forum LLCP 1.1** (`46 66 6D`, SAP `0x04` or SDP `urn:nfc:sn:snep` on SAP `0x01`, `I-PDU`/`UI-PDU`/`PAX`) and **SNEP v1.0** `PUT` (`0x02` -> `Continue 0x80` -> `Success 0x81`) & `GET` (`0x01`). Compatible with legacy **Android 4.0-9.0 Beam** NDEF pushes, `nfcpy`/`libnfc`, and second PN532 units, with offline `.bin` LLCP+SNEP frame generation and bit-level **Memory Explorer** inspection.
* **#17 Magic Card Detector & Soft-Bricked Tag Unbricker (`Bad-BCC` / `Bad-SAK` / `CUID` / `Gen1a-Gen4` / `Type 2`):** Non-destructively distinguishes unlocked **Gen2 CUID** cards from locked FUID/standard MIFARE Classic cards (via a safe same-bytes Block 0 write probe with automatic Key A -> Key B fallback), and rescues tags soft-bricked by corrupted **Block 0 BCC** checksums or **SAK `0x20`/`0x28` without ATS** using an automatic waterfall across Gen1a (`0x40`/`0x43`), `SetParameters` RATS-bypass, raw BCC-ignoring anticollision (`0x93 0x20`), and parity-disabled (`CIU_ManualRCV 0x630D`) **9-bit software Crypto1** Block 0 rewrites.

### Emulate Tab (Tag Emulation & External Reader Protocol Analyzer)

* **Type 4 & FeliCa Type 3 Tag Emulation:** Click **Emulate** from the Read tab (or Write tab) to emulate your tag's NDEF payload as a **phone-scannable NFC Forum Type 4 Tag** (`TgInitAsTarget` + ISO 14443-4 APDU responder), or switch to **FeliCa Target Mode** to emulate any custom 8-byte IDm + 8-byte PMm and serve full **NFC Forum Type 3 NDEF blocks** (`Request System Code 0x0C`, `Request Service 0x02`, `Check 0x06`, and writable `Update 0x08` via `TgGetInitiatorCommand` / `TgResponseToInitiator`). Tap an iPhone or Android phone to open the emulated record natively while counting taps and logging every frame.
* **Stateful Virtual Security Key (FIDO2 / U2F P-256):** Presents the PN532 as an ISO 14443-4 **FIDO / U2F_V2** security key (AID `A0000006472F0001`) backed by live browser **WebCrypto ECDSA P-256** keypairs (`SELECT`, `U2F_VERSION 0x03`, `U2F_REGISTER 0x01`, `U2F_AUTHENTICATE 0x02` with monotonic counters and an offline self-test).
* **External Reader Protocol Analyzer & Programmable APDU Responder:** Present the PN532 to external access readers, kiosks, terminals, or smartphones to capture and classify every `SELECT AID` (25+ known AIDs), DESFire command, or APDU they transmit, detect UID-only fallback downgrades (`audit_reject` / `audit_permissive`), or reply with scripted `PREFIX -> REPLY` APDU responder rules (`scripted`).

### Terminal Tab (Manual Console, Sequencer & Boundary QA)

* Send any PN532 command manually using the **Preset Dropdown** or raw hex input across four modes: **PN532 Command Mode** (auto-framing + checksum verification), **ISO 7816-4 APDU Mode** (`SW1/SW2` + BER-TLV inspection), **Raw ISO 14443-A (CIU) Mode** (`TxCRC`/`RxCRC`/`TxLastBits` control), and **Raw Serial Mode**.
* **Multi-Step Protocol Sequencer:** Run deterministic, repeatable APDU and PN532 test scripts (`SELECT`, `APDU`, `PN532`, `SLEEP`, `ASSERT SW==/!=`, `ASSERT RX LEN>=/CONTAINS`) with `$UID`, `$LAST_RX`, and `$SW` variables and pass/fail JSON reports.
* **NDEF / TLV Spec-Boundary QA:** Generate and inspect 7 boundary test vectors (truncated TLV, zero-length NDEF, multi-chunk records, malformed TNF, max-length payloads) for defensive reader and parser testing.

### Activity & Byte Log Tab

* Real-time chronological log of every interaction in plain English, paired with exact `TX →` and `RX ←` hex bytes, byte counts, and round-trip latency (`ms`). Filter by category, search by text or hex, toggle raw byte visibility, export to **Wireshark `.pcap` (`DLT_USER0=147`)**, export JSON, or clear.

### Hardware Tab

* **Full 12-Point Safe PN532 Device Health Check & Report:** One-click non-destructive diagnostic suite testing HSU serial framing, Firmware, Comm Line echo, ROM, RAM, General Status, CIU register read/write/restore (`0x6316`), GPIO read-only, RF carrier toggle, Antenna self-test, `InAutoPoll`, and Target Emulation readiness, with `.txt` and `.json` report export (also runnable from CLI via `python3 pn532_device_check.py`).
* **Air-Gap Readiness & Runtime Integrity Audit + Session Zeroize:** Verify zero external network requests, inspect bundled offline dictionary/module status, and wipe all in-memory keys, dumps, logs, and case state in one click.
* Run individual PN532 `Diagnose` self-tests, `InAutoPoll`, `GetGeneralStatus`, toggle the RF carrier field, configure `MaxRetries` / `SetParameters` / `SAMConfiguration` / `RFConfiguration` analog profiles, test `PowerDown`, `RFRegulationTest`, P2P `InJumpForDEP`, read/write 16-bit CIU/SFR registers, decode live `SW1` (`I0/I1`) DIP-switch mode states, and read/toggle GPIO pins across Port 3 (`P30-P35`) and Port 7 (`P71`/`P72`, routed to `J1-4 MISO` / `J1-3 SCK` on NULLLAB PCBs).
* **PN532 CIU Tuning & 1.288 Mbps Turbo HSU Auto-Negotiation:** Boost RF Receiver Gain (`CIU_RFCfg 0x6316`, 18 dB to 48 dB) for weak micro-tags or implants, and click **Auto-Turbo** (`SetSerialBaudRate 0x10`) to step from **1,288,000 bps** (`0x08`, 11.2x on WCH CH343P / NULLLAB and FTDI bridges) or **921,600 bps** downward with 3-burst 16-byte `Diagnose (0x00)` loopback verification and automatic high-baud session recovery across browser reloads.

### Hooks Tab

Map NFC Tag UIDs (or `*` wildcard for any tag) to HTTP `POST` or `GET` webhooks:

* **Master Enable / Disable & Per-Hook ON/OFF:** One **Enable Hooks / Disable Hooks** switch arms or disarms the live listener (`IDLE` / `ACTIVE · LISTENING` / `TRIGGERED`), while each row has an individual **ON / OFF** state toggle and **Test** trigger.
* **Complete Tag JSON Payloads:** For `POST`, the complete scanned tag JSON is sent as the `application/json` request body. For `GET`, `{tag_data}` in the URL is replaced with URL-encoded complete tag JSON (and `{uid}` with the compact UID).
* **Quick Add, Sort & Persistence:** Click **Tap Tag** (6s timeout) to fill the UID of a tag in hand, sort ascending/descending by Webhook URL, UID, Method, or Label, auto-persist in `localStorage`, and export/import `.json` hook configs.

### Labs Tab (RF, Forensics & 2-Unit Experiments)

All 28 Lab tools are full-width collapsible cards (collapsed by default with `+`/`-` toggles and **Expand All / Collapse All** controls):

| # | Tool | How It Works | Why / Use Case |
| --- | --- | --- | --- |
| **1** | **MIFARE Classic Key Dictionary Scanner (Offline / Air-Gapped)** | Cancellable, HALT-safe sector key scanner with bundled Tier 1-3 public defaults (33 keys), Tier 4 merged offline dictionary (`key_dicts/merged_all.dic`), multi-width `.dic`/`.keys`/`.farebotkeys`/`.nfc` upload/paste, live progress/ETA, Read handoff, and offline multi-chip defaults reference. | Audit locked MIFARE Classic sectors in air-gapped security research facilities without slowing down normal Tap & Read Tag. |
| **2** | **Offline Key Diversification Workbench (NXP AN10922 & HMAC-SHA256)** | Derives UID-diversified 16-byte AES keys and 6-byte MIFARE Classic keys 100% offline using official NXP AN10922 AES-128 CMAC (`0x01 \|\| UID \|\| AID \|\| SystemID`) or HMAC-SHA256 (`UID \|\| Sector`). | Compute and test per-card diversified keys for DESFire, NTAG 424 DNA, MIFARE Plus, and Classic completely offline. |
| **3** | **Peak Contactless Forensics Scanner (Read-Only)** | Read-only 3-sample timing/jitter, rotating UID, ISO 7816-6 vendor, ECDSA `0x3C`, hidden data, Gen1a/BCC, DESFire, EMV, FIDO2/OpenPGP/PIV/ePassport/HomeKey/Calypso sweep + `.txt`/`.json` report. | Distinguish genuine NXP silicon from clones or active phone HCE wallets and audit installed card applets. |
| **4** | **Forensic Case Workspace, Badge Fleet Auditor & SHA-256 Sealed Evidence Bundles** | Collects scanned cards into a Case Fleet for comparative auditing (duplicate UIDs, shared static keys, mixed silicon, factory-default exposure), seals case metadata + dumps + logs + reader analyzer captures with SHA-256 digests, verifies bundles offline, exports Wireshark `.pcap`, and zeroizes sessions. | Produce tamper-evident, reproducible forensic evidence packages and audit badge fleets in air-gapped labs. |
| **5** | **Relay-Attack & Emulation Statistical Timing Profiler** | Runs multi-sample (5-100) timed RF operations and computes min/p50/p95/max RTT, jitter, rotating UID status, and an RTT histogram. | Distinguish native contactless silicon from mobile HCE wallets or networked NFC relay proxies (+35 ms latency floor). |
| **6** | **Post-`0xFE` Hidden Storage Vault (Optional AES-128)** | Writes plaintext (`0xF533`) or optional AES-128-CBC + CMAC encrypted (`0xF532`) payloads into Type 2 trailing pages strictly after the `0xFE` NDEF terminator. | Store optional plaintext or encrypted notes after a normal NDEF record (standard phone readers stop at `0xFE`). |
| **7** | **Certified Smartcard Hardware TRNG Entropy Harvester** | Requests fresh `RndB` challenges from DESFire (`0xAA`) or Ultralight C (`0x1A`) with no key required and scores Shannon entropy. | Harvest certified hardware random bytes (Hex/Base64) from any spare smartcard on your desk. |
| **8** | **Passive 13.56 MHz RF Field Sniffer** | Turns TX OFF (`0x32`) and samples `GetGeneralStatus` + `CIU_Status1 (0x6307)` at ~20 Hz with optional Web Audio clicks. | Spot active 13.56 MHz door readers, phones, or unauthorized emitters hands-free. |
| **9** | **Unattended RF Perimeter Anomaly Logger** | Monitors external 13.56 MHz carriers (TX OFF) and optional unexpected card appearances continuously, exporting UTC-timestamped CSV and JSON Lines (`.jsonl`) logs. | Run unattended 13.56 MHz perimeter monitoring in air-gapped rooms and test benches. |
| **10** | **Inductive Proximity Radar** | Sweeps `Diagnose 0x07` across 16 upper/lower antenna impedance thresholds against an empty-pad baseline. | Detect nearby metal, foil, hands, or phones inductively with no NFC tag required. |
| **11** | **RF Coupling Benchmarker & Wallet Shielding Tester** | Sweeps `CIU_RFCfg` (`33-48 dB`) for poll success/latency and tests `MaxTg=2` + `InAutoPoll` at `48 dB`. | Tune DIY antennas/implants and test whether RFID-blocking wallets actually shield or clash stacked cards. |
| **12** | **2D TX-Power vs RX-Gain RF Margin Shmoo Plotter** | Sweeps 8 TX conductance levels (`CIU_CWGsP 0x6318`) against 6 RX receiver gain levels (`CIU_RFCfg 0x6316`) in a 48-cell 2D heatmap with automatic CIU register restore. | Quantify tag RF operating margins, antenna coupling quality, and Faraday shielding attenuation in dB. |
| **13** | **Apple ECP 1.0 & 2.0 Tooling (Wallet / Express Wakeup)** | Builds, decodes, and sends raw `0x6A` Apple Enhanced Contactless Polling frames + continuous `ECP + Poll` wakeup loop. | Test Apple Wallet Express Transit, HomeKey, CarKey, Student ID, GymKit, or VAS wakeup behavior. |
| **14** | **FeliCa Transit Decoder (Suica / PASMO / ICOCA)** | Reads public unencrypted Service `0x090F` blocks (`Check 0x06`) and decodes date, type, and little-endian Yen balance. | Inspect remaining balance and recent ride/purchase history on Suica, PASMO, and ICOCA cards. |
| **15** | **NTAG 213 TT & NTAG 22x StatusDetect Tamper Sensor (`0xA4`)** | Sends NXP `READ_TT_STATUS (0xA4 0x00)` to read NTAG 213 TT loop continuity (`0x00`/`0x01`) and 5-byte NTAG 223/224 DNA StatusDetect conductive (RTT) & capacitive (CTT in `pF`) stored/live states. | Verify factory-sealed vs opened or resealed conductive and capacitive tamper-evident NFC tags. |
| **16** | **Through-Glass NTAG I2C Plus 64B SRAM Bridge** | Reads/writes the 64-byte volatile SRAM pass-through buffer (`Pages 0xF0-0xFF`) on `NT3H2111/2211`. | Battery-free, waterproof, galvanically isolated wireless serial tunnel across glass or enclosures. |
| **17** | **Dynamic Rotating NDEF Emulator (Next-Per-Tap)** | Hooks `CardEmulator.onTapComplete` to advance through a multi-line URL/text queue (`{{COUNT}}`, `{{TIME}}`) on every tap. | Serve a fresh URL, text token, or incremented counter every time a reader taps the coil. |
| **18** | **Badge & Tag Presence Watchdog** | Continuously polls for a target UID (or any tag) entering/leaving the pad with chimes, clipboard copy, HTTP POST webhooks, and Lab #21 GPIO triggers. | Monitor badge placement or trigger desktop/GPIO automation from an NFC tag or ring. |
| **19** | **Dual-Card Simultaneous Verification (`MaxTg=2`)** | Polls `InListPassiveTarget (MaxTg=2)` to require two specific tags stacked on the coil simultaneously, with one-shot check or continuous **Arm / Disarm Webhook** watch (`IDLE` / `ARMED · RUNNING` / `TRIGGERED`). | Two-factor / two-person physical verification to fire webhooks, chimes, or armed GPIO rules. |
| **20** | **Asymmetric Keypair, Signing & Encrypted Card Lab (`field532:crypto`)** | Auto-recognizes OpenSSH, PEM (PKCS#8/SPKI/SEC1/PKCS#1), JWK, and raw hex keys (`Ed25519`, `P-256`, `P-384`, `X25519`, `RSA-2048`); writes compact binary `field532:crypto` NDEF cards (mixable with other NDEF records or hidden post-`0xFE` as `0xF534`) with optional PBKDF2 + AES-256-GCM Private Key card password; supports Signed, Key-Sealed (Priv -> Pub), and Encrypted (Pub -> Priv) cards, simultaneous or sequential matching, and **Arm / Disarm Webhooks**. | Provision physical asymmetric keypair cards, verify signed/sealed messages offline, and trigger webhooks on verified cryptographic matches. |
| **21** | **PN532 GPIO Automation Rules (`P30-P35` & `P71-P72`)** | Drives Port 3 (`P30-P35`) or Port 7 (`P71`/`P72` on NULLLAB `J1`) via `WriteGPIO (0x0E)` when the Watchdog or Dual-Card check sees a matching UID (3.3V CMOS, armed). | Trigger external LEDs, buzzers, or transistor-driven relays directly from Chrome without a separate MCU. |
| **22** | **Wireless Power & NFC LED Dimmer (`CIU_CWGsP 0x6318`)** | Modulates `CIU_CWGsP (0x6318)` across 64 conductance levels while holding the carrier ON. | Wirelessly power, dim, or breathe passive NFC LED stickers and energy-harvesting sensors. |
| **23** | **2-Unit Air-Gapped NFC-DEP File Transfer & Encrypted Chat** | Uses ISO 18092 NFC-DEP (`InJumpForDEP <-> TgInitAsTarget`) at 106/212/424 kbps with 196B chunks, CRC-32, **Ephemeral ECDH P-256 + 6-word/6-digit SAS visual verification**, **multi-file SHA-256 bundles (`F532BNDL`)**, optional PSK AES-128, and encrypted chat. | Transfer single files, multi-file bundles, or encrypted chat between two air-gapped computers with forward secrecy and visual MITM verification. |
| **24** | **2-Unit NFC-DEP Docking Alignment Sensor & Ping Benchmark** | Continuously pings a second PN532 in Docking Beacon mode over NFC-DEP to score coil alignment (0-100%) with optional pitch audio, plus an 8-packet 64-byte DEP PING/PONG RTT/loss benchmark. | Measure live antenna alignment quality and real 13.56 MHz link latency between two PN532 units. |
| **25** | **13.56 MHz OOK Radio Terminal & Morse Beacon** | Keys the 13.56 MHz carrier ON/OFF for ITU Morse or 8N1 OOK bytes; includes passive **Listen & Decode OOK**. | Short-range CW/data experiments with an SDR, AM radio, or a second PN532. |
| **26** | **Harmonic FM / AM Transmitter (Morse & Framed Data Packets)** | Keys the 13.56 MHz carrier ON/OFF to radiate harmonics (e.g., `94.92 MHz` FM band) as ITU Morse or CRC-8 framed packets (`0xAA 0x53`). | Short-range radio/SDR demonstrations and audible Morse reception on an ordinary FM/AM radio. |
| **27** | **Harmonic Radio Receiver & Packet / Morse Decoder** | Listens passively with TX OFF to lock onto `0xAA 0x53` CRC-8 packets or classify Morse ON/OFF pulse timings back into text. | Receive and verify framed packets or Morse sent by a second PN532 over 13.56 MHz. |
| **28** | **MIFARE Classic Weak-PRNG / Static-Nonce Posture Audit** | Captures consecutive 4-byte `nt` nonces from raw `0x60` auth probes via `InCommunicateThru` and classifies static, repeated, weak-LFSR, or hardened PRNGs. | Read-only security posture audit for FM11RF08S static-nonce clones and legacy Classic silicon. |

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
* To bundle everything into a single self-contained offline HTML file (automatically converting `key_dicts/merged_all.dic` into `js/mifare_tier4.js` when present), run:

  ```bash
  python3 build_singlefile.py
  # Produces dist/index.html
  # Optional flags:
  #   --dict <path>   Bake a custom .dic/.keys/.nfc file into js/mifare_tier4.js
  #   --no-tier4      Build with an empty 0-key js/mifare_tier4.js stub
  #   --tier4-only    Only regenerate js/mifare_tier4.js without bundling HTML
  ```

---

## 9. Building Standalone Binaries (macOS, Windows, Linux)

`build_binaries.py` uses **PyInstaller** to bake Python, `pyserial`, `pn532_bridge.py`, and the complete web UI (including the offline Tier 4 dictionary if present) into a single no-install executable:

```bash
pip install pyserial pyinstaller
python3 build_binaries.py
# Produces dist/field532-<os>-<arch>[.exe]
# Optional flags: --dict <path> | --no-tier4
```

Each OS executable is built on its target platform. Pushing a `v*` tag (or running the release workflow manually in GitHub Actions) automatically builds and publishes all four platform binaries plus the single-file offline HTML bundle:

* `field532-macos-arm64` (Apple Silicon)
* `field532-macos-x86_64` (Intel Mac)
* `field532-windows-x86_64.exe` (Windows)
* `field532-linux-x86_64` (Linux)
* `field532-standalone.html` (Single-file web bundle)

---

## 10. Testing & Project Layout

Run the automated JavaScript unit & integration test suite (157 tests across 51 suites):

```bash
node --experimental-global-webcrypto --test tests/test_web_core.mjs
```

Harvest the 4,000-file multi-protocol NFC test & fuzz corpus and validate 100% parser resilience and lossless JSON round-tripping:

```bash
python3 ./fetch_nfc_corpus.py
node --experimental-global-webcrypto validate_nfc_corpus.mjs --repo .
```

Run the standalone 12-point safe PN532 hardware check over USB serial:

```bash
python3 pn532_device_check.py
```

```text
field532/
├── package.json                 # Zero-dependency ESM manifest ("type": "module") for Node test runner
├── index.html                   # Alpine.js PWA shell (100% offline-ready, self-documenting tooltips)
├── manifest.webmanifest         # PWA Web App Manifest
├── sw.js                        # Offline Service Worker (100% air-gapped; zero external CDNs)
├── css/studio.css               # Light/dark theme & inspector styles
├── icons/                       # SVG + 192px/512px PNG + ICNS/ICO icons
├── js/
│   ├── vendor/alpine.min.js     # Locally vendored Alpine.js 3.14.8 (100% offline-ready)
│   ├── constants.js             # PN532 opcodes, error codes, chip profiles, URI prefixes, Tier 1-3 keys
│   ├── logger.js                # Human-readable & raw TX/RX byte logger
│   ├── pn532.js                 # Complete NXP UM0701-02 HSU driver (all 32 opcodes)
│   ├── transports.js            # WebSerial, PythonBridge, and MockPN532 transports
│   ├── ndef.js                  # Pure-JS NDEF & Type 2 TLV codec (all 32 UI record types with filament_tags.js, incl. BLE OOB, DPP, Matter, NDPP & field532:crypto)
│   ├── keypair_lab.js           # Asymmetric keypair parser/generator (SSH/PEM/JWK), field532:crypto & post-0xFE 0xF534 codec
│   ├── des3.js                  # Pure-JS 2-key 3DES-CBC & ISO 9797-1 Alg 3 Retail MAC
│   ├── crypto_extra.js          # Pure-JS AES-128, RFC 4493 AES-CMAC, AN10922 KDF, SHA-1/SHA-256, HMAC-SHA256, ECDSA secp128r1 & secp192r1
│   ├── amiibo_crypto.js         # Air-gapped NTAG215 Amiibo AES-128-CTR + HMAC-SHA256 verification, decryption & re-keying (zero embedded keys)
│   ├── mifare_tier4.js          # Baked offline Tier 4 dictionary (generated from key_dicts/merged_all.dic)
│   ├── mifare_tools.js          # Sector Trailer C1/C2/C3 builder/decoder, MAD1/2 parser, Block 0 fingerprint, multi-width .dic/.farebotkeys parser
│   ├── desfire.js               # DESFire MF3ICD40/Light/EV1-3 + NTAG 413 & NTAG 424 DNA / TagTamper (0x71/0x5F/0x8D/0xC4/0x51/0xF7), SUN & Mocks
│   ├── ntag22x.js               # NTAG 223/224 DNA (StatusDetect) & Ultralight AES (CMAC_PROT): 0x1A AES-128 auth, reversed keys, 0xA4 & Mocks
│   ├── iso7816.js               # ISO 7816-4 SW1/SW2, BER-TLV, EMV PPSE & public records
│   ├── security_cards.js        # FIDO2, OpenPGP, PIV X.509, ePassport PACE/BAC, CIPURSE AES-128, Apple VAS, Smart Tap, CEPAS, T-money, SEOS, Calypso, Plus SL
│   ├── ciuhacks.js              # RF Gain Boost, Gen1a/Gen2/Gen3 APDU/Gen4 GTU Magic Card probe/dump/clone, Raw ISO 14443-A
│   ├── thru_drivers.js          # Raw InCommunicateThru (0x42) CIU drivers for ST25TB, SR176, ASK CTS, PicoPass 14B, CryptoRF, Innovatron B', Kovio + Mock
│   ├── selftest.js              # 12-point safe PN532 hardware diagnostic & report engine
│   ├── labs.js                  # RF sniffer, OOK radio, radar, dimmer, SRAM, TRNG, benchmarker
│   ├── labs_strange.js          # Apple ECP 1.0/2.0, post-0xFE vault, transit decoder, dual-card, beacons
│   ├── labs_radio.js            # Harmonic FM/AM Morse & CRC-8 framed data TX/RX decoder
│   ├── gaming_forensics.js      # Air-gapped Gaming & Arcade classifier (Amiibo 215/2K, Rumble U, Sega Aime BCD, Skylanders, Infinity, LEGO, Topaz 512)
│   ├── tags.js                  # Multi-protocol tag engine + universal .json/.pm3json/.mdjson/.nfc/.picopass/.dfc/.trace/.mct/.eml/.bin/.mfd/.ndef
│   ├── key_vault.js             # Extensible browser-persisted (localStorage) Decryption Keys store & automatic tag decryption framework
│   ├── filament_tags.js         # 3D printer filament spool NFC/RFID codec (Bambu Lab HKDF+blocks, OpenSpool, OpenTag3D, Anycubic ACE Pro, Creality CFS, OpenPrintTag)
│   ├── forensics.js             # Peak read-only multi-layer silicon/timing/applet forensics engine
│   ├── forensics_lab.js         # Wireshark .pcap export (live log & .trace RF captures), SHA-256 Sealed Evidence Bundles, Badge Fleet auditor, Air-Gap check
│   ├── sequencer.js             # Multi-step APDU/PN532 Protocol Sequencer & 7-vector NDEF/TLV boundary QA
│   ├── rf_profiler.js           # Relay-attack timing profiler, 2D TX/RX RF margin Shmoo plotter, RF perimeter logger
│   ├── p2p_link.js              # 2-Unit NFC-DEP file/bundle transfer (ECDH P-256 + SAS, chat, docking) + NFC Forum LLCP 1.1 & SNEP v1.0 Beam/RX
│   ├── emulator.js              # Read-then-emulate Type 4 Tag & FeliCa IDm/PMm engine
│   ├── reader_honeypot.js       # External Reader Protocol Analyzer & Programmable APDU Responder (audit & scripted modes)
│   ├── memdocs.js               # Byte-by-byte & bit-by-bit memory documentation engine across all tag families, LLCP/SNEP PDUs & RF traces
│   ├── ndefdocs.js              # Complete NDEF modal, per-field hover, and chip/family tooltip documentation
│   ├── markdown.js              # Lightweight in-app Markdown renderer
│   └── app.js                   # Alpine.js reactive store & UI actions
├── pn532_bridge.py              # Optional local web server & low-latency pyserial SSE bridge
├── pn532_device_check.py        # Standalone CLI 12-point safe PN532 hardware check
├── build_singlefile.py          # Generates js/mifare_tier4.js & bundles web UI into dist/index.html
├── build_binaries.py            # Builds single-file standalone executable via PyInstaller
├── fetch_nfc_corpus.py          # Offline/public 4,000-file multi-protocol NFC & fuzz corpus builder
├── validate_nfc_corpus.mjs      # Automated 4,000-file importer, lossless JSON & fuzz corpus validator
├── requirements.txt             # Optional Python dependencies (pyserial) for local serial bridge
├── LICENSE                      # MIT License
├── tests/test_web_core.mjs      # Automated unit & integration test suite (157 tests across 51 suites)
└── .github/workflows/           # GitHub Pages & cross-platform macOS/Windows/Linux CI
```

---

## 11. Safety Notes

* **Permanent Write Lock (`Lock0`/`Lock1`/`DLock`/`CC3`):** OTP lock bits can only flip from `0` to `1` and cannot be undone. Field532 requires arming the lock control, reviewing a byte preview, and typing `LOCK` before writing.
* **`CFGLCK` & `AUTHLIM`:** Password setup leaves `CFGLCK = 0` so you can change or remove the password later, and defaults `AUTHLIM = 0` (unlimited attempts) to avoid locking out a tag.
* **Magic Card Block 0 (Gen1a/Gen2/Gen3/Gen4) & MIFARE Sector Trailers:** Writing Block 0 to an OTP FUID card or writing invalid access bits (`C1/C2/C3`) to a MIFARE Classic sector trailer can permanently brick the card or sector; Field532 auto-calculates Block 0 BCC, enforces valid inverted `C1/C2/C3` trailer bits, and blocks multi-tag writes whenever 2+ targets are on the coil.
* **Ultralight AES / NTAG 224 / NTAG 424 Key Provisioning:** Field532 re-authenticates with newly written Ultralight AES `DataProtKey` pages (`K15..K00`) before lowering `AUTH0`, and auto-downloads a local JSON key-backup receipt whenever rotating NTAG 223/224 DNA or NTAG 424 DNA (`ChangeKey 0xC4`) AES-128 keys.
* **Raw `InCommunicateThru` OTP & System Block Guards:** Direct Layer-2/3 block writes in **Clone & Tools #15** and the **Memory Explorer** reject writes to factory UID, OTP lock, hardware down-counter, and system configuration blocks (ST25TB Blocks `0..6`/`255`, SR176 Blocks `0..3`/`15`, ASK CTS Block `0`, PicoPass Blocks `0..5`) and restore PN532 CIU framing registers automatically.
* **GPIO Pins (`P30-P35` & `P71-P72`):** PN532 GPIO outputs are 3.3V CMOS logic only (low current, ~10 mA max). Outputs must be explicitly armed before toggling (on NULLLAB PCBs, `P30-P35` are unrouted NC while `P71`/`P72` are exposed on `J1-4 MISO` / `J1-3 SCK` in HSU `[0, 0]` mode); never drive relays, motors, or 5V loads directly without a transistor/MOSFET driver.
* **RF / Harmonic Experiments:** 13.56 MHz OOK, Harmonic FM/AM, and `RFRegulationTest` features are strictly for ultra-short-range bench and near-field testing.

---

## 12. About

**Field532** was created by **Adam Risi** ([ajrisi@gmail.com](mailto:ajrisi@gmail.com)) for install-free work with **NXP PN532** USB NFC readers. It runs zero-install in Chrome/Edge via Web Serial, or locally via the Python Serial Bridge, and is released under the MIT license.

If you find this tool helpful, consider leaving a tip to support its continued development! [Donate via PayPal](https://paypal.me/serenitynowbrc)
