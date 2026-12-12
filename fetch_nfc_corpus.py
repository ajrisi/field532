#!/usr/bin/env python3
"""
Field532 Comprehensive PN532-Capable NFC Test Corpus Harvester, Cross-Compiler & Generator

Builds a complete 13.56 MHz NFC/RFID test corpus covering EVERY tag, smartcard,
transit, gaming, filament, and peer-to-peer protocol that an NXP PN532 can
physically interact with over RF across all PN532 air interfaces and dump formats:

  1. ISO/IEC 14443 Type A (106-848 kbps, InListPassiveTarget / InCommunicateThru):
     - NFC Forum Type 1: Innovision Jewel (IRT5001 96B), Broadcom Topaz 96 & Topaz 512
     - NFC Forum Type 2: MIFARE Ultralight, Ultralight C (3DES),
       Ultralight EV1 (48B/128B), NTAG203/210/212/213/215/216, NTAG I2C Plus 1K/2K,
       NTAG 223 DNA / 224 DNA (and StatusDetect, 48B secp192r1 + SUN-CMAC)
     - Extended Type 2 & Raw Type-A: MIFARE Ultralight Nano (MF0UNH00),
       MIFARE Ultralight AES (MF0AES20), NTAG210u Micro, NTAG213 TT (Tag Tamper 0xA4),
       NTAG216F (Field Detect), NTAG I2C 1K/2K (non-Plus), Infineon my-d move / my-d NFC
       (SLE 66R01P / SLE 66R32P), STMicro ST25TN01K (ANDEF), Kovio / Thinfilm NFC Barcode
       (16B/32B raw Type-A bit-stream via InCommunicateThru with RxCRC off)
     - MIFARE Classic / Plus / Magic Clones: Classic Mini (S20 320B), 1K (S50 1024B,
       4B & 7B UID), 2K (S20/Plus-SL1 2048B 32-sector), 4K (S70 4096B), SmartMX (SAK 0x28),
       MIFARE Plus S/X/SE/EV1/EV2 (SL0/SL1/SL2/SL3), Gen1a, Gen2 CUID, Gen3 APDU (90F0CCCC),
       Gen4 GTU Ultimate Magic, Fudan FM11RF08S

  2. ISO/IEC 14443-4 Type A (ISO-DEP Smartcards, SAK 0x20 / 0x28):
     - MIFARE DESFire MF3ICD40 (legacy 3DES), EV1, EV2, EV3, DESFire Light (MF2DLHX0 640B)
     - NTAG 413 DNA (Type 4 AES SUN), NTAG 424 DNA, NTAG 424 DNA TagTamper (NT4H2421Tx)
     - Flipper "Type 4 Tag" NDEF dumps, STMicro ST25TA02KB, OSPT CIPURSE, Korea T-money
       (KS X 6924), Calypso Type A (MOBIB/Navigo/Rav-Kav), ORCA/Clipper/Opal/HSL/HOLO
       DESFire transit cards, HID Seos, Apple VAS (ECP 2.0), Google Smart Tap, Android HCE,
       EMV Contactless (PPSE), FIDO2/CTAP2, NIST PIV, OpenPGP, ICAO 9303 ePassport (BAC/PACE)

  3. ISO/IEC 14443 Type B (106-848 kbps 10% ASK NRZ + BPSK, BrTy=0x03 / InCommunicateThru):
     - Layer-3 / 14443-2B Memory & Transit Tags via InCommunicateThru:
       STMicro ST25TB / SRx family (SR176, SRI512/ST25TB512-AT, SRT512/ST25TB512-AC,
       SRIX512, SRI2K/ST25TB02K, SRIX4K/ST25TB04K), ASK CTS256B/CTS512B C-Ticket,
       Atmel/Microchip CryptoRF (AT88RF04C), Innovatron ISO 14443-B' (B-prime Calypso CTS),
       HID PicoPass / iCLASS in ISO 14443B-2 BPSK mode
     - Layer-4 ISO 14443-4B Smartcards: NFC Forum Type 4B NDEF, Singapore CEPAS (EZ-Link),
       Calypso Type B, ICAO 9303 Type-B ePassport

  4. JIS X 6319-4 / Sony FeliCa (212 & 424 kbps, BrTy=0x01 / 0x02):
     - NFC Forum Type 3 NDEF (12FC), FeliCa Lite (RC-S965) & Lite-S (RC-S966 MAC_A, 88B4),
       FeliCa Plug / NFC Dynamic Tag (FEE1), Japan Cyberne Transit (0003 Suica/PASMO/ICOCA),
       Hong Kong Octopus (8008), Rakuten Edy / WAON / nanaco (FE00), Konami e-Amusement

  5. ISO/IEC 18092 / ECMA-340 NFCIP-1 Peer-to-Peer (NFC-DEP):
     - LLCP + SNEP v1.0 PUT NDEF Beam PDU & Field532 F532BNDL air-gapped frames

  6. 3D-Printer Filament & Toy-to-Life / Arcade Complete Ecosystem:
     - Filament: Bambu Lab (HKDF MIFARE 1K), OpenSpool, OpenTag3D, Anycubic ACE Pro,
       Creality CFS, OpenPrintTag CBOR
     - Gaming/Arcade: Amiibo v2 (532B/540B/572B) & v3 (NT3H2211 2048B), Skylanders (1K),
       Disney Infinity (Classic Mini 320B), LEGO Dimensions (NTAG213 180B), Pokemon Rumble U,
       Sega Aime / Banapassport
"""

from __future__ import annotations

import argparse
import concurrent.futures
from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
import hmac
import io
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tarfile
import time
from typing import Iterable
import urllib.parse
import urllib.request
import zipfile

DEFAULT_USER_AGENT = os.environ.get(
    "NFC_CORPUS_USER_AGENT",
    "Mozilla/5.0 (compatible; Google-Agent; +https://developers.google.com/crawling/docs/crawlers-fetchers/google-agent)",
)
CURL_BIN = shutil.which("curl")

# Bambu Lab public HKDF-SHA256 parameters (Bambu-Research-Group/RFID-Tag-Guide)
BAMBU_HKDF_SALT = bytes.fromhex("9A759CF2C4F7CAFF222CB9769B41BC96")

# Type 2 chip page geometries currently modeled in Field532's NTAG_PROFILES
TYPE2_CHIPS: dict[str, dict[str, int | None]] = {
    "MIFARE Ultralight Nano": {
        "total_pages": 14,
        "user_start": 4,
        "user_end": 13,
        "cc": 0x05,
        "dyn_lock": None,
        "cfg0": None,
    },
    "MIFARE Ultralight": {
        "total_pages": 16,
        "user_start": 4,
        "user_end": 15,
        "cc": 0x06,
        "dyn_lock": None,
        "cfg0": None,
    },
    "NTAG210u": {
        "total_pages": 20,
        "user_start": 4,
        "user_end": 15,
        "cc": 0x06,
        "dyn_lock": None,
        "cfg0": 16,
    },
    "NTAG210": {
        "total_pages": 20,
        "user_start": 4,
        "user_end": 15,
        "cc": 0x06,
        "dyn_lock": None,
        "cfg0": 16,
    },
    "MIFARE Ultralight EV1 (48B)": {
        "total_pages": 20,
        "user_start": 4,
        "user_end": 15,
        "cc": 0x06,
        "dyn_lock": None,
        "cfg0": 16,
    },
    "NTAG212": {
        "total_pages": 41,
        "user_start": 4,
        "user_end": 35,
        "cc": 0x10,
        "dyn_lock": 36,
        "cfg0": 37,
    },
    "MIFARE Ultralight EV1 (128B)": {
        "total_pages": 41,
        "user_start": 4,
        "user_end": 35,
        "cc": 0x10,
        "dyn_lock": 36,
        "cfg0": 37,
    },
    "NTAG203": {
        "total_pages": 42,
        "user_start": 4,
        "user_end": 39,
        "cc": 0x12,
        "dyn_lock": 40,
        "cfg0": None,
    },
    "NTAG213": {
        "total_pages": 45,
        "user_start": 4,
        "user_end": 39,
        "cc": 0x12,
        "dyn_lock": 40,
        "cfg0": 41,
    },
    "MIFARE Ultralight C": {
        "total_pages": 48,
        "user_start": 4,
        "user_end": 39,
        "cc": 0x12,
        "dyn_lock": 40,
        "cfg0": None,
    },
    "NTAG 223 DNA": {
        "total_pages": 60,
        "user_start": 4,
        "user_end": 39,
        "cc": 0x12,
        "dyn_lock": 40,
        "cfg0": 41,
    },
    "NTAG 223 DNA StatusDetect": {
        "total_pages": 60,
        "user_start": 4,
        "user_end": 39,
        "cc": 0x12,
        "dyn_lock": 40,
        "cfg0": 41,
    },
    "NTAG 224 DNA": {
        "total_pages": 76,
        "user_start": 4,
        "user_end": 55,
        "cc": 0x1A,
        "dyn_lock": 56,
        "cfg0": 57,
    },
    "NTAG 224 DNA StatusDetect": {
        "total_pages": 76,
        "user_start": 4,
        "user_end": 55,
        "cc": 0x1A,
        "dyn_lock": 56,
        "cfg0": 57,
    },
    "NTAG215": {
        "total_pages": 135,
        "user_start": 4,
        "user_end": 129,
        "cc": 0x3E,
        "dyn_lock": 130,
        "cfg0": 131,
    },
    "NTAG216": {
        "total_pages": 231,
        "user_start": 4,
        "user_end": 225,
        "cc": 0x6D,
        "dyn_lock": 226,
        "cfg0": 227,
    },
    "NTAG I2C Plus 1K": {
        "total_pages": 256,
        "user_start": 4,
        "user_end": 225,
        "cc": 0x6D,
        "dyn_lock": 226,
        "cfg0": 227,
    },
    "NTAG I2C Plus 2K": {
        "total_pages": 512,
        "user_start": 4,
        "user_end": 225,
        "cc": 0xEA,
        "dyn_lock": 226,
        "cfg0": 227,
    },
    "Infineon my-d move": {
        "total_pages": 38,
        "user_start": 4,
        "user_end": 35,
        "cc": 0x10,
        "dyn_lock": 36,
        "cfg0": None,
    },
    "NTAG213 TT": {
        "total_pages": 45,
        "user_start": 4,
        "user_end": 39,
        "cc": 0x12,
        "dyn_lock": 40,
        "cfg0": 41,
    },
    "NTAG213F": {
        "total_pages": 45,
        "user_start": 4,
        "user_end": 39,
        "cc": 0x12,
        "dyn_lock": 40,
        "cfg0": 41,
    },
    "ST25TN512": {
        "total_pages": 52,
        "user_start": 4,
        "user_end": 23,
        "cc": 0x08,
        "dyn_lock": None,
        "cfg0": None,
    },
    "ST25TN01K": {
        "total_pages": 52,
        "user_start": 4,
        "user_end": 43,
        "cc": 0x14,
        "dyn_lock": 44,
        "cfg0": None,
    },
    "MIFARE Ultralight AES": {
        "total_pages": 60,
        "user_start": 4,
        "user_end": 39,
        "cc": 0x12,
        "dyn_lock": 40,
        "cfg0": 41,
    },
    "NTAG216F": {
        "total_pages": 231,
        "user_start": 4,
        "user_end": 225,
        "cc": 0x6D,
        "dyn_lock": 226,
        "cfg0": 227,
    },
    "NTAG I2C 1K": {
        "total_pages": 256,
        "user_start": 4,
        "user_end": 225,
        "cc": 0x6D,
        "dyn_lock": 226,
        "cfg0": None,
    },
    "Infineon my-d NFC": {
        "total_pages": 256,
        "user_start": 4,
        "user_end": 251,
        "cc": 0x7C,
        "dyn_lock": None,
        "cfg0": None,
    },
    "NTAG I2C 2K": {
        "total_pages": 512,
        "user_start": 4,
        "user_end": 225,
        "cc": 0xEA,
        "dyn_lock": 226,
        "cfg0": None,
    },
}


@dataclass(frozen=True)
class RemoteSource:
    """Metadata and path filter for a public GitHub NFC dump repository."""

    key: str
    repo: str
    branch: str
    category: str
    description: str
    approx_files: int
    pn532_capable: bool = True
    pn532_rf_mode: str = "ISO14443-A (106-848 kbps)"
    fetch_mode: str = "tarball"
    path_prefixes: tuple[str, ...] = ()
    explicit_paths: tuple[str, ...] = ()
    allowed_exts: tuple[str, ...] = (".nfc", ".bin", ".mfd", ".mfc", ".dmp", ".dump", ".ndef")
    exclude_substrings: tuple[str, ...] = (
        ".github/",
        ".vscode/",
        "node_modules/",
        "package.json",
        "renovate.json",
        "tsconfig.json",
        "client/dictionaries/extras/",
        "traces/cotag/",
        "traces/paxton/",
        "/lf_",
        "kyber-crystals",
    )

    @property
    def tarball_url(self) -> str:
        return f"https://codeload.github.com/{self.repo}/tar.gz/refs/heads/{self.branch}"

    @property
    def tree_api_url(self) -> str:
        return f"https://api.github.com/repos/{self.repo}/git/trees/{self.branch}?recursive=1"

    def raw_file_url(self, rel_path: str) -> str:
        quoted = "/".join(urllib.parse.quote(seg) for seg in rel_path.split("/"))
        return f"https://raw.githubusercontent.com/{self.repo}/{self.branch}/{quoted}"

    def matches(self, rel_path: str) -> bool:
        low = rel_path.lower()
        base = rel_path.rsplit("/", 1)[-1].lower()
        if base.startswith("lf_"):
            return False
        if any(bad in low for bad in self.exclude_substrings):
            return False
        if self.path_prefixes and not any(rel_path.startswith(p) for p in self.path_prefixes):
            return False
        return any(low.endswith(ext) for ext in self.allowed_exts)


REMOTE_SOURCES: tuple[RemoteSource, ...] = (
    RemoteSource(
        key="flipper_firmware_tests",
        repo="flipperdevices/flipperzero-firmware",
        branch="dev",
        category="official_unit_tests",
        description=(
            "Official Flipper Zero NFC unit-test dumps (FeliCa v1-v3/keys, NTAG213 locked, "
            "NTAG215/216, Ultralight 11/21/C, NFC-A pulse captures, SLIX) & key dictionaries"
        ),
        approx_files=22,
        pn532_capable=True,
        pn532_rf_mode="ISO14443-A + FeliCa JIS X 6319-4",
        fetch_mode="explicit_or_tree",
        path_prefixes=(
            "applications/debug/unit_tests/resources/unit_tests/nfc/",
            "applications/main/nfc/resources/nfc/assets/",
        ),
        explicit_paths=(
            "applications/debug/unit_tests/resources/unit_tests/nfc/Felica.nfc",
            "applications/debug/unit_tests/resources/unit_tests/nfc/Felica_Standard_v2.nfc",
            "applications/debug/unit_tests/resources/unit_tests/nfc/Felica_Standard_v3.nfc",
            "applications/debug/unit_tests/resources/unit_tests/nfc/Felica_Standard_with_keys.nfc",
            "applications/debug/unit_tests/resources/unit_tests/nfc/Ntag213_locked.nfc",
            "applications/debug/unit_tests/resources/unit_tests/nfc/Ntag215.nfc",
            "applications/debug/unit_tests/resources/unit_tests/nfc/Ntag216.nfc",
            "applications/debug/unit_tests/resources/unit_tests/nfc/Ultralight_11.nfc",
            "applications/debug/unit_tests/resources/unit_tests/nfc/Ultralight_21.nfc",
            "applications/debug/unit_tests/resources/unit_tests/nfc/Ultralight_C.nfc",
            "applications/debug/unit_tests/resources/unit_tests/nfc/Slix_cap_default.nfc",
            "applications/debug/unit_tests/resources/unit_tests/nfc/nfc_nfca_signal_short.nfc",
            "applications/main/nfc/resources/nfc/assets/mf_classic_dict.nfc",
            "applications/main/nfc/resources/nfc/assets/mf_ultralight_c_dict.nfc",
            "applications/main/nfc/resources/nfc/assets/skylanders.nfc",
            "applications/main/nfc/resources/nfc/assets/aid.nfc",
        ),
        allowed_exts=(".nfc", ".ndef"),
    ),
    RemoteSource(
        key="proxmark3_traces",
        repo="RfidResearchGroup/proxmark3",
        branch="master",
        category="proxmark3_hf_forensics",
        description=(
            "Proxmark3 HF 13.56 MHz reference dumps & RF traces (ST25TB/SRIX4K 14B, "
            "MIFARE Mini/1K, NTAG216, DESFire EV1 4K/8K, Ultralight AES, MIFARE Plus SL3, "
            "CryptoRF 14B, HID Seos, Apple ECP, PicoPass/iCLASS) & HF key dictionaries"
        ),
        approx_files=40,
        pn532_capable=True,
        pn532_rf_mode="ISO14443-A/B + ISO14443-4A/4B + InCommunicateThru",
        fetch_mode="explicit_or_tree",
        path_prefixes=(
            "traces/",
            "client/dictionaries/mfc_default_keys.dic",
            "client/dictionaries/mfulc_default_keys.dic",
            "client/dictionaries/mfdes_default_keys.dic",
            "client/dictionaries/mfp_default_keys.dic",
            "client/dictionaries/iclass_default_keys.dic",
        ),
        explicit_paths=(
            "traces/hf-14b-D0021F673CB26556-dump.json",
            "traces/mifare/hf-mfdes-ev1-4k-empty-keys.json",
            "traces/mifare/hf-mfdes-ev1-4k-empty.json",
            "traces/mifare/hf-mfdes-ev1-8k-empty-keys.json",
            "traces/mifare/hf-mfdes-ev1-8k-empty.json",
            "traces/mifare/hf-mfdes-ev1-8k-test-keys.json",
            "traces/mifare/hf-mfdes-ev1-8k-test.json",
            "traces/mifare/ntag216-empty.json",
            "traces/mifare/s20-empty-key.bin",
            "traces/mifare/s20-empty.json",
            "traces/mifare/s50-empty-key.bin",
            "traces/mifare/s50-empty.bin",
            "traces/desfire/H10301-FC69-CN420-factory.dfc",
            "traces/desfire/H10301-FC69-CN420-field.dfc",
            "traces/iclass/hf-iclass-dump.json",
            "traces/iclass/hf-iclass-se-weird.json",
            "traces/iclass/iclass-flipper.picopass",
            "traces/hf_14a_mful_aes_defaultkey.trace",
            "traces/hf_14a_mful_aes_defaultkey_secure_message.trace",
            "traces/hf_14b_cryptorf_select.trace",
            "traces/hf_14b_xerox_info.trace",
            "traces/hf_mfp_mad_sl3.trace",
            "traces/hf_mfp_read_sc0_sl3.trace",
            "traces/hf_seos_sniff_fc54_cn64001.trace",
            "traces/hf_visa_apple_ecp.trace",
            "traces/hf_mfdes_sniff.trace",
            "client/dictionaries/mfc_default_keys.dic",
            "client/dictionaries/mfulc_default_keys.dic",
            "client/dictionaries/mfdes_default_keys.dic",
            "client/dictionaries/mfp_default_keys.dic",
            "client/dictionaries/iclass_default_keys.dic",
        ),
        allowed_exts=(".bin", ".mfd", ".eml", ".json", ".dic", ".dfc", ".picopass", ".trace"),
    ),
    RemoteSource(
        key="metrodroid_transit",
        repo="metrodroid/metrodroid",
        branch="master",
        category="transit_multi_protocol",
        description=(
            "Metrodroid worldwide transit & smartcard fixtures: Singapore CEPAS (14443-4B), "
            "Belgian MOBIB Calypso, Korea T-money (KS X 6924), Android HCE, ORCA/Clipper/Opal/"
            "HSL/HOLO DESFire, FeliCa Lite/Octopus/Suica, Taiwan EasyCard, MIFARE Plus 2K & Troika UL"
        ),
        approx_files=65,
        pn532_capable=True,
        pn532_rf_mode="ISO14443-A/4A + ISO14443-4B + FeliCa JIS X 6319-4",
        fetch_mode="tarball",
        path_prefixes=("src/commonTest/assets/",),
        allowed_exts=(".json", ".mfc", ".txt", ".farebotkeys"),
        exclude_substrings=(
            "src/commontest/assets/cmac/",
            "src/commontest/assets/parsed/",
            "src/commontest/assets/zip/",
            "src/commontest/assets/keytests/invalid",
        ),
    ),
    RemoteSource(
        key="mct_key_dicts",
        repo="ikarus23/MifareClassicTool",
        branch="master",
        category="mifare_key_dicts",
        description="Official MifareClassicTool standard, extended, and hotel MIFARE key dictionaries",
        approx_files=3,
        pn532_capable=True,
        pn532_rf_mode="Key Dictionary / Auxiliary",
        fetch_mode="explicit_or_tree",
        path_prefixes=("Mifare Classic Tool/app/src/main/assets/key-files/",),
        explicit_paths=(
            "Mifare Classic Tool/app/src/main/assets/key-files/std.keys",
            "Mifare Classic Tool/app/src/main/assets/key-files/extended-std.keys",
            "Mifare Classic Tool/app/src/main/assets/key-files/hotel-std.keys",
        ),
        allowed_exts=(".keys",),
    ),
    RemoteSource(
        key="lego_dimensions",
        repo="skylandersNFC/LEGO-Dimensions-NFC",
        branch="main",
        category="gaming_lego_dimensions",
        description="Real-world LEGO Dimensions 180B NTAG213 figure & vehicle dumps",
        approx_files=75,
        pn532_capable=True,
        pn532_rf_mode="ISO14443-A Type 2 (NTAG213)",
        fetch_mode="tarball",
        path_prefixes=("Dimensions_NFC_Pack/",),
        allowed_exts=(".bin", ".nfc"),
    ),
    RemoteSource(
        key="disney_infinity",
        repo="skylandersNFC/Disney-Infinity-NFC",
        branch="main",
        category="gaming_disney_infinity",
        description="Real-world Disney Infinity 1.0/2.0/3.0 320B MIFARE Classic Mini (S20) dumps",
        approx_files=120,
        pn532_capable=True,
        pn532_rf_mode="ISO14443-A MIFARE Classic Mini (SAK 0x09)",
        fetch_mode="tarball",
        path_prefixes=("Infinity_Ultimate_NFC_Pack/Dumps/",),
        allowed_exts=(".bin", ".mfd", ".nfc"),
    ),
    RemoteSource(
        key="uberguidoz_nfc",
        repo="UberGuidoZ/Flipper",
        branch="main",
        category="flipper_community_ndef",
        description="UberGuidoZ Flipper Zero HF NFC sample tags (NTAG203/213/215/216, Wi-Fi, dicts)",
        approx_files=22,
        pn532_capable=True,
        pn532_rf_mode="ISO14443-A",
        fetch_mode="explicit_or_tree",
        path_prefixes=("NFC/Fun_Files/", "NFC/mf_classic_dict/"),
        explicit_paths=(
            "NFC/Fun_Files/Empty_NTAG203.nfc",
            "NFC/Fun_Files/Empty_NTAG213.nfc",
            "NFC/Fun_Files/Empty_NTAG216.nfc",
            "NFC/Fun_Files/Flipper_wifi_connect.nfc",
            "NFC/Fun_Files/Go2_Flipper.nfc",
            "NFC/Fun_Files/Google.nfc",
            "NFC/Fun_Files/GuidoZ.nfc",
            "NFC/Fun_Files/Mvha_all_access.nfc",
            "NFC/Fun_Files/Open_Android_flipper.nfc",
            "NFC/Fun_Files/Rickroll_no_ads.nfc",
            "NFC/mf_classic_dict/Non-RRG_Keys_Only.nfc",
        ),
        allowed_exts=(".nfc", ".bin", ".mfd", ".ndef"),
    ),
    RemoteSource(
        key="bambulab_spools",
        repo="HexiaoyeTop/bambulab-rfid-tags-collection",
        branch="main",
        category="filament_bambulab",
        description="Real-world Bambu Lab 3D-printer spool MIFARE Classic 1K dumps (.nfc, .bin, .json)",
        approx_files=85,
        pn532_capable=True,
        pn532_rf_mode="ISO14443-A MIFARE Classic 1K",
        path_prefixes=("dumps/",),
        allowed_exts=(".nfc", ".bin", ".json"),
    ),
    RemoteSource(
        key="bambu_rfid_guide",
        repo="Bambu-Research-Group/RFID-Tag-Guide",
        branch="main",
        category="filament_bambulab",
        description="Bambu Research Group canonical MIFARE 1K spool dump examples",
        approx_files=2,
        pn532_capable=True,
        pn532_rf_mode="ISO14443-A MIFARE Classic 1K",
        path_prefixes=("examples/",),
        allowed_exts=(".bin", ".json", ".nfc"),
        exclude_substrings=("examplekeyfile.bin",),
    ),
    RemoteSource(
        key="openprinttag_spec",
        repo="OpenPrintTag/openprinttag-specification",
        branch="main",
        category="filament_openprinttag",
        description="Official OpenPrintTag CBOR test vectors (auto-wrapped into NDEF/NTAG215 tags)",
        approx_files=8,
        pn532_capable=True,
        pn532_rf_mode="ISO14443-A Type 2 NDEF",
        path_prefixes=("docs_src/sample_data/", "tests/encode_decode/"),
        allowed_exts=(".bin", ".ndef"),
    ),
    RemoteSource(
        key="flipper_nfc_trolls",
        repo="w0lfzk1n/Flipper-Zero-NFC-Trolls",
        branch="main",
        category="flipper_community_ndef",
        description="68 real NDEF URL/URI/Text/SmartPoster Flipper .nfc dumps across NTAG213/215/216",
        approx_files=68,
        pn532_capable=True,
        pn532_rf_mode="ISO14443-A Type 2",
        allowed_exts=(".nfc",),
    ),
    RemoteSource(
        key="flipper_amiibo_gioman",
        repo="Gioman101/FlipperAmiibo",
        branch="main",
        category="gaming_amiibo",
        description="950+ Nintendo Amiibo NTAG215 .nfc dumps across all figure/card/yarn series",
        approx_files=953,
        pn532_capable=True,
        pn532_rf_mode="ISO14443-A Type 2 (NTAG215)",
        allowed_exts=(".nfc", ".bin"),
    ),
    RemoteSource(
        key="flipper_amiibo_clean",
        repo="Gutierre0x80/FlipperAmiiboCollection",
        branch="main",
        category="gaming_amiibo",
        description="930+ NTAG215-fixed Nintendo Amiibo .nfc dumps with distinct metadata variants",
        approx_files=934,
        pn532_capable=True,
        pn532_rf_mode="ISO14443-A Type 2 (NTAG215)",
        allowed_exts=(".nfc", ".bin"),
    ),
    RemoteSource(
        key="flipper_skylanders",
        repo="sealldeveloper/FlipperSkylanders",
        branch="main",
        category="gaming_skylanders",
        description="780+ Skylanders MIFARE Classic 1K .nfc figure, vehicle, trap & item dumps",
        approx_files=782,
        pn532_capable=True,
        pn532_rf_mode="ISO14443-A MIFARE Classic 1K",
        allowed_exts=(".nfc", ".bin", ".mfd"),
    ),
    RemoteSource(
        key="flipper_tonies_slix",
        repo="nortakales/flipper-zero-tonies",
        branch="master",
        category="non_pn532_iso15693_slix",
        description=(
            "Optional (--include-non-pn532): 970+ Flipper v4 SLIX (ISO 15693 Type 5) .nfc dumps "
            "(parser resilience only; PN532 CIU does not modulate ISO 15693)"
        ),
        approx_files=972,
        pn532_capable=False,
        pn532_rf_mode="Non-PN532 (ISO15693 Vicinity Parser Resilience)",
        allowed_exts=(".nfc",),
    ),
)


@dataclass
class CorpusManifest:
    """Tracks every harvested, cross-compiled, and synthesized file."""

    generated_utc: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    seen_sha256: set[str] = field(default_factory=set)
    dedupe: bool = False
    skipped_duplicates: int = 0
    files: list[dict[str, object]] = field(default_factory=list)
    index_by_path: dict[str, int] = field(default_factory=dict)
    errors: list[dict[str, str]] = field(default_factory=list)

    def write_file(
        self,
        out_root: Path,
        rel_path: str | Path,
        data: bytes,
        *,
        source: str,
        category: str,
        expected_parser: str,
        support_status: str = "supported",
        pn532_rf_mode: str = "ISO14443-A (106-848 kbps)",
        note: str = "",
        allow_duplicate: bool = False,
    ) -> Path | None:
        digest = hashlib.sha256(data).hexdigest()
        if self.dedupe and not allow_duplicate and digest in self.seen_sha256:
            self.skipped_duplicates += 1
            return None
        self.seen_sha256.add(digest)

        rel_str = Path(rel_path).as_posix()
        full_path = out_root / rel_str
        full_path.parent.mkdir(parents=True, exist_ok=True)
        full_path.write_bytes(data)

        record = {
            "path": rel_str,
            "bytes": len(data),
            "sha256": digest,
            "ext": full_path.suffix.lower(),
            "source": source,
            "category": category,
            "expected_parser": expected_parser,
            "support_status": support_status,
            "pn532_rf_mode": pn532_rf_mode,
            "note": note,
        }
        if rel_str in self.index_by_path:
            self.files[self.index_by_path[rel_str]] = record
        else:
            self.index_by_path[rel_str] = len(self.files)
            self.files.append(record)
        return full_path


# =============================================================================
# CORE HELPERS & ROUTE / SUPPORT CLASSIFIERS
# =============================================================================


def fmt_hex(data: bytes) -> str:
    return " ".join(f"{b:02X}" for b in data)


def sanitize_rel_path(rel_path: str) -> Path:
    parts = []
    for seg in rel_path.replace("\\", "/").split("/"):
        clean = re.sub(r"[^A-Za-z0-9._+-]+", "_", seg).strip("_")
        if clean and clean not in (".", ".."):
            parts.append(clean)
    return Path(*parts) if parts else Path("unnamed.bin")


def classify_field532_route(filename: str) -> str:
    low = filename.lower()
    if low.endswith((".dic", ".keys", ".farebotkeys", ".keyjson")):
        return "parseMultiKeyDictionary (.dic/.keys/.farebotkeys)"
    if low.endswith(".ndef"):
        return "importRawBinary (.ndef)"
    if low.endswith((".bin", ".mfd", ".mfc", ".dmp", ".dump")):
        return "importRawBinary (.bin/.mfd)"
    if low.endswith((".json", ".pm3json", ".mdjson")):
        return "importTagJson (.json/.pm3json/.mdjson)"
    if low.endswith(".nfc"):
        return "importFlipperNfc (.nfc)"
    if low.endswith(".picopass"):
        return "importPicopass (.picopass)"
    if low.endswith((".mct", ".eml")):
        return "importMctOrEml (.mct/.eml)"
    if low.endswith(".trace"):
        return "importProxmarkTrace (.trace)"
    if low.endswith(".dfc"):
        return "importDesfireDfc (.dfc)"
    return "auxiliary_or_convertible"


SUPPORTED_FLIPPER_DEVICE_TYPES = {
    "ntag/ultralight",
    "mifare ultralight",
    "mifare ultralight 11",
    "mifare ultralight 21",
    "mifare ultralight c",
    "mifare classic",
    "felica",
    "slix",
    "slix2",
    "slix-s",
    "slix-l",
    "iso15693-3",
    "ntag203",
    "ntag210",
    "ntag212",
    "ntag213",
    "ntag215",
    "ntag216",
    "type 4 tag",
    "mifare desfire",
    "mifare plus",
    "st25tb",
    "iso14443-3a",
    "iso14443-4a",
    "iso14443-4",
    "iso14443-3b",
    "iso14443-4b",
}

UNMAPPED_FLIPPER_SUBTYPES: set[str] = set()


def inspect_flipper_nfc_payload(raw: bytes) -> tuple[str, str]:
    """
    Inspect a `.nfc` file's actual content to return `(expected_parser, support_status)`
    so multi-width key dictionaries (`*_dict.nfc`), non-device Flipper lookup tables
    (`aid.nfc`, `nfc_nfca_signal_*.nfc`, `skylanders.nfc`), and all supported Flipper
    device types (including Type 4 Tag, DESFire, MIFARE Plus, ST25TB,
    Classic 2K, ISO14443-3A/3B/4B, and extended Type 2 silicon) are classified accurately.
    """
    text = raw.decode("utf-8", errors="replace")
    filetype = ""
    dev_type = ""
    ul_subtype = ""
    non_comment = 0
    key_hex_lines = 0

    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        non_comment += 1
        if re.fullmatch(r"[0-9A-Fa-f]{8}|[0-9A-Fa-f]{12}|[0-9A-Fa-f]{16}|[0-9A-Fa-f]{32}|[0-9A-Fa-f]{48}", line):
            key_hex_lines += 1
        elif line.startswith("Filetype:"):
            filetype = line.split(":", 1)[1].strip()
        elif line.startswith("Device type:"):
            dev_type = line.split(":", 1)[1].strip()
        elif line.startswith("NTAG/Ultralight type:"):
            ul_subtype = line.split(":", 1)[1].strip()

    if not filetype and non_comment > 0 and key_hex_lines == non_comment:
        return "parseMultiKeyDictionary (.dic/.keys/.farebotkeys)", "supported"

    if filetype and filetype.lower() != "flipper nfc device":
        if filetype.lower() in ("flipper emv resources", "flipper nfc resources", "flipper nfc test"):
            return "parseFlipperAuxiliaryResource (.nfc)", "supported"
        return "auxiliary_flipper_resource", "extended_pn532"

    dt_low = dev_type.lower()
    sub_low = ul_subtype.lower()
    if sub_low in UNMAPPED_FLIPPER_SUBTYPES:
        return "importFlipperNfc (.nfc)", "extended_pn532"
    if dt_low in SUPPORTED_FLIPPER_DEVICE_TYPES:
        return "importFlipperNfc (.nfc)", "supported"
    return "importFlipperNfc (.nfc)", "extended_pn532"


def parse_relaxed_json(raw: bytes) -> object:
    text = raw.decode("utf-8", errors="replace")
    try:
        return json.loads(text)
    except Exception:  # noqa: BLE001
        fixed = re.sub(
            r'"(?:\\.|[^"\\])*"|([,{]\s*)(-?\d+)(\s*:)',
            lambda m: f'{m.group(1)}"{m.group(2)}"{m.group(3)}' if m.group(2) is not None else m.group(0),
            text,
        )
        return json.loads(fixed)


def is_json_key_dictionary(raw: bytes) -> bool:
    try:
        obj = parse_relaxed_json(raw)
    except Exception:  # noqa: BLE001
        return False
    return isinstance(obj, dict) and "KeyType" in obj and "keys" in obj


def is_metrodroid_json(raw: bytes) -> bool:
    try:
        obj = parse_relaxed_json(raw)

    except Exception:  # noqa: BLE001
        return False
    if isinstance(obj, list):
        return bool(obj) and isinstance(obj[0], dict) and "text1" in obj[0]
    if not isinstance(obj, dict):
        return False
    return "tagId" in obj and any(
        k in obj
        for k in (
            "scannedAt",
            "mifareClassic",
            "mifareUltralight",
            "mifareDesfire",
            "iso7816",
            "cepasCompat",
            "felica",
        )
    )


def is_field532_native_json(raw: bytes) -> bool:
    if is_metrodroid_json(raw):
        return False
    try:
        obj = json.loads(raw.decode("utf-8"))
    except Exception:  # noqa: BLE001
        return False
    if isinstance(obj, list):
        return bool(obj) and isinstance(obj[0], dict) and "kind" in obj[0]
    if not isinstance(obj, dict):
        return False
    if obj.get("Created") == "proxmark3" or "FileType" in obj:
        return False
    return any(
        k in obj
        for k in ("schema", "pages", "sectors", "ndef_hex", "records", "desfire", "felica", "emv")
    )


# =============================================================================
# LOW-LEVEL BINARY / NDEF / FLIPPER BUILDERS
# =============================================================================


def encode_ndef_record(
    tnf: int,
    rec_type: bytes,
    payload: bytes,
    *,
    rec_id: bytes = b"",
    mb: bool = True,
    me: bool = True,
    cf: bool = False,
    force_long: bool = False,
) -> bytes:
    sr = (not force_long) and (len(payload) <= 255)
    il = len(rec_id) > 0
    flags = (
        (0x80 if mb else 0)
        | (0x40 if me else 0)
        | (0x20 if cf else 0)
        | (0x10 if sr else 0)
        | (0x08 if il else 0)
        | (tnf & 0x07)
    )
    out = bytearray([flags, len(rec_type)])
    if sr:
        out.append(len(payload))
    else:
        out.extend(struct.pack(">I", len(payload)))
    if il:
        out.append(len(rec_id))
    out.extend(rec_type)
    if il:
        out.extend(rec_id)
    out.extend(payload)
    return bytes(out)


def encode_ndef_message(
    records: list[tuple[int, bytes, bytes, bytes]],
    *,
    force_long: bool = False,
) -> bytes:
    chunks = []
    total = len(records)
    for idx, (tnf, rtype, payload, rid) in enumerate(records):
        chunks.append(
            encode_ndef_record(
                tnf,
                rtype,
                payload,
                rec_id=rid,
                mb=(idx == 0),
                me=(idx == total - 1),
                force_long=force_long,
            )
        )
    return b"".join(chunks)


def wrap_type2_tlv(
    ndef_bytes: bytes,
    *,
    prepend_lock_tlv: bool = False,
    trailing_hidden: bytes = b"",
) -> bytes:
    out = bytearray()
    if prepend_lock_tlv:
        out.extend(b"\x01\x03\xA0\x0C\x34")
    out.append(0x03)
    if len(ndef_bytes) < 0xFF:
        out.append(len(ndef_bytes))
    else:
        out.append(0xFF)
        out.extend(struct.pack(">H", len(ndef_bytes)))
    out.extend(ndef_bytes)
    out.append(0xFE)
    if trailing_hidden:
        out.extend(trailing_hidden)
    return bytes(out)


def build_type2_uid_pages(uid7: bytes, static_lock: bytes = b"\x00\x00") -> bytes:
    assert len(uid7) == 7
    bcc0 = 0x88 ^ uid7[0] ^ uid7[1] ^ uid7[2]
    bcc1 = uid7[3] ^ uid7[4] ^ uid7[5] ^ uid7[6]
    p0 = bytes([uid7[0], uid7[1], uid7[2], bcc0])
    p1 = bytes([uid7[3], uid7[4], uid7[5], uid7[6]])
    p2 = bytes([bcc1, 0x48, static_lock[0], static_lock[1]])
    return p0 + p1 + p2


def build_type2_binary(
    chip: str,
    uid7: bytes,
    user_payload: bytes,
    *,
    has_ndef_cc: bool = True,
    cc_override: bytes | None = None,
    static_lock: bytes = b"\x00\x00",
    dyn_lock: bytes = b"\x00\x00\x00\xBD",
    auth0: int = 0xFF,
    append_sig: bytes | None = None,
) -> bytes:
    spec = TYPE2_CHIPS[chip]
    total_pages = int(spec["total_pages"])
    buf = bytearray(total_pages * 4)
    buf[0:12] = build_type2_uid_pages(uid7, static_lock)

    if cc_override is not None:
        buf[12:16] = cc_override[:4]
    elif has_ndef_cc:
        buf[12:16] = bytes([0xE1, 0x10, int(spec["cc"]), 0x00])

    u_start = int(spec["user_start"]) * 4
    if chip in ("NTAG I2C Plus 2K", "NTAG I2C 2K"):
        sec0_cap = (225 - 4 + 1) * 4
        chunk0 = user_payload[:sec0_cap]
        buf[16 : 16 + len(chunk0)] = chunk0
        if len(user_payload) > sec0_cap:
            rem = user_payload[sec0_cap : sec0_cap + 256 * 4]
            buf[256 * 4 : 256 * 4 + len(rem)] = rem
        buf[232 * 4 : 233 * 4] = bytes([0x00, 0x00, 0xF8, 0x48])
        buf[233 * 4 : 234 * 4] = bytes([0x08, 0x01, 0x00, 0x00])
    else:
        u_end = (int(spec["user_end"]) + 1) * 4
        clipped = user_payload[: u_end - u_start]
        buf[u_start : u_start + len(clipped)] = clipped

    if spec["dyn_lock"] is not None:
        dp = int(spec["dyn_lock"]) * 4
        buf[dp : dp + 4] = dyn_lock[:4]
    if spec["cfg0"] is not None:
        cp = int(spec["cfg0"]) * 4
        buf[cp : cp + 4] = bytes([0x04, 0x00, 0x00, auth0 & 0xFF])
    if chip == "MIFARE Ultralight AES":
        # CFG1 at page 42: CMAC_PROT=1 (bit 5 = 0x20), VCTID=0x05 so 240B raw binary disambiguates vs NTAG 223 DNA
        buf[42 * 4 : 43 * 4] = bytes([0x20, 0x05, 0x00, 0x00])

    out = bytes(buf)
    if append_sig is not None:
        out += append_sig
    return out


def type2_binary_to_flipper_nfc(
    raw: bytes,
    chip: str,
    uid7: bytes,
    *,
    sig32: bytes | None = None,
    version_hex: str | None = None,
    counter0: int = 0,
) -> bytes:
    page_bytes = raw[:540] if (chip == "NTAG215" and len(raw) == 572) else raw
    if chip == "NTAG I2C Plus 2K" and len(raw) == 2080:
        page_bytes = raw[:2048]
    total_pages = len(page_bytes) // 4
    ver_map = {
        "MIFARE Ultralight Nano": "00 04 03 01 02 00 0B 03",
        "MIFARE Ultralight EV1 (48B)": "00 04 03 01 01 00 0B 03",
        "MIFARE Ultralight EV1 (128B)": "00 04 03 01 01 00 0E 03",
        "MIFARE Ultralight AES": "00 04 03 01 04 00 0F 03",
        "NTAG210": "00 04 04 01 01 00 0B 03",
        "NTAG210u": "00 04 04 01 02 00 0B 03",
        "NTAG212": "00 04 04 01 01 00 0E 03",
        "NTAG213": "00 04 04 02 01 00 0F 03",
        "NTAG213 TT": "00 04 04 02 03 00 0F 03",
        "NTAG213F": "00 04 04 04 01 00 0F 03",
        "NTAG215": "00 04 04 02 01 00 11 03",
        "NTAG216": "00 04 04 02 01 00 13 03",
        "NTAG216F": "00 04 04 04 01 00 13 03",
        "NTAG I2C 1K": "00 04 04 05 02 01 13 03",
        "NTAG I2C 2K": "00 04 04 05 02 01 15 03",
        "NTAG I2C Plus 1K": "00 04 04 05 02 02 13 03",
        "NTAG I2C Plus 2K": "00 04 04 05 02 02 15 03",
        "NTAG 223 DNA": "00 04 04 04 02 00 11 03",
        "NTAG 223 DNA StatusDetect": "00 04 04 06 02 00 11 03",
        "NTAG 224 DNA": "00 04 04 04 02 00 13 03",
        "NTAG 224 DNA StatusDetect": "00 04 04 06 02 00 13 03",
    }
    default_ver = ver_map.get(chip, "00 04 04 02 01 00 11 03")
    default_sig = bytes(48 if ("223" in chip or "224" in chip) else 32)
    lines = [
        "Filetype: Flipper NFC device",
        "Version: 4",
        "# Generated for Field532 PN532 NFC Test Corpus",
        "Device type: NTAG/Ultralight",
        f"UID: {fmt_hex(uid7)}",
        "ATQA: 00 44",
        "SAK: 00",
        "Data format version: 2",
        f"NTAG/Ultralight type: {chip}",
        f"Signature: {fmt_hex(sig32 or default_sig)}",
        f"Mifare version: {version_hex or default_ver}",
        f"Counter 0: {counter0}",
        "Tearing 0: 00",
        "Counter 1: 0",
        "Tearing 1: 00",
        "Counter 2: 0",
        "Tearing 2: 00",
        f"Pages total: {total_pages}",
        f"Pages read: {total_pages}",
    ]
    for p in range(total_pages):
        lines.append(f"Page {p}: {fmt_hex(page_bytes[p * 4 : (p + 1) * 4])}")
    lines.append("Failed authentication attempts: 0")
    return ("\n".join(lines) + "\n").encode("utf-8")


def build_mifare_block0(uid4: bytes, sak: int = 0x08, atqa_le: bytes = b"\x04\x00") -> bytes:
    assert len(uid4) == 4
    bcc = uid4[0] ^ uid4[1] ^ uid4[2] ^ uid4[3]
    return uid4 + bytes([bcc, sak]) + atqa_le + bytes.fromhex("0400626364656667")


def build_mifare_value_block(value: int, addr: int = 5) -> bytes:
    inv_val = (~value) & 0xFFFFFFFF
    uval = value & 0xFFFFFFFF
    inv_addr = (~addr) & 0xFF
    return struct.pack("<III4B", uval, inv_val, uval, addr, inv_addr, addr, inv_addr)


def build_mifare_trailer(
    key_a: bytes = bytes.fromhex("FFFFFFFFFFFF"),
    access_bits: bytes = bytes.fromhex("FF078069"),
    key_b: bytes = bytes.fromhex("FFFFFFFFFFFF"),
) -> bytes:
    return key_a[:6] + access_bits[:4] + key_b[:6]


def mifare_binary_to_flipper_nfc(
    raw: bytes,
    *,
    partial_unknown_sectors: set[int] | None = None,
) -> bytes:
    total_blocks = len(raw) // 16
    if total_blocks == 20:
        mfc_type, sak, atqa = "MINI", "09", "00 04"
    elif total_blocks == 128:
        mfc_type, sak, atqa = "2K", "08", "00 04"
    elif total_blocks >= 256:
        mfc_type, sak, atqa = "4K", "18", "00 02"
    else:
        mfc_type, sak, atqa = "1K", "08", "00 04"

    uid4 = raw[0:4]
    lines = [
        "Filetype: Flipper NFC device",
        "Version: 4",
        "# Generated for Field532 PN532 NFC Test Corpus",
        "Device type: Mifare Classic",
        f"UID: {fmt_hex(uid4)}",
        f"ATQA: {atqa}",
        f"SAK: {sak}",
        f"Mifare Classic type: {mfc_type}",
        "Data format version: 2",
    ]
    unknown_line = "?? " * 15 + "??"
    for blk in range(total_blocks):
        sec = blk // 4 if blk < 128 else 32 + (blk - 128) // 16
        if partial_unknown_sectors and sec in partial_unknown_sectors:
            lines.append(f"Block {blk}: {unknown_line}")
        else:
            lines.append(f"Block {blk}: {fmt_hex(raw[blk * 16 : (blk + 1) * 16])}")
    return ("\n".join(lines) + "\n").encode("utf-8")


def build_st25tb_flipper_nfc(
    uid8_le_or_msb: bytes,
    st_type: str,
    blocks: list[bytes],
    system_otp: bytes = b"\xFF\xFF\xFF\xFE",
) -> bytes:
    lines = [
        "Filetype: Flipper NFC device",
        "Version: 4",
        "# STMicroelectronics ISO 14443-2B SRx / ST25TB (PN532 InCommunicateThru Type B)",
        "Device type: ST25TB",
        f"UID: {fmt_hex(uid8_le_or_msb)}",
        "# ST25TB specific data",
        f"ST25TB Type: {st_type}",
    ]
    for idx, blk4 in enumerate(blocks):
        padded4 = blk4[:4].ljust(4, bytes([0xFF]))
        lines.append(f"Block {idx}: {fmt_hex(padded4)}")
    lines.append(f"System OTP Block: {fmt_hex(system_otp[:4])}")
    return ("\n".join(lines) + "\n").encode("utf-8")


def build_felica_flipper_nfc(
    idm8: bytes,
    pmm8: bytes,
    ic_type: str,
    systems: list[str],
    services_blocks: dict[str, list[tuple[int, bytes]]],
) -> bytes:
    lines = [
        "Filetype: Flipper NFC device",
        "Version: 4",
        "# Sony FeliCa JIS X 6319-4 (PN532 212/424 kbps)",
        "Device type: FeliCa",
        f"UID: {fmt_hex(idm8)}",
        "Data format version: 2",
        f"Manufacture id: {fmt_hex(idm8)}",
        f"Manufacture parameter: {fmt_hex(pmm8)}",
        f"IC Type: {ic_type}",
        f"System found: {len(systems)}",
    ]
    for idx, sc in enumerate(systems):
        lines.append(f"System {idx:02d}: {sc.upper()}")
    lines.append(f"Service found: {len(services_blocks)}")
    flat_blocks: list[tuple[str, int, bytes]] = []
    for s_idx, (svc_code, blks) in enumerate(services_blocks.items()):
        sc_u = svc_code.upper().zfill(4)
        ro = (int(sc_u, 16) & 1) == 1
        lines.append(
            f"Service {s_idx:03d}: | Code {sc_u} | Attrib. {sc_u[-2:]} | Public  | Random | "
            f"{'Read Only ' if ro else 'Read/Write'} |"
        )
        for b_idx, b16 in blks:
            flat_blocks.append((sc_u, b_idx, b16[:16].ljust(16, b"\x00")))
    lines.append(f"Public blocks read: {len(flat_blocks)}")
    for idx, (sc_u, b_idx, b16) in enumerate(flat_blocks):
        lines.append(
            f"Block {idx:04d}: | Service code {sc_u} | Block index {b_idx:02X} | Data: {fmt_hex(b16)} |"
        )
    return ("\n".join(lines) + "\n").encode("utf-8")


def build_type3_aib(nmaxb: int, ndef_len: int, rw_flag: int = 0x01, nbr: int = 4, nbw: int = 1) -> bytes:
    aib = bytearray(16)
    aib[0] = 0x10
    aib[1] = nbr
    aib[2] = nbw
    struct.pack_into(">H", aib, 3, nmaxb)
    aib[9] = 0x00
    aib[10] = rw_flag
    aib[11] = (ndef_len >> 16) & 0xFF
    aib[12] = (ndef_len >> 8) & 0xFF
    aib[13] = ndef_len & 0xFF
    chk = sum(aib[:14]) & 0xFFFF
    struct.pack_into(">H", aib, 14, chk)
    return bytes(aib)


def hkdf_sha256(ikm: bytes, salt: bytes, info: bytes, length: int) -> bytes:
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    okm = bytearray()
    prev = b""
    counter = 1
    while len(okm) < length:
        prev = hmac.new(prk, prev + info + bytes([counter]), hashlib.sha256).digest()
        okm.extend(prev)
        counter += 1
    return bytes(okm[:length])


def derive_bambu_sector_keys(uid: bytes) -> tuple[list[bytes], list[bytes]]:
    raw_a = hkdf_sha256(uid, BAMBU_HKDF_SALT, b"RFID-A\x00", 16 * 6)
    raw_b = hkdf_sha256(uid, BAMBU_HKDF_SALT, b"RFID-B\x00", 16 * 6)
    keys_a = [raw_a[i * 6 : (i + 1) * 6] for i in range(16)]
    keys_b = [raw_b[i * 6 : (i + 1) * 6] for i in range(16)]
    return keys_a, keys_b


# =============================================================================
# STEP 1: CONCURRENT REMOTE GITHUB HARVESTER (CURL / STDLIB FALLBACK)
# =============================================================================


def http_get_bytes(url: str, retries: int = 3, timeout: int = 45) -> bytes:
    gh_token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")

    if CURL_BIN:
        cmd = [
            CURL_BIN,
            "-fsSL",
            "--retry",
            str(max(1, retries - 1)),
            "--max-time",
            str(timeout),
            "-A",
            DEFAULT_USER_AGENT,
        ]
        if gh_token and ("api.github.com" in url or "github.com" in url):
            cmd.extend(["-H", f"Authorization: Bearer {gh_token}"])
        cmd.append(url)
        res = subprocess.run(cmd, capture_output=True, check=False)
        if res.returncode == 0 and res.stdout:
            return res.stdout

    last_err: Exception | None = None
    headers = {
        "User-Agent": DEFAULT_USER_AGENT,
        "Accept": "application/vnd.github+json, application/gzip, */*",
        "Connection": "close",
    }
    if gh_token and ("api.github.com" in url or "github.com" in url):
        headers["Authorization"] = f"Bearer {gh_token}"

    for attempt in range(1, retries + 1):
        try:
            req = urllib.request.Request(url, headers=headers)
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                chunks = []
                while True:
                    block = resp.read(65536)
                    if not block:
                        break
                    chunks.append(block)
                return b"".join(chunks)
        except Exception as exc:  # noqa: BLE001
            last_err = exc
            if attempt < retries:
                time.sleep(1.2 * attempt)
    raise RuntimeError(f"Failed to download {url} after {retries} attempts: {last_err}")


def fetch_via_explicit_paths(src: RemoteSource, max_per_source: int) -> list[tuple[str, bytes]]:
    paths = list(src.explicit_paths)
    if max_per_source > 0:
        paths = paths[:max_per_source]
    extracted: list[tuple[str, bytes]] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as sub_pool:
        fut_to_path = {
            sub_pool.submit(http_get_bytes, src.raw_file_url(rel), 2, 30): rel for rel in paths
        }
        for fut in concurrent.futures.as_completed(fut_to_path):
            rel = fut_to_path[fut]
            extracted.append((rel, fut.result()))
    extracted.sort(key=lambda item: item[0])
    return extracted


def fetch_via_tarball(src: RemoteSource, max_per_source: int) -> list[tuple[str, bytes]]:
    tar_bytes = http_get_bytes(src.tarball_url, retries=3, timeout=90)
    extracted: list[tuple[str, bytes]] = []
    with tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r:gz") as tf:
        for member in tf:
            if not member.isfile() or member.size <= 0 or member.size > 16 * 1024 * 1024:
                continue
            parts = member.name.split("/", 1)
            if len(parts) < 2:
                continue
            rel_in_repo = parts[1]
            if not src.matches(rel_in_repo):
                continue
            fobj = tf.extractfile(member)
            if fobj is None:
                continue
            extracted.append((rel_in_repo, fobj.read()))
            if max_per_source > 0 and len(extracted) >= max_per_source:
                break
    return extracted


def fetch_via_tree_raw(src: RemoteSource, max_per_source: int) -> list[tuple[str, bytes]]:
    tree_data = json.loads(http_get_bytes(src.tree_api_url, retries=2, timeout=25).decode("utf-8"))
    matched_paths = [
        item["path"]
        for item in tree_data.get("tree", [])
        if item.get("type") == "blob"
        and 0 < int(item.get("size", 1)) <= 16 * 1024 * 1024
        and src.matches(item["path"])
    ]
    if max_per_source > 0:
        matched_paths = matched_paths[:max_per_source]

    extracted: list[tuple[str, bytes]] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as sub_pool:
        fut_to_path = {
            sub_pool.submit(http_get_bytes, src.raw_file_url(rel), 2, 30): rel
            for rel in matched_paths
        }
        for fut in concurrent.futures.as_completed(fut_to_path):
            rel = fut_to_path[fut]
            extracted.append((rel, fut.result()))
    extracted.sort(key=lambda item: item[0])
    return extracted


def fetch_single_remote_source(
    src: RemoteSource,
    max_per_source: int,
) -> tuple[RemoteSource, list[tuple[str, bytes]], str | None]:
    try:
        if src.fetch_mode == "explicit_or_tree":
            if src.explicit_paths:
                try:
                    return src, fetch_via_explicit_paths(src, max_per_source), None
                except Exception:  # noqa: BLE001
                    pass
            try:
                return src, fetch_via_tree_raw(src, max_per_source), None
            except Exception:  # noqa: BLE001
                return src, fetch_via_tarball(src, max_per_source), None
        if src.fetch_mode == "tree_raw":
            try:
                return src, fetch_via_tree_raw(src, max_per_source), None
            except Exception:  # noqa: BLE001
                return src, fetch_via_tarball(src, max_per_source), None
        return src, fetch_via_tarball(src, max_per_source), None
    except Exception as exc:  # noqa: BLE001
        return src, [], str(exc)


def harvest_remote_sources(
    out_root: Path,
    manifest: CorpusManifest,
    selected_sources: Iterable[RemoteSource],
    *,
    max_per_source: int = 0,
    workers: int = 4,
) -> list[Path]:
    sources_list = list(selected_sources)
    saved_paths: list[Path] = []
    if not sources_list:
        return saved_paths

    print(
        f"[1/3] Harvesting {len(sources_list)} public PN532-capable NFC repositories "
        f"(workers={workers}, max_per_source={max_per_source or 'unlimited'})..."
    )
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        future_map = {
            pool.submit(fetch_single_remote_source, src, max_per_source): src
            for src in sources_list
        }
        for fut in concurrent.futures.as_completed(future_map):
            src, files, err = fut.result()
            if err:
                print(f"  [WARN] {src.key} ({src.repo}): {err}", file=sys.stderr)
                manifest.errors.append({"source": src.key, "repo": src.repo, "error": err})
                continue

            written_count = 0
            for rel_in_repo, payload in files:
                safe_rel = Path("remote") / src.key / sanitize_rel_path(rel_in_repo)
                low_sfx = safe_rel.suffix.lower()
                support_status = "supported"

                if low_sfx in (".json", ".pm3json", ".mdjson", ".keyjson"):
                    if is_json_key_dictionary(payload):
                        safe_rel = safe_rel.with_suffix(".keyjson")
                    elif is_metrodroid_json(payload):
                        safe_rel = safe_rel.with_suffix(".mdjson")
                    elif not is_field532_native_json(payload):
                        safe_rel = safe_rel.with_suffix(".pm3json")
                    support_status = "supported"

                route = classify_field532_route(safe_rel.name)
                if low_sfx == ".nfc":
                    route, support_status = inspect_flipper_nfc_payload(payload)
                elif low_sfx in (".dic", ".keys", ".farebotkeys"):
                    support_status = "supported"
                elif low_sfx == ".picopass":
                    route = "importPicopass (.picopass)"
                    support_status = "supported"
                elif low_sfx in (".mct", ".eml"):
                    route = "importMctOrEml (.mct/.eml)"
                    support_status = "supported"
                elif low_sfx == ".txt":
                    if b"+Sector:" in payload:
                        safe_rel = safe_rel.with_suffix(".mct")
                        route = "importMctOrEml (.mct/.eml)"
                        support_status = "supported"
                    else:
                        support_status = "extended_pn532"
                elif low_sfx == ".trace":
                    route = "importProxmarkTrace (.trace)"
                    support_status = "supported"
                elif low_sfx == ".dfc":
                    route = "importDesfireDfc (.dfc)"
                    support_status = "supported"

                written = manifest.write_file(
                    out_root,
                    safe_rel,
                    payload,
                    source=f"github:{src.repo}@{src.branch}",
                    category=src.category,
                    expected_parser=route,
                    support_status=support_status,
                    pn532_rf_mode=src.pn532_rf_mode,
                )
                if written is not None:
                    saved_paths.append(written)
                    written_count += 1
            print(f"  [OK] {src.key:<24} -> {written_count:>4} files ({src.repo})")
    return saved_paths


def reclassify_existing_remote_files(out_root: Path, manifest: CorpusManifest) -> list[Path]:
    """Re-index existing `remote/` files on disk without network downloads."""
    remote_root = out_root / "remote"
    if not remote_root.exists():
        return []
    src_by_key = {s.key: s for s in REMOTE_SOURCES}
    saved_paths: list[Path] = []
    all_remote = sorted(p for p in remote_root.rglob("*") if p.is_file())
    print(f"[1/3] Re-classifying {len(all_remote):,} existing on-disk remote files under {remote_root}...")

    for disk_path in all_remote:
        rel = disk_path.relative_to(out_root)
        parts = rel.parts
        src_key = parts[1] if len(parts) >= 2 else "local_remote"
        src_obj = src_by_key.get(src_key)
        payload = disk_path.read_bytes()
        safe_rel = rel
        low_sfx = safe_rel.suffix.lower()
        support_status = "supported"

        if low_sfx in (".json", ".pm3json", ".mdjson", ".keyjson"):
            if is_json_key_dictionary(payload):
                safe_rel = safe_rel.with_suffix(".keyjson")
            elif is_metrodroid_json(payload):
                safe_rel = safe_rel.with_suffix(".mdjson")
            elif not is_field532_native_json(payload):
                safe_rel = safe_rel.with_suffix(".pm3json")
            if safe_rel != rel and disk_path.exists():
                disk_path.unlink()

        route = classify_field532_route(safe_rel.name)
        if low_sfx == ".nfc":
            route, support_status = inspect_flipper_nfc_payload(payload)
        elif low_sfx in (".dic", ".keys", ".farebotkeys"):
            support_status = "supported"
        elif low_sfx == ".picopass":
            route = "importPicopass (.picopass)"
            support_status = "supported"
        elif low_sfx in (".mct", ".eml"):
            route = "importMctOrEml (.mct/.eml)"
            support_status = "supported"
        elif low_sfx == ".txt":
            if b"+Sector:" in payload:
                safe_rel = safe_rel.with_suffix(".mct")
                route = "importMctOrEml (.mct/.eml)"
                support_status = "supported"
                if safe_rel != rel and disk_path.exists():
                    disk_path.unlink()
            else:
                support_status = "extended_pn532"
        elif low_sfx == ".trace":
            route = "importProxmarkTrace (.trace)"
            support_status = "supported"
        elif low_sfx == ".dfc":
            route = "importDesfireDfc (.dfc)"
            support_status = "supported"

        written = manifest.write_file(
            out_root,
            safe_rel,
            payload,
            source=f"github:{src_obj.repo}@{src_obj.branch}" if src_obj else f"local:{src_key}",
            category=src_obj.category if src_obj else "reclassified_remote",
            expected_parser=route,
            support_status=support_status,
            pn532_rf_mode=src_obj.pn532_rf_mode if src_obj else "ISO14443-A (106-848 kbps)",
        )
        if written is not None:
            saved_paths.append(written)
        else:
            stale_full = out_root / safe_rel
            if stale_full.exists():
                stale_full.unlink()
    return saved_paths


# =============================================================================
# STEP 2: CROSS-COMPILER (PROXMARK3, METRODROID, MCT/EML, OPENPRINTTAG, BUNDLES)
# =============================================================================


def normalize_hex_tokens(hex_field: str, expected_bytes: int) -> bytes | None:
    tokens = hex_field.strip().split()
    if len(tokens) == expected_bytes and all(
        1 <= len(t) <= 2 and all(c in "0123456789ABCDEFabcdef?" for c in t) for t in tokens
    ):
        padded = "".join(t.replace("?", "0").zfill(2) for t in tokens)
        return bytes.fromhex(padded)
    compact = re.sub(r"[^0-9A-Fa-f]", "", hex_field.replace("?", "0"))
    if len(compact) == expected_bytes * 2:
        return bytes.fromhex(compact)
    return None


def parse_flipper_nfc_to_binary(text: str) -> tuple[str, bytes] | None:
    pages: dict[int, bytes] = {}
    blocks: dict[int, bytes] = {}
    sig_bytes: bytes | None = None
    device_type = ""
    mfc_type = ""
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("Device type:"):
            device_type = line.split(":", 1)[1].strip().lower()
        elif line.startswith("Mifare Classic type:"):
            mfc_type = line.split(":", 1)[1].strip().upper()
        elif line.startswith("Signature:"):
            sig_rhs = line.split(":", 1)[1]
            sig_bytes = normalize_hex_tokens(sig_rhs, 48) or normalize_hex_tokens(sig_rhs, 32)
        elif line.startswith("Page "):
            m = re.match(r"^Page\s+(\d+):\s*(.+)$", line)
            if m:
                p4 = normalize_hex_tokens(m.group(2), 4)
                if p4 is not None:
                    pages[int(m.group(1))] = p4
        elif line.startswith("Block ") and device_type not in ("felica", "st25tb"):
            m = re.match(r"^Block\s+(\d+):\s*(.+)$", line)
            if m:
                b16 = normalize_hex_tokens(m.group(2), 16)
                if b16 is not None:
                    blocks[int(m.group(1))] = b16

    if blocks:
        max_blk = max(blocks)
        if mfc_type == "4K" or max_blk >= 128:
            total_blks = 256
        elif mfc_type == "2K" or max_blk >= 64:
            total_blks = 128
        elif mfc_type == "MINI" or (len(blocks) <= 20 and max_blk <= 19):
            total_blks = 20
        else:
            total_blks = 64
        out = bytearray(total_blks * 16)
        for idx, b16 in blocks.items():
            if 0 <= idx < total_blks:
                out[idx * 16 : (idx + 1) * 16] = b16
        return ".mfd", bytes(out)

    if pages:
        max_pg = max(pages)
        total_pgs = max_pg + 1
        out = bytearray(total_pgs * 4)
        for idx, p4 in pages.items():
            out[idx * 4 : (idx + 1) * 4] = p4
        if total_pgs == 135 and sig_bytes is not None and len(sig_bytes) == 32:
            return ".bin", bytes(out) + sig_bytes
        return ".bin", bytes(out)

    return None


def convert_proxmark_json(
    raw: bytes,
    stem_hint: str = "",
) -> list[tuple[str, bytes, str, str, str]]:
    """
    Convert a Proxmark3 JSON dump into `(ext, payload, route, support_status, rf_mode)` tuples.
    Correctly distinguishes ISO 14443-2B ST25TB (`FileType: 14b*`), PicoPass (`iclass`),
    MIFARE Classic/Ultralight (`blocks`), and DESFire (`mfdes`).
    """
    try:
        obj = json.loads(raw.decode("utf-8", errors="replace"))
    except Exception:  # noqa: BLE001
        return []
    if not isinstance(obj, dict):
        return []

    outputs: list[tuple[str, bytes, str, str, str]] = []
    filetype = str(obj.get("FileType", "")).lower()
    blocks = obj.get("blocks")
    card_info = obj.get("Card", {}) if isinstance(obj.get("Card"), dict) else {}

    # 1. ISO 14443-2B ST25TB / SRIX4K / SRI512 4-byte block dumps
    if "14b" in filetype and isinstance(blocks, dict) and blocks:
        parsed_4b: dict[int, bytes] = {}
        for k, v in blocks.items():
            if str(k).isdigit() and isinstance(v, str):
                hx = re.sub(r"[^0-9A-Fa-f]", "", v.replace("?", "F"))
                if len(hx) == 8:
                    parsed_4b[int(k)] = bytes.fromhex(hx)
        if parsed_4b:
            m_uid = re.search(r"([0-9A-Fa-f]{16})", stem_hint)
            uid8 = bytes.fromhex(m_uid.group(1)) if m_uid else bytes.fromhex("D0021F673CB26556")
            max_idx = max(parsed_4b)
            if max_idx >= 127:
                num_user_blks, st_type = 128, "X4K"
            elif max_idx >= 63:
                num_user_blks, st_type = 64, "2K"
            else:
                num_user_blks, st_type = 16, "X512"
            blk_list = [parsed_4b.get(i, b"\xFF\xFF\xFF\xFF") for i in range(num_user_blks)]
            otp_blk = parsed_4b.get(num_user_blks, parsed_4b.get(255, b"\xFF\xFF\xFF\xFE"))
            st_nfc = build_st25tb_flipper_nfc(uid8, st_type, blk_list, otp_blk)
            st_bin = b"".join(blk_list) + otp_blk
            outputs.append(
                (
                    "_st25tb.nfc",
                    st_nfc,
                    "importFlipperNfc (.nfc)",
                    "supported",
                    "ISO14443-2B ST25TB (InCommunicateThru)",
                )
            )
            outputs.append(
                (
                    "_st25tb.bin",
                    st_bin,
                    "importRawBinary (.bin/.mfd)",
                    "supported",
                    "ISO14443-2B ST25TB (InCommunicateThru)",
                )
            )
            v2_st = {
                "schema": "field532-tag-dump-v2",
                "schema_version": 2,
                "protocol": "ISO14443-B",
                "chip": f"STMicroelectronics ST25TB ({st_type})",
                "family": "st25tb",
                "uid": fmt_hex(uid8),
                "uid_compact": uid8.hex().upper(),
                "user_bytes": num_user_blks * 4,
                "records": [],
                "pages": [],
                "sectors": [],
                "st25tb": {
                    "st25tb_type": st_type,
                    "block_count": num_user_blks,
                    "system_otp_hex": fmt_hex(otp_blk),
                    "blocks_hex": [fmt_hex(b) for b in blk_list],
                },
                "proxmark3_raw": obj,
            }
            outputs.append(
                (
                    "_st25tb_v2.json",
                    json.dumps(v2_st, indent=2).encode("utf-8"),
                    "importTagJson (.json/.pm3json/.mdjson)",
                    "supported",
                    "ISO14443-2B ST25TB (InCommunicateThru)",
                )
            )
            return outputs

    # 2. HID PicoPass / iCLASS 8-byte block dumps (dual ISO 15693-2 / ISO 14443B-2 BPSK silicon)
    if "iclass" in filetype and isinstance(blocks, dict) and blocks:
        parsed_8b: dict[int, bytes] = {}
        for k, v in blocks.items():
            if str(k).isdigit() and isinstance(v, str):
                hx = re.sub(r"[^0-9A-Fa-f]", "", v.replace("?", "F"))
                if len(hx) == 16:
                    parsed_8b[int(k)] = bytes.fromhex(hx)
        if parsed_8b:
            csn_hex = re.sub(r"[^0-9A-Fa-f]", "", str(card_info.get("CSN", "")))
            csn8 = bytes.fromhex(csn_hex[:16]) if len(csn_hex) >= 16 else parsed_8b.get(0, bytes(8))
            p_lines = [
                "Filetype: Flipper Picopass device",
                "Version: 1",
                "# PicoPass / iCLASS (supports ISO 14443B-2 106 kbps BPSK via PN532 InCommunicateThru)",
            ]
            max_idx = max(parsed_8b)
            for idx in range(max_idx + 1):
                b8 = parsed_8b.get(idx, b"\xFF" * 8)
                p_lines.append(f"Block {idx}: {fmt_hex(b8)}")
            outputs.append(
                (
                    ".picopass",
                    ("\n".join(p_lines) + "\n").encode("utf-8"),
                    "importPicopass (.picopass)",
                    "supported",
                    "ISO14443-2B PicoPass BPSK (InCommunicateThru)",
                )
            )
            v2_ic = {
                "schema": "field532-tag-dump-v2",
                "schema_version": 2,
                "protocol": "ISO14443-B",
                "chip": "HID PicoPass / iCLASS 2KS (14443B-2 Mode)",
                "family": "picopass",
                "uid": fmt_hex(csn8),
                "uid_compact": csn8.hex().upper(),
                "records": [],
                "pages": [],
                "sectors": [],
                "picopass": {
                    "csn_hex": fmt_hex(csn8),
                    "block_count": max_idx + 1,
                    "blocks_hex": [fmt_hex(parsed_8b.get(i, b"\xFF" * 8)) for i in range(max_idx + 1)],
                },
                "proxmark3_raw": obj,
            }
            outputs.append(
                (
                    "_picopass_v2.json",
                    json.dumps(v2_ic, indent=2).encode("utf-8"),
                    "importTagJson (.json/.pm3json/.mdjson)",
                    "supported",
                    "ISO14443-2B PicoPass BPSK (InCommunicateThru)",
                )
            )
            return outputs

    # 3. Type A MIFARE Classic (16B blocks) & Type 2 NTAG/Ultralight (4B pages)
    if isinstance(blocks, dict) and blocks:
        parsed_blocks: dict[int, bytes] = {}
        for k, v in blocks.items():
            if not str(k).isdigit() or not isinstance(v, str):
                continue
            hx = re.sub(r"[^0-9A-Fa-f]", "", v.replace("?", "0"))
            if len(hx) in (8, 32):
                parsed_blocks[int(k)] = bytes.fromhex(hx)

        if parsed_blocks:
            sample_len = len(next(iter(parsed_blocks.values())))
            max_idx = max(parsed_blocks)
            if sample_len == 16:
                if max_idx >= 128:
                    total_blks, st = 256, "supported"
                elif max_idx >= 64:
                    total_blks, st = 128, "supported"
                elif max_idx <= 19:
                    total_blks, st = 20, "supported"
                else:
                    total_blks, st = 64, "supported"
                buf = bytearray(total_blks * 16)
                for idx, b16 in parsed_blocks.items():
                    if idx < total_blks and len(b16) == 16:
                        buf[idx * 16 : (idx + 1) * 16] = b16
                raw_mfd = bytes(buf)
                outputs.append(
                    (".mfd", raw_mfd, "importRawBinary (.bin/.mfd)", st, "ISO14443-A MIFARE Classic")
                )
                outputs.append(
                    (
                        ".nfc",
                        mifare_binary_to_flipper_nfc(raw_mfd),
                        "importFlipperNfc (.nfc)",
                        st,
                        "ISO14443-A MIFARE Classic",
                    )
                )
            elif sample_len == 4:
                total_pgs = max_idx + 1
                buf = bytearray(total_pgs * 4)
                for idx, p4 in parsed_blocks.items():
                    if len(p4) == 4:
                        buf[idx * 4 : (idx + 1) * 4] = p4
                raw_bin = bytes(buf)
                uid_hex = re.sub(r"[^0-9A-Fa-f]", "", str(card_info.get("UID", "")))
                uid7 = (
                    bytes.fromhex(uid_hex[:14])
                    if len(uid_hex) >= 14
                    else (raw_bin[0:3] + raw_bin[4:8])
                )
                chip_by_pgs = {
                    16: "MIFARE Ultralight",
                    20: "NTAG210",
                    41: "NTAG212",
                    42: "NTAG203",
                    45: "NTAG213",
                    48: "MIFARE Ultralight C",
                    60: "NTAG 223 DNA",
                    76: "NTAG 224 DNA",
                    135: "NTAG215",
                    231: "NTAG216",
                    256: "NTAG I2C Plus 1K",
                    512: "NTAG I2C Plus 2K",
                }
                chip = chip_by_pgs.get(total_pgs, "NTAG216" if total_pgs > 135 else "NTAG215")
                outputs.append(
                    (".bin", raw_bin, "importRawBinary (.bin/.mfd)", "supported", "ISO14443-A Type 2")
                )
                if len(uid7) == 7:
                    outputs.append(
                        (
                            ".nfc",
                            type2_binary_to_flipper_nfc(raw_bin, chip, uid7),
                            "importFlipperNfc (.nfc)",
                            "supported",
                            "ISO14443-A Type 2",
                        )
                    )
        return outputs

    # 4. DESFire & ISO 14443-4A/4B Smartcard JSON dumps
    uid_str = str(card_info.get("UID", obj.get("UID", "04112233445566")))
    uid_clean = re.sub(r"[^0-9A-Fa-f]", "", uid_str)
    if uid_clean and len(uid_clean) % 2 == 0:
        uid_bytes = bytes.fromhex(uid_clean)
        is_14b = "14b" in filetype
        is_desfire = "mfdes" in filetype or "desfire" in json.dumps(card_info).lower()
        v2_obj: dict[str, object] = {
            "schema": "field532-tag-dump-v2",
            "schema_version": 2,
            "protocol": "ISO14443-B" if is_14b else "ISO14443-4A",
            "chip": (
                "MIFARE DESFire EV1"
                if is_desfire
                else ("ISO14443-4B Smartcard" if is_14b else "Proxmark3 Imported Card")
            ),
            "family": "desfire" if is_desfire else "type4",
            "uid": fmt_hex(uid_bytes),
            "uid_compact": uid_clean.upper(),
            "atqa": "03 44" if is_desfire else "",
            "sak": "0x20" if is_desfire else "",
            "records": [],
            "pages": [],
            "sectors": [],
            "desfire": obj if is_desfire else None,
            "proxmark3_raw": obj,
        }
        outputs.append(
            (
                ".json",
                json.dumps(v2_obj, indent=2).encode("utf-8"),
                "importTagJson (.json/.pm3json/.mdjson)",
                "supported",
                "ISO14443-4B ISO-DEP" if is_14b else "ISO14443-4A ISO-DEP",
            )
        )
    return outputs


def convert_metrodroid_json(
    raw: bytes,
    stem_hint: str = "",
) -> list[tuple[str, bytes, str, str, str]]:
    """
    Cross-compile Metrodroid worldwide transit/smartcard JSON fixtures (FeliCa,
    DESFire, Calypso, CEPAS 14443-4B, Korea T-money KS X 6924, Android HCE,
    MIFARE Classic, and MIFARE Ultralight/Troika) into Field532 `.nfc`, `.bin`/`.mfd`,
    and lossless `field532-tag-dump-v2` `.json` files.
    """
    try:
        obj = parse_relaxed_json(raw)
    except Exception:  # noqa: BLE001
        return []
    if not isinstance(obj, dict) or "tagId" not in obj:
        return []

    outputs: list[tuple[str, bytes, str, str, str]] = []
    uid_clean = re.sub(r"[^0-9A-Fa-f]", "", str(obj.get("tagId", "")))
    if len(uid_clean) % 2 == 1:
        uid_clean = "0" + uid_clean
    uid_bytes = bytes.fromhex(uid_clean) if uid_clean else bytes.fromhex("04112233445566")

    # 1. Sony FeliCa (Lite NDEF, Suica, Hong Kong Octopus 0x8008, etc.)
    if isinstance(obj.get("felica"), dict):
        f_obj = obj["felica"]
        idm8 = (uid_bytes + bytes(8))[:8]
        pmm_str = re.sub(r"[^0-9A-Fa-f]", "", str(f_obj.get("pMm") or ""))
        pmm8 = bytes.fromhex(pmm_str[:16]) if len(pmm_str) >= 16 else bytes.fromhex("00F1000000014300")
        systems_dict = f_obj.get("systems") if isinstance(f_obj.get("systems"), dict) else {}
        sys_codes: list[str] = []
        svc_blocks: dict[str, list[tuple[int, bytes]]] = {}
        for sys_dec, sys_val in systems_dict.items():
            sc_hex = f"{int(sys_dec):04X}" if str(sys_dec).isdigit() else str(sys_dec).upper().zfill(4)
            sys_codes.append(sc_hex)
            svcs = sys_val.get("services") if isinstance(sys_val, dict) else {}
            if isinstance(svcs, dict):
                for svc_dec, svc_val in svcs.items():
                    svc_hex = (
                        f"{int(svc_dec):04X}"
                        if str(svc_dec).isdigit()
                        else str(svc_dec).upper().zfill(4)
                    )
                    bmap = svc_val.get("blocksMap") if isinstance(svc_val, dict) else None
                    blist = svc_val.get("blocks") if isinstance(svc_val, dict) else None
                    if isinstance(bmap, dict):
                        for blk_k, blk_v in sorted(bmap.items(), key=lambda kv: int(kv[0]) if str(kv[0]).isdigit() else 0):
                            data_hex = re.sub(
                                r"[^0-9A-Fa-f]",
                                "",
                                str(blk_v.get("data", "") if isinstance(blk_v, dict) else blk_v),
                            )
                            if len(data_hex) >= 32:
                                svc_blocks.setdefault(svc_hex, []).append(
                                    (int(blk_k) if str(blk_k).isdigit() else 0, bytes.fromhex(data_hex[:32]))
                                )
                    elif isinstance(blist, list):
                        for b_idx, blk_v in enumerate(blist):
                            data_hex = re.sub(
                                r"[^0-9A-Fa-f]",
                                "",
                                str(blk_v.get("data", "") if isinstance(blk_v, dict) else blk_v),
                            )
                            if len(data_hex) >= 32:
                                svc_blocks.setdefault(svc_hex, []).append(
                                    (b_idx, bytes.fromhex(data_hex[:32]))
                                )
        if not sys_codes:
            sys_codes = ["12FC"]
        ic_label = (
            "FeliCa Lite RC-S965"
            if "88B4" in sys_codes
            else "Hong Kong Octopus FeliCa (System 8008)"
            if "8008" in sys_codes
            else "FeliCa Transit / Smartcard"
        )
        flp_nfc = build_felica_flipper_nfc(idm8, pmm8, ic_label, sys_codes, svc_blocks)
        outputs.append(
            (
                "_felica.nfc",
                flp_nfc,
                "importFlipperNfc (.nfc)",
                "supported",
                "FeliCa JIS X 6319-4 (212/424 kbps)",
            )
        )
        return outputs

    # 2. MIFARE Ultralight / EV1 (e.g. Moscow Troika, Helsinki HSL UL)
    if isinstance(obj.get("mifareUltralight"), dict):
        ul = obj["mifareUltralight"]
        pages_raw = ul.get("pages") if isinstance(ul.get("pages"), list) else []
        page_chunks: list[bytes] = []
        for pg in pages_raw:
            dh = re.sub(r"[^0-9A-Fa-f]", "", str(pg.get("data", "") if isinstance(pg, dict) else pg))
            page_chunks.append(bytes.fromhex(dh[:8]) if len(dh) >= 8 else bytes(4))
        if page_chunks:
            raw_bin = b"".join(page_chunks)
            uid7 = (uid_bytes + bytes(7))[:7]
            chip_by_pgs = {
                16: "MIFARE Ultralight",
                20: "MIFARE Ultralight EV1 (48B)",
                41: "MIFARE Ultralight EV1 (128B)",
                45: "NTAG213",
                48: "MIFARE Ultralight C",
                135: "NTAG215",
                231: "NTAG216",
            }
            chip = chip_by_pgs.get(len(page_chunks), "MIFARE Ultralight")
            if len(raw_bin) in (64, 80, 164, 168, 180, 192, 240, 304, 540, 924):
                outputs.append(
                    (
                        "_ul.bin",
                        raw_bin,
                        "importRawBinary (.bin/.mfd)",
                        "supported",
                        "ISO14443-A Type 2",
                    )
                )
            outputs.append(
                (
                    "_ul.nfc",
                    type2_binary_to_flipper_nfc(raw_bin, chip, uid7),
                    "importFlipperNfc (.nfc)",
                    "supported",
                    "ISO14443-A Type 2",
                )
            )
        return outputs

    # 3. MIFARE Classic (including partial/unauthorized sector transit dumps)
    if isinstance(obj.get("mifareClassic"), dict):
        mc = obj["mifareClassic"]
        secs = mc.get("sectors") if isinstance(mc.get("sectors"), list) else []
        if secs:
            total_blks = 256 if len(secs) > 32 else (128 if len(secs) > 16 else (20 if len(secs) <= 5 else 64))
            buf = bytearray(total_blks * 16)
            unknown_secs: set[int] = set()
            for s_idx, sec in enumerate(secs):
                first_blk = s_idx * 4 if s_idx < 32 else 128 + (s_idx - 32) * 16
                blks = sec.get("blocks") if isinstance(sec, dict) and isinstance(sec.get("blocks"), list) else []
                if not blks or (isinstance(sec, dict) and sec.get("type") in ("unauthorized", "invalid")):
                    unknown_secs.add(s_idx)
                    continue
                for b_off, b_hex in enumerate(blks):
                    hx = re.sub(r"[^0-9A-Fa-f]", "", str(b_hex))
                    if len(hx) >= 32 and (first_blk + b_off) < total_blks:
                        buf[(first_blk + b_off) * 16 : (first_blk + b_off + 1) * 16] = bytes.fromhex(hx[:32])
            st = "supported"
            if not unknown_secs:
                outputs.append(
                    ("_mfc.mfd", bytes(buf), "importRawBinary (.bin/.mfd)", st, "ISO14443-A MIFARE Classic")
                )
            outputs.append(
                (
                    "_mfc.nfc",
                    mifare_binary_to_flipper_nfc(bytes(buf), partial_unknown_sectors=unknown_secs or None),
                    "importFlipperNfc (.nfc)",
                    st,
                    "ISO14443-A MIFARE Classic",
                )
            )
        return outputs

    # 4. MIFARE DESFire Transit Cards (ORCA, Clipper, Sydney Opal, Helsinki HSL, HOLO, Selecta)
    if isinstance(obj.get("mifareDesfire"), dict):
        df = obj["mifareDesfire"]
        apps_raw = df.get("applications") if isinstance(df.get("applications"), dict) else {}
        app_list = []
        aid_tokens = []
        for aid_key, app_val in apps_raw.items():
            aid_int = int(aid_key) if str(aid_key).isdigit() else int(str(aid_key), 16)
            aid_hex = f"{aid_int:06X}"
            aid_bytes = bytes.fromhex(aid_hex)
            aid_tokens.append(fmt_hex(aid_bytes))
            files_raw = app_val.get("files") if isinstance(app_val, dict) and isinstance(app_val.get("files"), dict) else {}
            f_entries = []
            for fid_k, f_val in files_raw.items():
                if not isinstance(f_val, dict):
                    continue
                f_entries.append(
                    {
                        "file_id": int(fid_k) if str(fid_k).isdigit() else 0,
                        "settings_hex": str(f_val.get("settings") or ""),
                        "data_hex": str(f_val.get("data") or ""),
                        "unauthorized": bool(f_val.get("isUnauthorized")),
                    }
                )
            app_list.append({"aid": aid_hex, "files": f_entries})

        manuf_hex = re.sub(r"[^0-9A-Fa-f]", "", str(df.get("manufacturingData") or ""))
        picc_ver = (
            fmt_hex(bytes.fromhex(manuf_hex[:56]))
            if len(manuf_hex) >= 56
            else "04 01 01 01 00 18 05 04 01 01 01 04 18 05 " + fmt_hex((uid_bytes + bytes(14))[:14])
        )
        flp_df_lines = [
            "Filetype: Flipper NFC device",
            "Version: 4",
            f"# Cross-compiled Metrodroid DESFire transit dump ({stem_hint})",
            "Device type: Mifare DESFire",
            f"UID: {fmt_hex(uid_bytes)}",
            "ATQA: 03 44",
            "SAK: 20",
            "# ISO14443-4A specific data",
            "T0: 75",
            "TA(1): 77",
            "TB(1): 81",
            "TC(1): 02",
            "T1...Tk: 80",
            "# Mifare DESFire specific data",
            f"PICC Version: {picc_ver}",
            f"Application Count: {len(app_list)}",
        ]
        if aid_tokens:
            flp_df_lines.append(f"Application IDs: {' '.join(aid_tokens)}")
        outputs.append(
            (
                "_desfire.nfc",
                ("\n".join(flp_df_lines) + "\n").encode("utf-8"),
                "importFlipperNfc (.nfc)",
                "supported",
                "ISO14443-4A MIFARE DESFire ISO-DEP",
            )
        )

        v2_df = {
            "schema": "field532-tag-dump-v2",
            "schema_version": 2,
            "protocol": "ISO14443-4A",
            "chip": "MIFARE DESFire Transit Card",
            "family": "desfire",
            "uid": fmt_hex(uid_bytes),
            "uid_compact": uid_bytes.hex().upper(),
            "atqa": "03 44",
            "sak": "0x20",
            "records": [],
            "pages": [],
            "sectors": [],
            "desfire": {"manufacturing_hex": manuf_hex, "applications": app_list},
            "metrodroid_raw": obj,
        }
        outputs.append(
            (
                "_desfire_v2.json",
                json.dumps(v2_df, indent=2).encode("utf-8"),
                "importTagJson (.json/.pm3json/.mdjson)",
                "supported",
                "ISO14443-4A MIFARE DESFire ISO-DEP",
            )
        )
        return outputs

    # 5. ISO 7816-4 / ISO 14443-4A & 14443-4B (Singapore CEPAS, Calypso MOBIB, Korea T-money KS X 6924, Android HCE)
    if "iso7816" in obj or "cepasCompat" in obj:
        iso_obj = obj.get("iso7816") if isinstance(obj.get("iso7816"), dict) else {}
        apps = iso_obj.get("applications") if isinstance(iso_obj.get("applications"), list) else []
        app_types = [str(a[0]).lower() for a in apps if isinstance(a, list) and a]
        is_cepas = "cepasCompat" in obj or "cepas" in app_types
        is_calypso = "calypso" in app_types
        is_tmoney = "ksx6924" in app_types
        is_hce = "androidhce" in app_types

        protocol = "ISO14443-B" if is_cepas else "ISO14443-4A"
        chip_name = (
            "Singapore CEPAS (EZ-Link / NETS ISO 14443-4B)"
            if is_cepas
            else "Calypso Transit Smartcard (MOBIB / Navigo)"
            if is_calypso
            else "Korea T-money (KS X 6924 ISO 14443-4A)"
            if is_tmoney
            else "Android Host Card Emulation (HCE)"
            if is_hce
            else "ISO 7816-4 Contactless Smartcard"
        )
        rf_mode = "ISO14443-4B ISO-DEP" if is_cepas else "ISO14443-4A ISO-DEP"
        v2_iso = {
            "schema": "field532-tag-dump-v2",
            "schema_version": 2,
            "protocol": protocol,
            "chip": chip_name,
            "family": "type4",
            "uid": fmt_hex(uid_bytes),
            "uid_compact": uid_bytes.hex().upper(),
            "records": [],
            "pages": [],
            "sectors": [],
            "iso7816_transit": {
                "detected_profiles": app_types or (["cepas_legacy"] if is_cepas else []),
                "iso7816": iso_obj,
                "cepas_compat": obj.get("cepasCompat"),
            },
            "metrodroid_raw": obj,
        }
        outputs.append(
            (
                "_iso7816_v2.json",
                json.dumps(v2_iso, indent=2).encode("utf-8"),
                "importTagJson (.json/.pm3json/.mdjson)",
                "supported",
                rf_mode,
            )
        )
    return outputs


def convert_downloaded_dumps(
    out_root: Path,
    manifest: CorpusManifest,
    downloaded_paths: list[Path],
) -> None:
    print("[2/3] Cross-compiling Proxmark3, Metrodroid, MCT/EML, OpenPrintTag & multi-tag bundles...")
    converted_count = 0
    amiibo_572_slots: list[bytes] = []

    for path in downloaded_paths:
        low_name = path.name.lower()
        rel_stem = path.relative_to(out_root)

        if low_name.endswith(".pm3json") and not is_json_key_dictionary(path.read_bytes()):
            for ext, payload, route, st, rf in convert_proxmark_json(path.read_bytes(), path.stem):
                sub_dir = "extended_pn532/proxmark3" if st == "extended_pn532" else "proxmark3"
                target = Path("converted") / sub_dir / rel_stem.parent.name / (path.stem + ext)
                if manifest.write_file(
                    out_root,
                    target,
                    payload,
                    source=f"converted:{rel_stem.as_posix()}",
                    category="converted_proxmark3",
                    expected_parser=route,
                    support_status=st,
                    pn532_rf_mode=rf,
                    note="Converted from Proxmark3 HF JSON dump",
                ):
                    converted_count += 1

        elif low_name.endswith(".mdjson"):
            for ext, payload, route, st, rf in convert_metrodroid_json(path.read_bytes(), path.stem):
                sub_dir = "extended_pn532/metrodroid" if st == "extended_pn532" else "metrodroid"
                target = Path("converted") / sub_dir / rel_stem.parent.name / (path.stem + ext)
                if manifest.write_file(
                    out_root,
                    target,
                    payload,
                    source=f"converted:{rel_stem.as_posix()}",
                    category="converted_metrodroid_transit",
                    expected_parser=route,
                    support_status=st,
                    pn532_rf_mode=rf,
                    note="Converted from Metrodroid transit/smartcard fixture",
                ):
                    converted_count += 1

        elif low_name.endswith((".eml", ".mct")):
            hex_rows = []
            for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
                s = line.strip()
                if not s or s.startswith(("#", "+Sector")):
                    continue
                hx = re.sub(r"[^0-9A-Fa-f]", "", s.replace("-", "0").replace("?", "0"))
                if len(hx) in (8, 32):
                    hex_rows.append(bytes.fromhex(hx))
            if hex_rows:
                raw_bin = b"".join(hex_rows)
                ext = ".mfd" if len(raw_bin) in (320, 1024, 2048, 4096) else ".bin"
                st = "supported"
                sub_dir = "eml_mct"
                target = Path("converted") / sub_dir / (path.stem + ext)
                if manifest.write_file(
                    out_root,
                    target,
                    raw_bin,
                    source=f"converted:{rel_stem.as_posix()}",
                    category="converted_eml_mct",
                    expected_parser="importRawBinary (.bin/.mfd)",
                    support_status=st,
                    pn532_rf_mode="ISO14443-A MIFARE Classic / Plus",
                ):
                    converted_count += 1
                if ext == ".mfd":
                    flp_target = Path("converted") / sub_dir / (path.stem + ".nfc")
                    if manifest.write_file(
                        out_root,
                        flp_target,
                        mifare_binary_to_flipper_nfc(raw_bin),
                        source=f"converted:{rel_stem.as_posix()}",
                        category="converted_eml_mct",
                        expected_parser="importFlipperNfc (.nfc)",
                        support_status=st,
                        pn532_rf_mode="ISO14443-A MIFARE Classic / Plus",
                    ):
                        converted_count += 1

        elif low_name.endswith(".mfc"):
            raw_mfc = path.read_bytes()
            if len(raw_mfc) in (320, 1024, 2048, 4096):
                target = Path("converted/metrodroid") / (path.stem + ".nfc")
                if manifest.write_file(
                    out_root,
                    target,
                    mifare_binary_to_flipper_nfc(raw_mfc),
                    source=f"converted:{rel_stem.as_posix()}",
                    category="converted_metrodroid_transit",
                    expected_parser="importFlipperNfc (.nfc)",
                    support_status="supported",
                    pn532_rf_mode="ISO14443-A MIFARE Classic",
                ):
                    converted_count += 1

        elif "openprinttag_spec" in rel_stem.as_posix() and low_name.endswith(".bin"):
            cbor_bytes = path.read_bytes()
            ndef_msg = encode_ndef_message(
                [(0x02, b"application/vnd.openprinttag", cbor_bytes, b"")]
            )
            uid7 = bytes([0x04, 0x70, 0x54, (converted_count + 1) & 0xFF, 0x11, 0x22, 0x33])
            chip = "NTAG216" if len(ndef_msg) > 490 else "NTAG215"
            t2_bin = build_type2_binary(chip, uid7, wrap_type2_tlv(ndef_msg))
            t2_nfc = type2_binary_to_flipper_nfc(t2_bin, chip, uid7)

            for sub_ext, blob, route in (
                (".ndef", ndef_msg, "importRawBinary (.ndef)"),
                (".bin", t2_bin, "importRawBinary (.bin/.mfd)"),
                (".nfc", t2_nfc, "importFlipperNfc (.nfc)"),
            ):
                target = Path("converted/openprinttag") / (path.stem + sub_ext)
                if manifest.write_file(
                    out_root,
                    target,
                    blob,
                    source=f"converted:{rel_stem.as_posix()}",
                    category="filament_openprinttag",
                    expected_parser=route,
                    support_status="supported",
                    pn532_rf_mode="ISO14443-A Type 2 NDEF",
                    note="Official OpenPrintTag CBOR vector wrapped in NDEF MIME record",
                    allow_duplicate=True,
                ):
                    converted_count += 1

        elif low_name.endswith(".nfc") and converted_count < 220:
            try:
                parsed = parse_flipper_nfc_to_binary(
                    path.read_text(encoding="utf-8", errors="ignore")
                )
            except Exception:  # noqa: BLE001
                parsed = None
            if parsed is not None:
                ext, raw_blob = parsed
                if len(raw_blob) in (540, 572) and len(amiibo_572_slots) < 24:
                    slot572 = raw_blob if len(raw_blob) == 572 else (raw_blob + bytes(32))
                    if slot572[12:16] == b"\xF1\x10\xFF\xEE":
                        amiibo_572_slots.append(slot572)
                if converted_count < 110:
                    target = (
                        Path("converted/flipper_to_raw")
                        / f"{rel_stem.parent.name}_{path.stem}{ext}"
                    )
                    if manifest.write_file(
                        out_root,
                        target,
                        raw_blob,
                        source=f"converted:{rel_stem.as_posix()}",
                        category="converted_raw_binary",
                        expected_parser="importRawBinary (.bin/.mfd)",
                        support_status="supported",
                    ):
                        converted_count += 1

    if len(amiibo_572_slots) >= 4:
        bundle_blob = b"".join(amiibo_572_slots)
        if manifest.write_file(
            out_root,
            Path("converted/bundles") / f"real_amiibo_bundle_{len(amiibo_572_slots)}x572.bin",
            bundle_blob,
            source="converted:multi_tag_bundle",
            category="multi_tag_bundle",
            expected_parser="importRawBinary (.bin/.mfd)",
            support_status="supported",
            note=f"Concatenated {len(amiibo_572_slots)} x 572B multi-slot bundle",
            allow_duplicate=True,
        ):
            converted_count += 1

    print(f"  [OK] Generated {converted_count} cross-compiled Field532 format files.")


# =============================================================================
# STEP 3: SYNTHETIC SPEC MATRIX + EXTENDED PN532 VECTORS + ADVERSARIAL FUZZING
# =============================================================================


def build_wsc_wifi_payload(ssid: str, password: str) -> bytes:
    def tlv(tag: int, val: bytes) -> bytes:
        return struct.pack(">HH", tag, len(val)) + val

    cred_inner = b"".join(
        [
            tlv(0x1026, b"\x01"),
            tlv(0x1045, ssid.encode("utf-8")),
            tlv(0x1003, struct.pack(">H", 0x0020)),
            tlv(0x100F, struct.pack(">H", 0x0008)),
            tlv(0x1027, password.encode("utf-8")),
            tlv(0x1020, bytes.fromhex("AA11BB22CC33")),
        ]
    )
    return tlv(0x100E, cred_inner)


def build_ble_oob_payload(name: str) -> bytes:
    le_mac = bytes([0x66, 0x55, 0x44, 0x33, 0x22, 0x11])
    ad_addr = bytes([8, 0x1B]) + le_mac + b"\x01"
    ad_role = bytes([2, 0x1C, 0x00])
    nb = name.encode("utf-8")
    ad_name = bytes([len(nb) + 1, 0x09]) + nb
    ad_tk = bytes([17, 0x10]) + bytes.fromhex("00112233445566778899AABBCCDDEEFF")
    return ad_addr + ad_role + ad_name + ad_tk


def build_bt_classic_oob_payload(name: str) -> bytes:
    nb = name.encode("utf-8")
    eir_name = bytes([len(nb) + 1, 0x09]) + nb
    eir_cod = bytes([4, 0x0D, 0x04, 0x04, 0x24])
    mac_le = bytes([0xEF, 0xCD, 0xAB, 0x89, 0x67, 0x45])
    total_len = 2 + 6 + len(eir_name) + len(eir_cod)
    return struct.pack("<H", total_len) + mac_le + eir_name + eir_cod


def generate_synthetic_corpus(
    out_root: Path,
    manifest: CorpusManifest,
    *,
    include_extended: bool = True,
    include_fuzz: bool = True,
) -> None:
    print("[3/3] Generating Field532 synthetic hardware, NDEF, filament, gaming & adversarial fuzz vectors...")
    start_files = len(manifest.files)

    def emit(
        rel: str,
        data: bytes,
        category: str,
        note: str = "",
        *,
        support_status: str = "supported",
        pn532_rf_mode: str = "ISO14443-A (106-848 kbps)",
        route_override: str = "",
    ) -> None:
        manifest.write_file(
            out_root,
            Path("synthetic") / rel,
            data,
            source="synthetic:field532_spec_generator",
            category=category,
            expected_parser=route_override or classify_field532_route(rel),
            support_status=support_status,
            pn532_rf_mode=pn532_rf_mode,
            note=note,
            allow_duplicate=True,
        )

    # A. All Supported Type 2 Chip Geometries (.bin + .nfc) & Signature Variants
    sample_ndef = encode_ndef_message(
        [(0x01, b"U", b"\x04ajrisi.github.io/field532", b"")]
    )
    sample_tlv = wrap_type2_tlv(sample_ndef, prepend_lock_tlv=True)

    for idx, chip_name in enumerate(TYPE2_CHIPS):
        slug = re.sub(r"[^a-z0-9]+", "_", chip_name.lower()).strip("_")
        mfg_byte = 0x05 if "Infineon" in chip_name else (0x02 if chip_name.startswith("ST25TN") else 0x04)
        uid7 = bytes([mfg_byte, 0xA1, 0xB2, idx + 1, 0x53, 0x20, (0x10 + idx) & 0xFF])
        payload = (
            sample_tlv
            if int(TYPE2_CHIPS[chip_name]["total_pages"]) >= 20
            else wrap_type2_tlv(encode_ndef_message([(0x01, b"U", b"\x04field532.dev", b"")]))
        )
        raw_t2 = build_type2_binary(chip_name, uid7, payload)
        if len(raw_t2) != 1024:
            emit(f"chips_type2/{slug}.bin", raw_t2, "type2_chip_matrix", f"{chip_name} raw dump")
        emit(
            f"chips_type2/{slug}.nfc",
            type2_binary_to_flipper_nfc(raw_t2, chip_name, uid7, counter0=idx * 7),
            "type2_chip_matrix",
            f"{chip_name} Flipper dump",
        )

    uid_215 = bytes.fromhex("045320AA112233")
    raw_540 = build_type2_binary("NTAG215", uid_215, sample_tlv)
    emit("chips_type2/ntag215_532b_truncated.bin", raw_540[:532], "type2_chip_matrix", "532B NTAG215")
    emit(
        "chips_type2/ntag215_572b_blank_sig.bin",
        raw_540 + bytes(32),
        "type2_chip_matrix",
        "572B NTAG215 with zeroed 32B signature padding",
    )
    fake_sig = bytes((i * 17 + 3) & 0xFF for i in range(32))
    emit(
        "chips_type2/ntag215_572b_unverified_sig.bin",
        raw_540 + fake_sig,
        "type2_chip_matrix",
        "572B NTAG215 with non-blank invalid ECDSA signature",
    )
    raw_i2c_2080 = build_type2_binary(
        "NTAG I2C Plus 2K", bytes.fromhex("045320BB445566"), sample_tlv, append_sig=fake_sig
    )
    emit(
        "chips_type2/ntag_i2c_plus_2k_2080b_with_sig.bin",
        raw_i2c_2080,
        "type2_chip_matrix",
        "2080B NTAG I2C Plus 2K + 32B signature",
    )
    hidden_tlv = wrap_type2_tlv(
        sample_ndef,
        trailing_hidden=b"F532-HIDDEN-POST-0xFE-STEGO-PAYLOAD-TEST!",
    )
    emit(
        "chips_type2/ntag215_locked_pwd_hidden_post_0xfe.bin",
        build_type2_binary(
            "NTAG215",
            bytes.fromhex("04998877665544"),
            hidden_tlv,
            static_lock=b"\x0F\xE0",
            dyn_lock=b"\x01\x00\x0F\xBD",
            auth0=0x20,
        ),
        "forensics_hidden_data",
        "Locked + AUTH0=0x20 + hidden data after 0xFE Terminator TLV",
    )

    # B. Type 1 Jewel / Topaz 96 (120B & 122B) and Topaz 512 (512B)
    t1_tlv = wrap_type2_tlv(encode_ndef_message([(0x01, b"T", b"\x02enHello Topaz Type 1!", b"")]))
    for label, total_len, hr0, cc2 in (
        ("topaz96_120b.bin", 120, 0x11, 0x0C),
        ("topaz96_122b_locked.bin", 122, 0x11, 0x0C),
        ("topaz512_512b.bin", 512, 0x12, 0x3F),
    ):
        t1 = bytearray(total_len)
        t1[0:2] = bytes([hr0, 0x00])
        t1[2:6] = bytes.fromhex("08112233")
        t1[10:14] = bytes([0xE1, 0x10, cc2, 0x0F if "locked" in label else 0x00])
        t1[14 : 14 + len(t1_tlv)] = t1_tlv
        emit(
            f"chips_type1/{label}",
            bytes(t1),
            "type1_topaz",
            f"Type 1 {label}",
            pn532_rf_mode="ISO14443-A Type 1 Jewel/Topaz",
        )

    # C. MIFARE Classic Mini (320B), 1K (1024B MAD1 + Value Blocks), 4K (4096B MAD2)
    mfc1k = bytearray(1024)
    mfc1k[0:16] = build_mifare_block0(bytes.fromhex("DEADBEEF"), sak=0x08, atqa_le=b"\x04\x00")
    mfc1k[16:32] = bytes.fromhex("140103E1000000000000000000000000")
    mfc1k[48:64] = build_mifare_trailer(
        key_a=bytes.fromhex("A0A1A2A3A4A5"),
        access_bits=bytes.fromhex("787788C1"),
        key_b=bytes.fromhex("B0B1B2B3B4B5"),
    )
    s1_tlv = wrap_type2_tlv(
        encode_ndef_message([(0x01, b"U", b"\x04ajrisi.github.io/field532", b"")])
    )
    mfc1k[64 : 64 + len(s1_tlv)] = s1_tlv[:48]
    mfc1k[112:128] = build_mifare_trailer(
        key_a=bytes.fromhex("D3F7D3F7D3F7"),
        access_bits=bytes.fromhex("7F078840"),
        key_b=bytes.fromhex("FFFFFFFFFFFF"),
    )
    mfc1k[128:144] = build_mifare_value_block(1337, addr=8)
    mfc1k[144:160] = build_mifare_value_block(-42, addr=9)
    for sec in range(2, 16):
        t_off = (sec * 4 + 3) * 16
        mfc1k[t_off : t_off + 16] = build_mifare_trailer()
    emit("chips_mifare/mifare_classic_1k_mad1_valueblocks.mfd", bytes(mfc1k), "mifare_classic")
    emit(
        "chips_mifare/mifare_classic_1k_partial_locked.nfc",
        mifare_binary_to_flipper_nfc(bytes(mfc1k), partial_unknown_sectors={3, 7, 15}),
        "mifare_classic",
        "MIFARE Classic 1K with partial unread ?? blocks",
    )

    mfc4k = bytearray(4096)
    mfc4k[0:16] = build_mifare_block0(bytes.fromhex("CAFEBABE"), sak=0x18, atqa_le=b"\x02\x00")
    mfc4k[16:32] = bytes.fromhex("010103E103E100000000000000000000")
    mfc4k[48:64] = build_mifare_trailer(
        key_a=bytes.fromhex("A0A1A2A3A4A5"),
        access_bits=bytes.fromhex("787788C2"),
    )
    mfc4k[64 : 64 + len(s1_tlv)] = s1_tlv[:48]
    for sec in range(1, 40):
        first_blk = sec * 4 if sec < 32 else 128 + (sec - 32) * 16
        blk_cnt = 4 if sec < 32 else 16
        t_off = (first_blk + blk_cnt - 1) * 16
        ka = bytes.fromhex("A0A1A2A3A4A5") if sec == 16 else bytes.fromhex("D3F7D3F7D3F7")
        mfc4k[t_off : t_off + 16] = build_mifare_trailer(key_a=ka)
    emit("chips_mifare/mifare_classic_4k_mad2.mfd", bytes(mfc4k), "mifare_classic")
    emit(
        "chips_mifare/mifare_classic_4k_mad2.nfc",
        mifare_binary_to_flipper_nfc(bytes(mfc4k)),
        "mifare_classic",
    )

    # D. Comprehensive NDEF Record Suite (.ndef + NTAG216 .bin)
    for code in range(0x24):
        suffix = (
            "https://ajrisi.github.io/field532"
            if code == 0x00
            else f"field532.example/uri-prefix-0x{code:02x}"
        )
        msg = encode_ndef_message([(0x01, b"U", bytes([code]) + suffix.encode("utf-8"), b"")])
        emit(f"ndef_records/uri_prefixes/uri_prefix_0x{code:02x}.ndef", msg, "ndef_uri_prefixes")

    vcard_str = (
        "BEGIN:VCARD\r\nVERSION:3.0\r\nN:Risi;Adam;;;\r\nFN:Adam Risi\r\n"
        "ORG:Field532 Workbench\r\nTITLE:Hardware Researcher\r\n"
        "TEL;TYPE=CELL:+15550199532\r\nEMAIL:ajrisi@gmail.com\r\n"
        "URL:https://ajrisi.github.io/field532\r\n"
        "ADR:;;532 RF Blvd;South Lake Tahoe;CA;96150;USA\r\n"
        "NOTE:Field532 vCard 3.0 parser test\r\nEND:VCARD"
    )
    ical_str = (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\n"
        "SUMMARY:Field532 RF Lab Session\r\nDTSTART:20261215T180000Z\r\n"
        "DTEND:20261215T200000Z\r\nLOCATION:Bench 532\r\n"
        "DESCRIPTION:Testing PN532 NDEF iCalendar parser\r\nEND:VEVENT\r\nEND:VCALENDAR"
    )
    ndpp_json = json.dumps(
        {
            "schema": "https://digitalproductpassport.org/v1",
            "gtin": "09506000134352",
            "serial": "F532-SN-00042",
            "product_name": "Field532 Reference Test Tag",
            "manufacturer": "Field532 Open Hardware",
            "materials": [{"name": "PET", "pct": 70}, {"name": "Copper", "pct": 30}],
            "recyclable": True,
        }
    )
    tiny_png = bytes.fromhex(
        "89504E470D0A1A0A0000000D4948445200000001000000010802000000907753"
        "DE0000000C4944415408D763F8CFC000000301010018DD8DB00000000049454E44AE426082"
    )
    smart_poster_inner = encode_ndef_message(
        [
            (0x01, b"U", b"\x04ajrisi.github.io/field532", b""),
            (0x01, b"T", b"\x02enField532 Workbench", b""),
            (0x01, b"T", "\x02jaField532 ワークベンチ".encode("utf-8"), b""),
            (0x01, b"act", b"\x00", b""),
            (0x01, b"s", struct.pack(">I", 49152), b""),
            (0x01, b"t", b"text/html", b""),
            (0x02, b"image/png", tiny_png, b""),
        ]
    )
    win_app_id = "{f5320000-1111-2222-3333-444455556666}".encode("utf-16-be")
    win_args = "--bench-mode".encode("utf-16-be")
    win_platform = b"Windows"
    win_payload = (
        struct.pack(">BH", 1, len(win_platform))
        + win_platform
        + struct.pack(">H", len(win_app_id))
        + win_app_id
        + struct.pack(">H", len(win_args))
        + win_args
    )

    rich_ndef_vectors: list[tuple[str, list[tuple[int, bytes, bytes, bytes]]]] = [
        ("text_utf8_multilang.ndef", [
            (0x01, b"T", b"\x02enEnglish UTF-8 Text Record", b"txt-en"),
            (0x01, b"T", "\x02frTexte français accentué (UTF-8)".encode("utf-8"), b"txt-fr"),
        ]),
        ("text_utf16be_utf16le.ndef", [
            (0x01, b"T", b"\x82en\xFE\xFF" + "UTF-16BE Text".encode("utf-16-be"), b""),
            (0x01, b"T", b"\x82en\xFF\xFE" + "UTF-16LE Text".encode("utf-16-le"), b""),
        ]),
        ("wifi_wsc_wpa2.ndef", [
            (0x02, b"application/vnd.wfa.wsc", build_wsc_wifi_payload("Field532-Lab-5G", "PN532SuperSecret!"), b""),
        ]),
        ("vcard_contact.ndef", [(0x02, b"text/vcard", vcard_str.encode("utf-8"), b"")]),
        ("icalendar_event.ndef", [(0x02, b"text/calendar", ical_str.encode("utf-8"), b"")]),
        ("smart_poster_full_with_icon.ndef", [(0x01, b"Sp", smart_poster_inner, b"sp1")]),
        ("bluetooth_classic_oob.ndef", [
            (0x02, b"application/vnd.bluetooth.ep.oob", build_bt_classic_oob_payload("Field532-BT-Audio"), b"0"),
        ]),
        ("ble_oob_pairing.ndef", [
            (0x02, b"application/vnd.bluetooth.le.oob", build_ble_oob_payload("Field532-BLE-Sensor"), b""),
        ]),
        ("totp_2fa_seed.ndef", [
            (0x01, b"U", b"\x00otpauth://totp/Field532:adam@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Field532&digits=6&period=30", b""),
        ]),
        ("matter_onboarding.ndef", [
            (0x01, b"U", b"\x00MT:Y.K9042C00KA0648G00", b""),
        ]),
        ("wifi_dpp_easy_connect.ndef", [
            (0x01, b"U", b"\x00DPP:C:81/1,115/36;M:AA11BB22CC33;I:Field532Sensor;K:MDkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDIgAD26p576cac;;", b""),
        ]),
        ("digital_product_passport_ndpp.ndef", [
            (0x02, b"text/ndpp", ndpp_json.encode("utf-8"), b""),
        ]),
        ("crypto_payment_uris.ndef", [
            (0x01, b"U", b"\x00bitcoin:bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh?amount=0.00532&label=Field532", b""),
            (0x01, b"U", b"\x00ethereum:0x71C7656EC7ab88b098defB751B7401B5f6d8976F", b""),
            (0x01, b"U", b"\x00solana:HN7cABqLq46Es1jh92dQQisAq662SmxELLLsHHe4YWrH?amount=1.5", b""),
        ]),
        ("phone_sms_mailto_geo_facetime_shortcuts.ndef", [
            (0x01, b"U", b"\x05+15550199532", b""),
            (0x01, b"U", b"\x00sms:+15550199532?body=Field532%20test", b""),
            (0x01, b"U", b"\x06ajrisi@gmail.com?subject=Field532&body=Great%20tool", b""),
            (0x01, b"U", b"\x00geo:38.9399,-119.9772?q=South%20Lake%20Tahoe", b""),
            (0x01, b"U", b"\x00facetime://+15550199532", b""),
            (0x01, b"U", b"\x00shortcuts://run-shortcut?name=Field532Scan&input=text&text=ok", b""),
        ]),
        ("windows_launchapp.ndef", [
            (0x03, b"windows.com/LaunchApp", win_payload, b""),
        ]),
        ("android_aar_and_external.ndef", [
            (0x04, b"android.com:pkg", b"io.github.ajrisi.field532", b""),
            (0x04, b"ajrisi.github.io:bench", b'{"lab":25,"gain":"0x50"}', b"ext1"),
        ]),
        ("connection_handover_select.ndef", [
            (
                0x01,
                b"Hs",
                b"\x12" + encode_ndef_message([(0x01, b"ac", b"\x01\x010\x00", b"")]),
                b"",
            ),
            (0x02, b"application/vnd.bluetooth.ep.oob", build_bt_classic_oob_payload("HandoverTarget"), b"0"),
        ]),
    ]

    for fname, recs in rich_ndef_vectors:
        raw_msg = encode_ndef_message(recs)
        emit(f"ndef_records/{fname}", raw_msg, "ndef_all_types")
        uid7 = hashlib.sha256(fname.encode()).digest()[:6]
        emit(
            f"ndef_records/as_ntag216/{Path(fname).stem}_ntag216.bin",
            build_type2_binary("NTAG216", b"\x04" + uid7, wrap_type2_tlv(raw_msg)),
            "ndef_on_ntag216",
        )

    chunked_msg = (
        encode_ndef_record(0x02, b"text/plain", b"Chunk-1: Field532 ", mb=True, me=False, cf=True)
        + encode_ndef_record(0x06, b"", b"Chunk-2: multi-frame ", mb=False, me=False, cf=True)
        + encode_ndef_record(0x06, b"", b"Chunk-3: reassembly OK!", mb=False, me=True, cf=False)
    )
    emit("ndef_records/chunked_3part_cf_chain.ndef", chunked_msg, "ndef_framing")

    long_sr0_msg = encode_ndef_message(
        [(0x02, b"text/plain", ("Field532-Long-Record-Line\n" * 28).encode("utf-8"), b"long-01")],
        force_long=True,
    )
    emit("ndef_records/long_32bit_sr0_payload.ndef", long_sr0_msg, "ndef_framing")

    t4_flp = (
        "Filetype: Flipper NFC device\nVersion: 4\nDevice type: ISO14443-4A\n"
        "UID: 04 53 20 44 55 66 77\nATQA: 03 44\nSAK: 20\n"
        f"# NDEF: {fmt_hex(sample_ndef)}\n"
    ).encode("utf-8")
    emit(
        "ndef_records/type4_flipper_comment_ndef.nfc",
        t4_flp,
        "type4_flipper",
        pn532_rf_mode="ISO14443-4A ISO-DEP",
    )

    # E. All 6 3D Printer Filament Spool Tag Formats (`filament_tags.js`)
    bambu_uid = bytes.fromhex("7A4C91E2")
    b_keys_a, b_keys_b = derive_bambu_sector_keys(bambu_uid)
    bambu_1k = bytearray(1024)
    bambu_1k[0:16] = build_mifare_block0(bambu_uid, sak=0x08)
    bambu_1k[16:32] = b"A00-B9\x00\x00GFB00\x00\x00\x00"
    bambu_1k[32:48] = b"ABS\x00".ljust(16, b"\x00")
    bambu_1k[64:80] = b"ABS Aero\x00".ljust(16, b"\x00")
    bambu_1k[80:96] = bytes([0x1E, 0x88, 0xE5, 0xFF]) + struct.pack("<HHfI", 1000, 0, 1.75, 0)
    bambu_1k[96:112] = struct.pack("<HHHHHHHH", 80, 8, 3, 95, 240, 270, 0, 0)
    for sec in range(16):
        t_off = (sec * 4 + 3) * 16
        bambu_1k[t_off : t_off + 16] = build_mifare_trailer(
            key_a=b_keys_a[sec],
            access_bits=bytes.fromhex("7F078840"),
            key_b=b_keys_b[sec],
        )
    emit("filament/bambu_abs_hkdf_1k.mfd", bytes(bambu_1k), "filament_bambulab")
    emit(
        "filament/bambu_abs_hkdf_1k.nfc",
        mifare_binary_to_flipper_nfc(bytes(bambu_1k)),
        "filament_bambulab",
    )

    openspool_json = json.dumps(
        {
            "protocol": "openspool",
            "version": "1.0",
            "type": "PETG",
            "subtype": "CF",
            "brand": "Prusament",
            "color_hex": "#FF6B00",
            "min_temp": 235,
            "max_temp": 255,
            "bed_min_temp": 75,
            "bed_max_temp": 85,
        }
    ).encode("utf-8")
    os_ndef = encode_ndef_message([(0x02, b"application/json", openspool_json, b"")])
    emit("filament/openspool_petg_cf.ndef", os_ndef, "filament_openspool")
    emit(
        "filament/openspool_petg_cf_ntag215.bin",
        build_type2_binary("NTAG215", bytes.fromhex("0453504F4F4C01"), wrap_type2_tlv(os_ndef)),
        "filament_openspool",
    )

    ot3d = bytearray(0x98)
    struct.pack_into(">H", ot3d, 0x00, 1000)
    ot3d[0x02:0x05] = b"PLA"
    ot3d[0x07:0x0B] = b"SILK"
    ot3d[0x0C:0x15] = b"Polymaker"
    ot3d[0x1C:0x29] = b"Cyber Teal"
    ot3d[0x3C:0x40] = bytes([0x00, 0xD2, 0xBE, 0xFF])
    ot3d[0x40:0x44] = bytes([0x1A, 0x23, 0x7E, 0xFF])
    ot3d[0x4C:0x5B] = b"OT3D-2026-00532"
    ot3d[0x6C:0x76] = b"PM-PLA-532"
    struct.pack_into(">HBB", ot3d, 0x84, 2026, 12, 1)
    struct.pack_into(">HBB", ot3d, 0x8C, 1750, 2, 4)
    ot3d[0x90:0x97] = bytes([215 // 5, 195 // 5, 230 // 5, 0, 60 // 5, 50 // 5, 65 // 5])
    ot3d_ndef = encode_ndef_message([(0x02, b"application/opentag3d", bytes(ot3d), b"")])
    emit("filament/opentag3d_v1000_pla_silk.ndef", ot3d_ndef, "filament_opentag3d")
    emit(
        "filament/opentag3d_v1000_pla_silk_ntag215.bin",
        build_type2_binary("NTAG215", bytes.fromhex("0453504F4F4C02"), wrap_type2_tlv(ot3d_ndef)),
        "filament_opentag3d",
    )

    ace_user = bytearray(28 * 4)
    ace_user[0:4] = bytes([0x7B, 0x00, 0x65, 0x00])
    ace_user[4:24] = b"AC-HSPLA-01".ljust(20, b"\x00")
    ace_user[24:44] = b"Anycubic".ljust(20, b"\x00")
    ace_user[44:64] = b"PLA High Speed".ljust(20, b"\x00")
    ace_user[64:68] = bytes([0xFF, 0x20, 0x90, 0xFF])
    ace_user[80:84] = struct.pack("<HH", 195, 230)
    ace_user[100:104] = struct.pack("<HH", 50, 65)
    ace_user[104:108] = struct.pack("<HH", 175, 330)
    ace_user[108:112] = struct.pack("<HH", 1000, 0)
    ace_bin = build_type2_binary(
        "NTAG215", bytes.fromhex("0441434550524F"), bytes(ace_user), has_ndef_cc=False
    )
    emit("filament/anycubic_ace_pro_hs_pla.bin", ace_bin, "filament_anycubic_ace")
    emit(
        "filament/anycubic_ace_pro_hs_pla.nfc",
        type2_binary_to_flipper_nfc(ace_bin, "NTAG215", bytes.fromhex("0441434550524F")),
        "filament_anycubic_ace",
    )

    cfs_ascii = "A1226120CR1010010#00C853033053200100000000000000".encode("ascii")[:48]
    cfs_1k = bytearray(1024)
    cfs_1k[0:16] = build_mifare_block0(bytes.fromhex("C5F53201"), sak=0x08)
    cfs_1k[64:112] = cfs_ascii.ljust(48, b"\x00")
    for sec in range(16):
        t_off = (sec * 4 + 3) * 16
        cfs_1k[t_off : t_off + 16] = build_mifare_trailer()
    emit("filament/creality_cfs_hyper_pla_1k.mfd", bytes(cfs_1k), "filament_creality_cfs")
    emit(
        "filament/creality_cfs_hyper_pla_1k.nfc",
        mifare_binary_to_flipper_nfc(bytes(cfs_1k)),
        "filament_creality_cfs",
    )

    opt_cbor = bytes.fromhex(
        "A3656272616E646950727573616D656E74686D6174657269616C645045544765636F6C6F72664F72616E6765"
    )
    opt_ndef = encode_ndef_message([(0x02, b"application/vnd.openprinttag", opt_cbor, b"")])
    emit("filament/openprinttag_synthetic_cbor.ndef", opt_ndef, "filament_openprinttag")
    emit(
        "filament/openprinttag_synthetic_cbor_ntag215.bin",
        build_type2_binary("NTAG215", bytes.fromhex("0453504F4F4C06"), wrap_type2_tlv(opt_ndef)),
        "filament_openprinttag",
    )

    # F. Gaming & Proprietary Forensics (`gaming_forensics.js`)
    for subtype, p38_bytes, auth0_val in (
        ("vehicle", bytes([0x00, 0x01, 0x00, 0x00]), 0xFF),
        ("character", bytes([0x00, 0x00, 0x00, 0x00]), 0x2B),
    ):
        ld_user = bytearray(36 * 4)
        ld_user[(36 - 4) * 4 : (38 - 4) * 4] = bytes.fromhex("8F3A19C455E2710B")
        ld_user[(38 - 4) * 4 : (39 - 4) * 4] = p38_bytes
        ld_uid = bytes([0x04, 0x4C, 0x44, 0x01 if subtype == "vehicle" else 0x02, 0x10, 0x20, 0x30])
        ld_bin = build_type2_binary(
            "NTAG213", ld_uid, bytes(ld_user), has_ndef_cc=False, auth0=auth0_val
        )
        emit(f"gaming/lego_dimensions_{subtype}_ntag213.bin", ld_bin, "gaming_lego_dimensions")
        emit(
            f"gaming/lego_dimensions_{subtype}_ntag213.nfc",
            type2_binary_to_flipper_nfc(ld_bin, "NTAG213", ld_uid),
            "gaming_lego_dimensions",
        )

    di_mini = bytearray(320)
    di_mini[0:16] = build_mifare_block0(bytes.fromhex("D15E7001"), sak=0x09, atqa_le=b"\x04\x00")
    di_mini[16:32] = bytes.fromhex("AA5512340001000289ABCDEF11223344")
    for sec in range(5):
        t_off = (sec * 4 + 3) * 16
        di_mini[t_off : t_off + 16] = build_mifare_trailer(
            key_a=bytes.fromhex("4B0B20107CCB"), key_b=bytes.fromhex("4B0B20107CCB")
        )
    emit("gaming/disney_infinity_classic_mini_320b.mfd", bytes(di_mini), "gaming_disney_infinity")
    emit(
        "gaming/disney_infinity_classic_mini_320b.nfc",
        mifare_binary_to_flipper_nfc(bytes(di_mini)),
        "gaming_disney_infinity",
    )

    kar_uid = bytes.fromhex("041E0053200199")
    kar_user = bytearray(512 * 4)
    kar_user[68:72] = bytes([0x1F, 0x00, 0x00, 0x00])
    kar_user[72:76] = bytes([0x04, 0x10, 0x1E, 0x03])
    kar_bin = bytearray(
        build_type2_binary(
            "NTAG I2C Plus 2K",
            kar_uid,
            bytes(kar_user[:888]),
            cc_override=b"\xF1\x10\xFF\xEE",
            static_lock=b"\x0F\xE0",
            dyn_lock=b"\x01\x00\x0F\xBD",
        )
    )
    kar_bin[240 * 4 : 241 * 4] = bytes.fromhex("00010001")
    emit("gaming/amiibo_v3_kirby_air_riders_nt3h2211_2048b.bin", bytes(kar_bin), "gaming_amiibo_v3")

    syn_bundle_slots = []
    for s_idx, series_id in enumerate((0x00, 0x01, 0x04, 0x09, 0x0C)):
        suid = bytes([0x04, 0xA0, s_idx + 1, 0x11, 0x22, 0x33, 0x44])
        suser = bytearray(504)
        suser[68:72] = bytes([0x01, s_idx, 0x00, s_idx % 3])
        suser[72:76] = bytes([0x00, 0x10 + s_idx, series_id, 0x02])
        slot_540 = build_type2_binary(
            "NTAG215",
            suid,
            bytes(suser),
            cc_override=b"\xF1\x10\xFF\xEE",
            static_lock=b"\x0F\xE0",
            dyn_lock=b"\x01\x00\x0F\xBD",
        )
        syn_bundle_slots.append(slot_540 + bytes([s_idx + 1] * 32))
    emit(
        "gaming/synthetic_amiibo_multislot_bundle_5x572.bin",
        b"".join(syn_bundle_slots),
        "multi_tag_bundle",
        "5 x 572B multi-tag Amiibo bundle",
    )
    emit(
        "gaming/synthetic_amiibo_retail_key_guard_160b.bin",
        b"\x1D\x16\x4B\x37" + b"unfixed infos\x00" + bytes(142),
        "amiibo_key_guard",
        "160B Amiibo retail key signature guard test",
    )

    # G. Lossless Field532 v2 JSON Dumps + NTAG 223/224 DNA + Supported Flipper Edge Cases
    uid_22x = bytes.fromhex("041A2B3C4D5E6F")
    sun_223_ndef = encode_ndef_message(
        [
            (
                0x01,
                b"U",
                b"\x04f532.io/sun?d=041A2B3C4D5E6Fx000001xA1B2C3D4E5F60718&tt=OO",
                b"",
            )
        ]
    )
    raw_223 = build_type2_binary("NTAG 223 DNA", uid_22x, wrap_type2_tlv(sun_223_ndef))
    emit("type2_ntags/ntag223_dna_240b.bin", raw_223, "type2_ntags")
    emit(
        "type2_ntags/ntag223_dna.nfc",
        type2_binary_to_flipper_nfc(raw_223, "NTAG 223 DNA", uid_22x, sig32=bytes(48)),
        "type2_ntags",
    )
    raw_224_sd = build_type2_binary("NTAG 224 DNA StatusDetect", uid_22x, wrap_type2_tlv(sun_223_ndef))
    emit("type2_ntags/ntag224_dna_statusdetect_304b.bin", raw_224_sd, "type2_ntags")
    emit(
        "type2_ntags/ntag224_dna_statusdetect.nfc",
        type2_binary_to_flipper_nfc(raw_224_sd, "NTAG 224 DNA StatusDetect", uid_22x, sig32=bytes(48)),
        "type2_ntags",
    )

    flp_single_nibble = (
        "Filetype: Flipper NFC device\n"
        "Version: 3\n"
        "Device type: Mifare Classic\n"
        "UID: E6 CC A9 5\n"
        "ATQA: 0 4\n"
        "SAK: 8\n"
        "Mifare Classic type: 1K\n"
        "Data format version: 2\n"
        "Block 0: E6 CC A9 05 8A 08 04 00 C4 03 00 00 00 00 00 12\n"
        "Block 1: 4 0 00 00 4A 9F 8E BF 07 05 01 00 00 00 A9 9\n"
        "Block 2: 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00\n"
        "Block 3: 4B 0B 20 10 7C CB 7F 07 88 40 ?? ?? ?? ?? ?? ??\n"
    ).encode("utf-8")
    emit("mifare_classic/flipper_single_nibble_partial_trailer.nfc", flp_single_nibble, "mifare_classic")

    flp_felica_v1 = (
        "Filetype: Flipper NFC device\n"
        "Version: 4\n"
        "Device type: FeliCa\n"
        "UID: 29 9F FA 53 AB 75 87 6E\n"
        "Data format version: 1\n"
        "Manufacture id: 29 9F FA 53 AB 75 87 6E\n"
        "Manufacture parameter: 00 F1 00 00 00 01 43 00\n"
        "Block 0: 00 00 DE AD BE EF 00 00 00 00 00 00 00 00 DE AD BE EF\n"
    ).encode("utf-8")
    emit(
        "type3_felica/felica_flipper_v1.nfc",
        flp_felica_v1,
        "type3_felica",
        pn532_rf_mode="FeliCa JIS X 6319-4 (212/424 kbps)",
    )

    # Also build rich FeliCa ecosystem `.nfc` dumps (all supported by importFlipperNfc!)
    t3_ndef = encode_ndef_message([(0x01, b"U", b"\x04ajrisi.github.io/field532", b"")])
    t3_aib = build_type3_aib(nmaxb=13, ndef_len=len(t3_ndef), rw_flag=0x01)
    t3_blks = [(0, t3_aib)]
    for b_i in range(0, len(t3_ndef), 16):
        t3_blks.append((len(t3_blks), t3_ndef[b_i : b_i + 16]))
    emit(
        "type3_felica/felica_lite_s_rcs966_ndef_mac.nfc",
        build_felica_flipper_nfc(
            bytes.fromhex("0129001122334455"),
            bytes.fromhex("00F1000000014300"),
            "Sony FeliCa Lite-S RC-S966",
            ["88B4", "12FC"],
            {
                "000B": t3_blks + [(0x82, bytes.fromhex("01290011223344550000000000000000"))],
                "0009": t3_blks,
            },
        ),
        "type3_felica",
        "FeliCa Lite-S RC-S966 Type 3 NDEF + ID/MAC register block",
        pn532_rf_mode="FeliCa JIS X 6319-4 (212/424 kbps)",
    )
    emit(
        "type3_felica/japan_suica_cyberne_0003_history.nfc",
        build_felica_flipper_nfc(
            bytes.fromhex("010102123456789A"),
            bytes.fromhex("03014B024F4993FF"),
            "FeliCa Standard RC-S962 (JR East Suica Cyberne)",
            ["0003", "FE00"],
            {
                "090F": [
                    (0, bytes.fromhex("16010002329A01010102E80300000001")),
                    (1, bytes.fromhex("16010002329901050101DC0500000002")),
                ],
                "008B": [(0, bytes.fromhex("0000000000000000000003E800000001"))],
            },
        ),
        "type3_felica",
        "JR East Suica System 0003 Service 090F ride log",
        pn532_rf_mode="FeliCa JIS X 6319-4 (212/424 kbps)",
    )
    emit(
        "type3_felica/hong_kong_octopus_8008_purse.nfc",
        build_felica_flipper_nfc(
            bytes.fromhex("0110831051881C82"),
            bytes.fromhex("00F1000000014300"),
            "FeliCa Standard RC-S960 (Hong Kong Octopus)",
            ["8008"],
            {"0117": [(0, bytes.fromhex("000005DC000000000000000000000000"))]},
        ),
        "type3_felica",
        "Hong Kong Octopus System 8008 Service 0117 purse",
        pn532_rf_mode="FeliCa JIS X 6319-4 (212/424 kbps)",
    )
    emit(
        "type3_felica/japan_emoney_edy_waon_nanaco_fe00.nfc",
        build_felica_flipper_nfc(
            bytes.fromhex("0120445566778899"),
            bytes.fromhex("0120220427674EFF"),
            "Mobile FeliCa Osaifu-Keitai (System FE00 Common Area)",
            ["FE00"],
            {
                "1317": [(0, bytes.fromhex("00002710000000012026121100000000"))],
                "680B": [(0, bytes.fromhex("00001388000000000000000000000000"))],
                "564F": [(0, bytes.fromhex("00000FA0000000000000000000000000"))],
            },
        ),
        "type3_felica",
        "Rakuten Edy (1317), WAON (680B) & nanaco (564F) FeliCa Common Area",
        pn532_rf_mode="FeliCa JIS X 6319-4 (212/424 kbps)",
    )
    emit(
        "type3_felica/felica_plug_nfc_dynamic_tag_rcs926.nfc",
        build_felica_flipper_nfc(
            bytes.fromhex("03FEFFE011223344"),
            bytes.fromhex("01E0000000FFFF00"),
            "Sony FeliCa Plug / NFC Dynamic Tag RC-S926",
            ["FEE1"],
            {"0009": [(0, bytes.fromhex("F532504C554700010203040506070809"))]},
        ),
        "type3_felica",
        "Sony FeliCa Plug System FEE1 dynamic host bridge",
        pn532_rf_mode="FeliCa JIS X 6319-4 (212/424 kbps)",
    )

    flp_slix = (
        "Filetype: Flipper NFC device\n"
        "Version: 4\n"
        "Device type: SLIX\n"
        "UID: E0 04 01 50 AA BB CC DD\n"
        "Block Count: 4\n"
        "Block Size: 04\n"
        "Data Content: E1 40 04 00 03 08 D1 01 04 54 02 65 6E 4F FE 00\n"
        "Security Status: 00 00 00 01\n"
    ).encode("utf-8")
    emit(
        "type5_vicinity/icode_slix_type5.nfc",
        flp_slix,
        "type5_vicinity",
        "Parser resilience fixture for imported Flipper Type 5 dump",
        pn532_rf_mode="Non-PN532 (Parser Resilience Only)",
    )

    json_test_cases: dict[str, object] = {
        "desfire_ev3_multi_app_v2.json": {
            "schema": "field532-tag-dump-v2",
            "schema_version": 2,
            "protocol": "ISO14443-4A",
            "chip": "MIFARE DESFire EV3 8K",
            "family": "desfire",
            "uid": "04 61 72 83 94 A5 B6",
            "uid_compact": "0461728394A5B6",
            "atqa": "03 44",
            "sak": "0x20",
            "ats_hex": "06 75 77 81 02 80",
            "ndef_hex": fmt_hex(sample_ndef),
            "desfire": {
                "hardware_version": "1.0",
                "software_version": "3.0",
                "storage_size": "8192B",
                "free_memory_bytes": 7424,
                "picc_key_settings": {"raw_hex": "0F", "max_keys": 1, "cipher": "AES-128"},
                "applications": [
                    {
                        "aid": "E10400",
                        "label": "NFC Forum Type 4 NDEF",
                        "files": [
                            {"file_id": 1, "type": "StandardData", "size": 15, "comm": "Plain"},
                            {"file_id": 2, "type": "StandardData", "size": 256, "comm": "Plain"},
                        ],
                    },
                    {
                        "aid": "F53201",
                        "label": "Field532 Access Control",
                        "files": [{"file_id": 0, "type": "Value", "value": 2500, "comm": "FullEnc"}],
                    },
                ],
            },
        },
        "ntag424_dna_sun_sdm_v2.json": {
            "schema": "field532-tag-dump-v2",
            "schema_version": 2,
            "protocol": "ISO14443-4A",
            "chip": "NTAG 424 DNA",
            "family": "desfire",
            "uid": "04 42 40 11 22 33 44",
            "uid_compact": "04424011223344",
            "atqa": "03 44",
            "sak": "0x20",
            "ndef_hex": fmt_hex(
                encode_ndef_message(
                    [
                        (
                            0x01,
                            b"U",
                            b"\x04ajrisi.github.io/field532?picc=E8C1490237AA99B1C2D3E4F501122334&cmac=A1B2C3D4E5F60718",
                            b"",
                        )
                    ]
                )
            ),
            "desfire": {"sdm_enabled": True, "sun_cmac_offset": 72, "picc_data_offset": 35},
        },
        "felica_type3_suica_ndef_v2.json": {
            "schema": "field532-tag-dump-v2",
            "schema_version": 2,
            "protocol": "FeliCa",
            "chip": "Sony FeliCa RC-S962",
            "family": "type3",
            "uid": "01 29 9F FA 53 AB 75 87",
            "uid_compact": "01299FFA53AB7587",
            "ndef_hex": fmt_hex(sample_ndef),
            "felica": {
                "idm": "01 29 9F FA 53 AB 75 87",
                "pmm": "00 F1 00 00 00 01 43 00",
                "system_codes": ["12FC", "0003"],
            },
        },
        "type4b_calypso_atqb_v2.json": {
            "schema": "field532-tag-dump-v2",
            "schema_version": 2,
            "protocol": "ISO14443-B",
            "chip": "Calypso Type 4B Smartcard",
            "family": "type4",
            "uid": "E0 12 34 56",
            "uid_compact": "E0123456",
            "atqb_hex": "50 E0 12 34 56 00 00 00 00 71 81 80",
            "records": [],
        },
        "emv_contactless_ppse_v2.json": {
            "schema": "field532-tag-dump-v2",
            "schema_version": 2,
            "protocol": "ISO14443-4A",
            "chip": "EMV Contactless Payment Card",
            "family": "type4",
            "uid": "08 99 AA BB",
            "uid_compact": "0899AABB",
            "atqa": "00 04",
            "sak": "0x20",
            "emv": {
                "ppse_ok": True,
                "applications": [
                    {"aid": "A0000000031010", "label": "VISA CREDIT", "priority": 1},
                    {"aid": "A0000000041010", "label": "MASTERCARD", "priority": 2},
                ],
            },
        },
        "security_card_fido2_piv_v2.json": {
            "schema": "field532-tag-dump-v2",
            "schema_version": 2,
            "protocol": "ISO14443-4A",
            "chip": "FIDO2 / PIV Security Key",
            "family": "type4",
            "uid": "08 F1 D0 02",
            "uid_compact": "08F1D002",
            "atqa": "00 04",
            "sak": "0x20",
            "security_card": {
                "detected_applets": ["FIDO2 / CTAP2", "NIST PIV", "OpenPGP"],
                "fido2": {
                    "versions": ["U2F_V2", "FIDO_2_0", "FIDO_2_1"],
                    "aaguid": "2fc0579f-8113-47ea-b116-bb5a8db9202a",
                    "extensions": ["credProtect", "hmac-secret"],
                },
                "openpgp": {"aid": "D2760001240103040006123456780000", "version": "3.4"},
            },
        },
        "ndef_record_layout_array.json": [
            {"kind": "uri", "prefix": "https://", "uri": "ajrisi.github.io/field532"},
            {"kind": "text", "lang": "en", "text": "Saved Write-tab layout"},
        ],
        "saved_write_profile_with_lock_tlv.json": {
            "name": "NTAG213 Lock-TLV Profile",
            "lock_tlv_mode": "factory",
            "records": [{"kind": "uri", "prefix": "https://", "uri": "field532.dev"}],
        },
        "sealed_forensic_evidence_bundle_v1.json": {
            "format": "field532-sealed-evidence-v1",
            "sealed_utc": "2026-12-11T19:00:00Z",
            "payload": {
                "case_meta": {
                    "case_id": "CASE-F532-2026-001",
                    "analyst": "Field532 Corpus Generator",
                },
                "fleet_tags": [
                    {
                        "label": "Evidence Tag #1 (NTAG215)",
                        "tag": {
                            "schema": "field532-tag-dump-v2",
                            "protocol": "ISO14443-A",
                            "chip": "NTAG215",
                            "family": "type2",
                            "uid": "04 53 20 00 00 00 01",
                            "ndef_hex": fmt_hex(sample_ndef),
                        },
                    }
                ],
            },
        },
    }
    for jname, jobj in json_test_cases.items():
        emit(f"field532_json/{jname}", json.dumps(jobj, indent=2).encode("utf-8"), "field532_json")

    # =========================================================================
    # H2. EXTENDED TYPE 1, TYPE 2, ULTRALIGHT AES, TYPE-B & KEY DICTIONARY VECTORS
    # =========================================================================
    short_ndef = encode_ndef_message([(0x01, b"U", b"\x04f532.io/r", b"")])
    short_tlv = wrap_type2_tlv(short_ndef)

    # Original Innovision Jewel IRT5001 (96B pre-Topaz static Type 1)
    jewel96 = bytearray(96)
    jewel96[0:2] = b"\x00\x00"
    jewel96[2:6] = bytes.fromhex("04AA5511")
    jewel96[10:14] = bytes([0xE1, 0x10, 0x0C, 0x00])
    jewel96[14 : 14 + len(short_tlv)] = short_tlv
    emit(
        "chips_type1/innovision_jewel_irt5001_96b.bin",
        bytes(jewel96),
        "type1_topaz",
        "Original Innovision Jewel IRT5001 96B raw dump",
        support_status="supported",
        pn532_rf_mode="ISO14443-A Type 1 Jewel/Topaz",
    )

    # MIFARE Classic 2K (32 sectors / 2048B) & Flipper v4 MIFARE Plus SL0-SL3
    mfc2k = bytearray(2048)
    mfc2k[0:16] = build_mifare_block0(bytes.fromhex("2048BEEF"), sak=0x08, atqa_le=b"\x04\x00")
    for sec in range(32):
        t_off = (sec * 4 + 3) * 16
        mfc2k[t_off : t_off + 16] = build_mifare_trailer()
    emit(
        "chips_mifare/mifare_classic_2k_32sec_2048b.mfd",
        bytes(mfc2k),
        "mifare_classic",
        "MIFARE Classic 2K / Plus-in-SL1 (32 sectors, 2048B)",
        support_status="supported",
    )
    emit(
        "chips_mifare/mifare_classic_2k_32sec.nfc",
        mifare_binary_to_flipper_nfc(bytes(mfc2k)),
        "mifare_classic",
        "Flipper MIFARE Classic 2K dump",
        support_status="supported",
    )

    for fname, card_type, mem_sz, sl, sak_hex, atqa_hex in (
        ("mifare_plus_ev1_2k_sl3.nfc", "Plus EV1", "2K", "SL3", "20", "00 44"),
        ("mifare_plus_x_4k_sl2.nfc", "Plus X", "4K", "SL2", "11", "00 42"),
        ("mifare_plus_s_2k_sl1.nfc", "Plus S", "2K", "SL1", "08", "00 44"),
        ("mifare_plus_ev2_4k_sl0.nfc", "Plus EV2", "4K", "SL0", "20", "00 42"),
    ):
        mfp_flp = (
            "Filetype: Flipper NFC device\n"
            "Version: 4\n"
            "Device type: Mifare Plus\n"
            "UID: 04 51 62 73 84 95 A6\n"
            f"ATQA: {atqa_hex}\n"
            f"SAK: {sak_hex}\n"
            "# ISO14443-4A specific data\n"
            "T0: 75\nTA(1): 77\nTB(1): 80\nTC(1): 02\n"
            "T1...Tk: C1 05 2F 2F 01 BC D6\n"
            "# Mifare Plus specific data\n"
            f"Security Level: {sl}\n"
            f"Card Type: {card_type}\n"
            f"Memory Size: {mem_sz}\n"
        ).encode("utf-8")
        emit(
            f"chips_mifare_plus/{fname}",
            mfp_flp,
            "mifare_plus_flipper",
            f"Flipper MIFARE {card_type} {mem_sz} {sl}",
            support_status="supported",
            pn532_rf_mode="ISO14443-A / ISO14443-4A MIFARE Plus",
        )

    # Flipper v4 Type 4 Tag, ISO14443-3A, Mifare DESFire EV2 8K, ST25TB & ISO14443-3B/4B
    flp_t4t = (
        "Filetype: Flipper NFC device\n"
        "Version: 4\n"
        "Device type: Type 4 Tag\n"
        "UID: 04 44 55 66 77 88 99\n"
        "ATQA: 03 44\n"
        "SAK: 20\n"
        "# ISO14443-4A specific data\n"
        "T0: 75\nTA(1): 77\nTB(1): 81\nTC(1): 02\nT1...Tk: 80\n"
        "# Type 4 Tag specific data\n"
        f"NDEF Data Size: {len(sample_ndef)}\n"
        f"NDEF Data: {fmt_hex(sample_ndef)}\n"
    ).encode("utf-8")
    emit(
        "ndef_records/flipper_type4_tag_ndef_v4.nfc",
        flp_t4t,
        "type4_flipper",
        "Official Flipper v4 'Device type: Type 4 Tag' with NDEF Data field",
        support_status="supported",
        pn532_rf_mode="ISO14443-4A ISO-DEP",
    )

    flp_3a = (
        "Filetype: Flipper NFC device\n"
        "Version: 4\n"
        "Device type: ISO14443-3A\n"
        "UID: 08 11 22 33\n"
        "ATQA: 00 04\n"
        "SAK: 00\n"
    ).encode("utf-8")
    emit(
        "ndef_records/flipper_iso14443_3a_uid_only.nfc",
        flp_3a,
        "iso14443_3a_flipper",
        "Flipper raw ISO14443-3A UID-only tag",
        support_status="supported",
    )

    flp_desfire_ev2 = (
        "Filetype: Flipper NFC device\n"
        "Version: 4\n"
        "Device type: Mifare DESFire\n"
        "UID: 04 2F 19 0A CD 66 80\n"
        "ATQA: 03 44\n"
        "SAK: 20\n"
        "# ISO14443-4A specific data\n"
        "T0: 75\nTA(1): 77\nTB(1): 81\nTC(1): 02\nT1...Tk: 80\n"
        "# Mifare DESFire specific data\n"
        "PICC Version: 04 01 01 12 00 1A 05 04 01 01 02 01 1A 05 04 2F 19 0A CD 66 80 BA 54 10 20 30 40 24\n"
        "PICC Free Memory: 7936\n"
        "PICC Change Key ID: 00\n"
        "PICC Config Changeable: true\n"
        "PICC Free Create Delete: true\n"
        "PICC Free Directory List: true\n"
        "PICC Key Changeable: true\n"
        "PICC Max Keys: 01\n"
        "PICC Key 0 Version: 00\n"
        "Application Count: 1\n"
        "Application IDs: E1 04 00\n"
    ).encode("utf-8")
    emit(
        "desfire_flipper/flipper_mifare_desfire_ev2_8k.nfc",
        flp_desfire_ev2,
        "desfire_flipper",
        "Official Flipper MIFARE DESFire EV2 8K dump",
        support_status="supported",
        pn532_rf_mode="ISO14443-4A ISO-DEP",
    )

    sri512_blks = [struct.pack("<I", 0xFFFFFFFF if i > 6 else (0x53524900 + i)) for i in range(16)]
    sri512_uid = bytes.fromhex("D00218AA11223344")
    emit(
        "iso14443_b_st25tb/st25tb512_sri512.nfc",
        build_st25tb_flipper_nfc(sri512_uid, "512AT", sri512_blks, b"\xFF\xFF\xFF\xFF"),
        "st25tb_type_b",
        "STMicro SRI512 / ST25TB512-AT (16 x 4B blocks + OTP)",
        support_status="supported",
        pn532_rf_mode="ISO14443-2B ST25TB (InCommunicateThru)",
    )
    emit(
        "iso14443_b_st25tb/st25tb512_sri512_68b.bin",
        b"".join(sri512_blks) + b"\xFF\xFF\xFF\xFF",
        "st25tb_type_b",
        "Raw 68B (16 blocks + OTP) SRI512 / ST25TB512 dump",
        support_status="supported",
        pn532_rf_mode="ISO14443-2B ST25TB (InCommunicateThru)",
    )

    srix4k_blks = [struct.pack("<I", 0xFFFFFFFF if i > 15 else (0x04000000 | i)) for i in range(128)]
    srix4k_uid = bytes.fromhex("D00203BB55667788")
    emit(
        "iso14443_b_st25tb/srix4k_st25tb04k.nfc",
        build_st25tb_flipper_nfc(srix4k_uid, "X4K", srix4k_blks, b"\xFF\xFF\xFF\xFE"),
        "st25tb_type_b",
        "STMicro SRIX4K / ST25TB04K (128 x 4B blocks + System OTP)",
        support_status="supported",
        pn532_rf_mode="ISO14443-2B ST25TB (InCommunicateThru)",
    )
    emit(
        "iso14443_b_st25tb/srix4k_st25tb04k_516b.bin",
        b"".join(srix4k_blks) + b"\xFF\xFF\xFF\xFE",
        "st25tb_type_b",
        "Raw 516B (128 blocks + OTP) SRIX4K dump",
        support_status="supported",
        pn532_rf_mode="ISO14443-2B ST25TB (InCommunicateThru)",
    )

    for dev_b, fname_b in (
        ("ISO14443-3B", "flipper_iso14443_3b_raw.nfc"),
        ("ISO14443-4B", "flipper_iso14443_4b_smartcard.nfc"),
    ):
        flp_b = (
            "Filetype: Flipper NFC device\n"
            "Version: 4\n"
            f"Device type: {dev_b}\n"
            "UID: E0 02 22 33\n"
            f"# {dev_b} specific data\n"
            "Application data: 00 00 00 00\n"
            "Protocol info: 71 81 80\n"
        ).encode("utf-8")
        emit(
            f"iso14443_b_st25tb/{fname_b}",
            flp_b,
            "iso14443_b_flipper",
            f"Flipper {dev_b} Type-B dump",
            support_status="supported",
            pn532_rf_mode="ISO14443-B (106 kbps 10% ASK BPSK)",
        )

    # Also emit third-party multi-width key dict + .mct + .eml + .picopass synthetic vectors
    emit(
        "third_party_formats/multi_width_keys.dic",
        (
            "# Multi-width key dictionary (4B / 6B / 8B / 16B / 24B)\n"
            "12345678\n"
            "A0A1A2A3A4A5\n"
            "D3F7D3F7D3F7\n"
            "AEA684A6DAB23278\n"
            "49454D4B41455242214E4143554F5946\n"
            "010203040506070801020304050607080102030405060708\n"
        ).encode("utf-8"),
        "multi_width_key_dict",
        "4B/6B/8B/16B/24B multi-width key dictionary",
        support_status="supported",
        pn532_rf_mode="Key Dictionary / Auxiliary",
    )
    emit(
        "third_party_formats/sample_mifare_classic.mct",
        (
            "+Sector: 0\n"
            "01020304040804000000000000000000\n"
            "00000000000000000000000000000000\n"
            "00000000000000000000000000000000\n"
            "------------FF078069A0A1A2A3A4A5\n"
            "+Sector: 1\n"
            "0308D101045402656E4DFE0000000000\n"
            "00000000000000000000000000000000\n"
            "00000000000000000000000000000000\n"
            "D3F7D3F7D3F77F078840FFFFFFFFFFFF\n"
        ).encode("utf-8"),
        "third_party_mct_eml",
        "MifareClassicTool .mct dump with masked Key A",
        support_status="supported",
        pn532_rf_mode="ISO14443-A MIFARE Classic",
    )
    emit(
        "third_party_formats/sample_picopass_2ks.picopass",
        (
            "Filetype: Flipper Picopass device\n"
            "Version: 1\n"
            "Credential: 00 00 C0 00 45 02 1E 58\n"
            "Block 0: 6D C2 5B 15 FE FF 12 E0\n"
            "Block 1: 12 FF FF FF 7F 1F FF 3C\n"
            "Block 2: FF FF FF FF 05 FE FF FF\n"
            "Block 6: 00 00 00 00 00 00 00 03\n"
            "Block 7: 78 36 02 A2 28 30 10 E8\n"
        ).encode("utf-8"),
        "third_party_picopass",
        "Flipper Picopass / HID iCLASS 2KS dump",
        support_status="supported",
        pn532_rf_mode="ISO14443-2B PicoPass BPSK (InCommunicateThru)",
    )

    # =========================================================================
    # H3. ISO 14443-4 SMARTCARDS, MAGIC GEN3/GEN4 & RAW INCOMMUNICATETHRU VECTORS
    # =========================================================================
    def _kovio_crc16(data_no_crc: bytes) -> bytes:
        crc = 0xFFFF
        for b in data_no_crc:
            crc ^= (b << 8)
            for _ in range(8):
                crc = (((crc << 1) ^ 0x1021) & 0xFFFF) if (crc & 0x8000) else ((crc << 1) & 0xFFFF)
        return bytes([(crc >> 8) & 0xFF, crc & 0xFF])

    # Kovio / Thinfilm NFC Barcode (16B & 32B ISO 14443-A anticollision-less bit stream via InCommunicateThru)
    kovio16 = bytearray(16)
    kovio16[0] = 0x80 | 0x37  # Bit7=1 + Kovio Mfg ID 0x37
    kovio16[1] = 0x04  # URI prefix https://
    kovio16[2:14] = b"field532.dev"
    kovio16[14:16] = _kovio_crc16(bytes(kovio16[:14]))
    emit(
        "raw_thru/type_a_barcode/kovio_thinfilm_nfc_barcode_16b.bin",
        bytes(kovio16),
        "kovio_nfc_barcode",
        "Kovio / Thinfilm 128-bit NFC Barcode (PN532 InCommunicateThru Type A, RxCRC off)",
        support_status="supported",
        pn532_rf_mode="ISO14443-A Raw InCommunicateThru (No Anticollision)",
    )
    kovio32 = bytearray(32)
    kovio32[0] = 0x80 | 0x37
    kovio32[1] = 0x04
    kovio32[2:27] = b"ajrisi.github.io/field532"
    kovio32[30:32] = _kovio_crc16(bytes(kovio32[:30]))
    emit(
        "raw_thru/type_a_barcode/kovio_thinfilm_nfc_barcode_32b.bin",
        bytes(kovio32),
        "kovio_nfc_barcode",
        "Kovio / Thinfilm 256-bit NFC Barcode",
        support_status="supported",
        pn532_rf_mode="ISO14443-A Raw InCommunicateThru (No Anticollision)",
    )

    # ISO 14443-4A/B Smartcard & Magic Gen3/Gen4 Profiles
    if True:
        smartcard_14a_jsons: dict[str, dict[str, object]] = {
            "mifare_desfire_mf3icd40_legacy_3des.json": {
                "schema": "field532-tag-dump-v2",
                "schema_version": 2,
                "protocol": "ISO14443-4A",
                "chip": "MIFARE DESFire (MF3ICD40 Legacy 4K)",
                "family": "desfire",
                "uid": "04 12 34 56 78 9A 80",
                "atqa": "03 44",
                "sak": "0x20",
                "desfire": {"hw_major": 0, "hw_minor": 2, "cipher": "DES/2TDEA (0x0A)", "storage_bytes": 4096},
            },
            "mifare_desfire_light_mf2dlhx0_640b.json": {
                "schema": "field532-tag-dump-v2",
                "schema_version": 2,
                "protocol": "ISO14443-4A",
                "chip": "MIFARE DESFire Light (MF2DLHX0 640B)",
                "family": "desfire",
                "uid": "04 DL 01 22 33 44 80".replace("DL", "D1"),
                "atqa": "03 44",
                "sak": "0x20",
                "desfire": {"variant": "DESFire Light", "fixed_files": [0, 1, 2, 3, 4], "lrp_capable": True},
            },
            "ntag413_dna_type4_sun_cmac.json": {
                "schema": "field532-tag-dump-v2",
                "schema_version": 2,
                "protocol": "ISO14443-4A",
                "chip": "NTAG 413 DNA (NT4H1321G0)",
                "family": "type4",
                "uid": "04 41 30 11 22 33 80",
                "atqa": "03 44",
                "sak": "0x20",
                "ndef_bytes": 160,
                "sun_mode": "plain_uid_counter_aes_cmac",
            },
            "ntag424_dna_tagtamper_nt4h2421tx.json": {
                "schema": "field532-tag-dump-v2",
                "schema_version": 2,
                "protocol": "ISO14443-4A",
                "chip": "NTAG 424 DNA TagTamper (NT4H2421Tx)",
                "family": "desfire",
                "uid": "04 42 47 77 88 99 80",
                "atqa": "03 44",
                "sak": "0x20",
                "desfire": {"sdm_enabled": True, "tag_tamper_cmd_0xf7": {"perm_status": "C", "curr_status": "O"}},
            },
            "ospt_cipurse_transit_aes128.json": {
                "schema": "field532-tag-dump-v2",
                "schema_version": 2,
                "protocol": "ISO14443-4A",
                "chip": "OSPT CIPURSE Rev2 Transit Smartcard",
                "family": "type4",
                "uid": "04 C1 90 11 22 33 80",
                "atqa": "00 04",
                "sak": "0x20",
                "cipurse": {"aid": "4144204631", "profile": "CIPURSE-T", "auth_cmd": "00 84 / 00 82 AES-128"},
            },
            "apple_vas_pass_ecp2.json": {
                "schema": "field532-tag-dump-v2",
                "schema_version": 2,
                "protocol": "ISO14443-4A",
                "chip": "Apple Wallet VAS (OSE.VAS.01)",
                "family": "type4",
                "uid": "08 A9 91 E2",
                "atqa": "00 04",
                "sak": "0x20",
                "mobile_wallet": {"protocol": "Apple VAS", "aid": "4F53452E5641532E3031", "ecp_frame": "6A 02 C8 01 00 03"},
            },
            "google_smart_tap_loyalty.json": {
                "schema": "field532-tag-dump-v2",
                "schema_version": 2,
                "protocol": "ISO14443-4A",
                "chip": "Google Wallet Smart Tap 2.1",
                "family": "type4",
                "uid": "08 G0 06 1E".replace("G", "6"),
                "atqa": "00 04",
                "sak": "0x20",
                "mobile_wallet": {"protocol": "Google Smart Tap", "aid": "A000000476D0000111"},
            },
            "hid_seos_credential_adf.json": {
                "schema": "field532-tag-dump-v2",
                "schema_version": 2,
                "protocol": "ISO14443-4A",
                "chip": "HID Seos Contactless Credential",
                "family": "type4",
                "uid": "08 5E 05 01",
                "atqa": "00 04",
                "sak": "0x20",
                "seos": {"aid": "A0000004400001010001", "diversification": "CMAC-AES-128"},
            },
            "magic_gen3_gen4_gtu_capabilities.json": {
                "schema": "field532-tag-dump-v2",
                "schema_version": 2,
                "protocol": "ISO14443-A",
                "chip": "Magic Gen4 GTU / Gen3 APDU Clone Card",
                "family": "mifare_classic",
                "uid": "11 22 33 44",
                "atqa": "00 04",
                "sak": "0x08",
                "magic_card": {"gen3_write_block0_apdu": "90 F0 CC CC 10", "gen4_cmd_prefix": "CF 00 00 00 00"},
            },
        }
        for jname, jobj in smartcard_14a_jsons.items():
            emit(
                f"smartcards/iso14443_4a/{jname}",
                json.dumps(jobj, indent=2).encode("utf-8"),
                "smartcard_iso14443_4",
                f"PN532 smartcard & magic card profile: {jobj['chip']}",
                support_status="supported",
                pn532_rf_mode="ISO14443-4A ISO-DEP",
            )

        # ISO 14443-2B Raw InCommunicateThru (SR176, ASK CTS512B, CryptoRF, Innovatron B')
        sr176_bin = b"".join(struct.pack("<H", 0x1760 + i) for i in range(11))
        emit(
            "raw_thru/iso14443_b/st_sr176_22b.bin",
            sr176_bin,
            "iso14443_2b_sr176",
            "STMicro SR176 176-bit ISO 14443-2B tag (PN532 InCommunicateThru)",
            support_status="supported",
            pn532_rf_mode="ISO14443-2B SR176 (InCommunicateThru)",
        )
        cts512_bin = b"".join(struct.pack(">H", 0xC750 + i) for i in range(32))
        emit(
            "raw_thru/iso14443_b/ask_cts512b_cticket_64b.bin",
            cts512_bin,
            "iso14443_2b_ask_cts",
            "ASK CTS512B C-Ticket ISO 14443-2B paper transit ticket (PN532 InCommunicateThru)",
            support_status="supported",
            pn532_rf_mode="ISO14443-2B ASK CTS (InCommunicateThru)",
        )

        for jname_b, jobj_b in {
            "atmel_cryptorf_at88rf04c_14b.json": {
                "schema": "field532-tag-dump-v2",
                "schema_version": 2,
                "protocol": "ISO14443-B",
                "chip": "Atmel / Microchip CryptoRF AT88RF04C",
                "family": "cryptorf",
                "uid": "50 23 45 67",
                "atqb_hex": "50 23 45 67 00 00 00 00 00 00 71 71",
                "cryptorf": {"user_zones": 4, "block_bytes": 16, "cipher": "CryptoMemory"},
            },
            "innovatron_14443_b_prime_calypso_cts.json": {
                "schema": "field532-tag-dump-v2",
                "schema_version": 2,
                "protocol": "ISO14443-B",
                "chip": "Innovatron ISO 14443-B' (B-Prime Legacy Calypso CD97/GTML)",
                "family": "b_prime",
                "uid": "1F A2 B3 C4",
                "innovatron_b_prime": {"apgen_cmd": "01 0F FF FF 00 10", "atr_hex": "0F 45 02 1F A2 B3 C4"},
            },
        }.items():
            emit(
                f"raw_thru/iso14443_b/{jname_b}",
                json.dumps(jobj_b, indent=2).encode("utf-8"),
                "iso14443_2b_thru",
                str(jobj_b["chip"]),
                support_status="supported",
                pn532_rf_mode="ISO14443-B / B-Prime (InCommunicateThru)",
            )

    # =========================================================================
    # I. NFCIP-1 PEER-TO-PEER LLCP/SNEP & ARCADE / TOY-TO-LIFE VECTORS
    # =========================================================================
    # I.1 ISO/IEC 18092 NFCIP-1 Peer-to-Peer LLCP 1.1 + SNEP v1.0 PUT NDEF Beam Frame
    snep_pdu = bytes([0x10, 0x02]) + struct.pack(">I", len(sample_ndef)) + sample_ndef
    llcp_i_header = bytes([(0x04 << 2) | 0x03, ((0x0C & 0x03) << 6) | 0x20, 0x00])
    emit(
        "nfcip1_p2p/llcp_snep_put_ndef_beam.bin",
        llcp_i_header + snep_pdu,
        "nfcip1_llcp_snep",
        "ISO 18092 NFCIP-1 LLCP Information PDU + SNEP v1.0 PUT NDEF frame (PN532 InJumpForDEP / TgInitAsTarget)",
        support_status="supported",
        pn532_rf_mode="ISO18092 NFCIP-1 DEP (106/212/424 kbps)",
    )

    # I.2 Extended Toy-to-Life & Arcade (Pokemon Rumble U Ultralight C & Sega Aime / Banapassport 1K)
    rumble_uid = bytes.fromhex("0452554D424C45")
    rumble_bin = build_type2_binary(
        "MIFARE Ultralight C",
        rumble_uid,
        b"PKMN-RUMBLE-U\x00\x00\x00" + bytes.fromhex("0019000100640000"),
        has_ndef_cc=False,
    )
    emit(
        "gaming_extended/pokemon_rumble_u_figure_mfuc_192b.bin",
        rumble_bin,
        "gaming_arcade_extended",
        "Nintendo Pokemon Rumble U 192B MIFARE Ultralight C figure dump",
        support_status="supported",
        pn532_rf_mode="ISO14443-A Type 2",
    )
    aime_1k = bytearray(1024)
    aime_1k[0:16] = build_mifare_block0(bytes.fromhex("A13E5320"), sak=0x08)
    aime_1k[32:48] = bytes.fromhex("00000000000012345678901234567890")  # Block 2 20-digit access code BCD
    for sec in range(16):
        t_off = (sec * 4 + 3) * 16
        aime_1k[t_off : t_off + 16] = build_mifare_trailer(key_a=bytes.fromhex("574343467632"))
    emit(
        "gaming_extended/sega_aime_banapassport_arcade_1k.mfd",
        bytes(aime_1k),
        "gaming_arcade_extended",
        "Sega Aime / Bandai Namco Banapassport MIFARE Classic 1K arcade IC card",
        support_status="supported",
        pn532_rf_mode="ISO14443-A MIFARE Classic 1K",
    )

    # H. Malformed & Boundary Parser Fuzzing Vectors (`fuzz_malformed/`)
    if include_fuzz:
        def emit_fuzz(rel: str, data: bytes) -> None:
            emit(rel, data, "fuzz_malformed", support_status="fuzz")

        bad_bcc = bytearray(raw_540)
        bad_bcc[3] ^= 0xFF
        bad_bcc[8] ^= 0x55
        emit_fuzz("fuzz_malformed/type2_corrupted_bcc0_bcc1.bin", bytes(bad_bcc))
        emit_fuzz(
            "fuzz_malformed/type2_tlv_len_overflow_1byte.bin",
            build_type2_binary("NTAG213", uid_215, b"\x03\xFA" + b"A" * 20),
        )
        emit_fuzz(
            "fuzz_malformed/type2_tlv_len_overflow_3byte.bin",
            build_type2_binary("NTAG213", uid_215, b"\x03\xFF\x7F\xFF" + b"B" * 24),
        )
        emit_fuzz(
            "fuzz_malformed/type2_tlv_zero_loops_no_terminator.bin",
            build_type2_binary("NTAG213", uid_215, b"\x00" * 64 + b"\x01\x03\xA0\x0C\x34" * 16),
        )

        fuzz_ndefs: dict[str, bytes] = {
            "empty_zero_bytes.ndef": b"",
            "empty_ndef_record_d00000.ndef": b"\xD0\x00\x00",
            "truncated_header_2bytes.ndef": b"\xD1\x01",
            "payload_length_exceeds_eof.ndef": b"\xD1\x01\x7F\x54\x02enTruncated",
            "long_32bit_length_exceeds_eof.ndef": b"\xC1\x01\x00\x01\x00\x00\x54\x02enShort",
            "dangling_unterminated_cf_chunk.ndef": encode_ndef_record(
                0x02, b"text/plain", b"Dangling chunk with no final CF=0", mb=True, me=False, cf=True
            ),
            "missing_mb_and_me_flags.ndef": encode_ndef_record(
                0x01, b"U", b"\x04example.com", mb=False, me=False
            ),
            "invalid_utf8_in_text_record.ndef": encode_ndef_record(
                0x01, b"T", b"\x02en\xFF\xFE\xFD\x80\xC0\xAF"
            ),
            "unknown_tnf_0x07.ndef": encode_ndef_record(0x07, b"X", b"UnknownTNF"),
            "deeply_nested_smart_poster.ndef": encode_ndef_record(
                0x01,
                b"Sp",
                encode_ndef_record(0x01, b"Sp", sample_ndef),
            ),
        }
        for fname, blob in fuzz_ndefs.items():
            emit_fuzz(f"fuzz_malformed/{fname}", blob)

        for odd_len in (0, 3, 15, 533, 1023, 4097):
            blob = bytes((i * 31 + 7) & 0xFF for i in range(odd_len))
            emit_fuzz(f"fuzz_malformed/odd_binary_size_{odd_len}b.bin", blob)

        quirky_flp = (
            "Filetype: Flipper NFC device\r\nVersion: 2\r\nDevice type: NTAG213\r\n"
            "UID: 04 11 22 33 44 55 66\r\nATQA: 44 00\r\nSAK: 00\r\n"
            "Page 5: 66 69 65 6C\r\nPage 4: 03 0B D1 01\r\nPage 3: E1 10 12 00\r\n"
            "Page 6: 64 35 33 32\r\nPage 0: 04 11 22 BD\r\nPage 1: 33 44 55 66\r\n"
            "Page 2: 00 48 00 00\r\nPage 7: FE 00 00 00\r\n"
        ).encode("utf-8")
        emit_fuzz("fuzz_malformed/flipper_v2_crlf_out_of_order_pages.nfc", quirky_flp)
        emit_fuzz(
            "fuzz_malformed/corrupt_truncated.json",
            b'{"schema":"field532-tag-dump-v2","pages":[',
        )
        emit_fuzz("fuzz_malformed/empty_object.json", b"{}")
        emit_fuzz(
            "fuzz_malformed/flipper_emv_resource_not_tag.nfc",
            b"Filetype: Flipper EMV resources\nVersion: 1\nA0000000031010: VISA\n",
        )

    added = len(manifest.files) - start_files
    print(f"  [OK] Generated {added} synthetic protocol & adversarial fuzzing files.")


# =============================================================================
# CLI & SUMMARY REPORTING
# =============================================================================


def print_sources_table() -> None:
    print(f"{'KEY':<24} {'PN532':<6} {'~FILES':>7}  {'REPOSITORY':<44} DESCRIPTION")
    print("-" * 124)
    for s in REMOTE_SOURCES:
        flag = "YES" if s.pn532_capable else "OPT"
        print(f"{s.key:<24} {flag:<6} {s.approx_files:>7}  {s.repo:<44} {s.description}")


def prune_unindexed_corpus_files(out_root: Path, manifest: CorpusManifest) -> int:
    """Remove stale files and empty directories from prior corpus versions not present in the active manifest."""
    indexed = {str(entry["path"]) for entry in manifest.files}
    removed = 0
    for sub in ("remote", "converted", "synthetic"):
        sub_root = out_root / sub
        if not sub_root.exists():
            continue
        for p in sorted(sub_root.rglob("*"), reverse=True):
            if p.is_file():
                rel_posix = p.relative_to(out_root).as_posix()
                if rel_posix not in indexed:
                    p.unlink()
                    removed += 1
            elif p.is_dir():
                try:
                    next(p.iterdir())
                except StopIteration:
                    p.rmdir()
    return removed


def write_manifest_and_summary(out_root: Path, manifest: CorpusManifest) -> Path:
    by_ext: dict[str, int] = {}
    by_cat: dict[str, int] = {}
    by_route: dict[str, int] = {}
    by_status: dict[str, int] = {}
    by_rf: dict[str, int] = {}
    total_bytes = 0

    for entry in manifest.files:
        ext = str(entry["ext"]) or "(none)"
        cat = str(entry["category"])
        rt = str(entry["expected_parser"])
        st = str(entry.get("support_status", "supported"))
        rf = str(entry.get("pn532_rf_mode", "ISO14443-A"))
        sz = int(entry["bytes"])
        total_bytes += sz
        by_ext[ext] = by_ext.get(ext, 0) + 1
        by_cat[cat] = by_cat.get(cat, 0) + 1
        by_route[rt] = by_route.get(rt, 0) + 1
        by_status[st] = by_status.get(st, 0) + 1
        by_rf[rf] = by_rf.get(rf, 0) + 1

    manifest_doc = {
        "corpus": "field532-pn532-nfc-test-corpus",
        "version": "2.3.1",
        "generated_utc": manifest.generated_utc,
        "total_files": len(manifest.files),
        "total_bytes": total_bytes,
        "dedupe_enabled": manifest.dedupe,
        "skipped_duplicates": manifest.skipped_duplicates,
        "counts_by_support_status": dict(sorted(by_status.items(), key=lambda kv: (-kv[1], kv[0]))),
        "counts_by_pn532_rf_mode": dict(sorted(by_rf.items(), key=lambda kv: (-kv[1], kv[0]))),
        "counts_by_extension": dict(sorted(by_ext.items(), key=lambda kv: (-kv[1], kv[0]))),
        "counts_by_category": dict(sorted(by_cat.items(), key=lambda kv: (-kv[1], kv[0]))),
        "counts_by_field532_parser": dict(sorted(by_route.items(), key=lambda kv: (-kv[1], kv[0]))),
        "errors": manifest.errors,
        "files": manifest.files,
    }
    manifest_path = out_root / "manifest.json"
    manifest_path.write_text(json.dumps(manifest_doc, indent=2), encoding="utf-8")

    readme_lines = [
        "# Field532 Full-Spectrum PN532 NFC Test Corpus",
        "",
        f"- **Generated (UTC)**: `{manifest.generated_utc}`",
        f"- **Total Files**: `{len(manifest.files):,}` (`{total_bytes / (1024 * 1024):.2f} MiB`)",
        f"- **Support Tiers**: `{json.dumps(manifest_doc['counts_by_support_status'])}`",
        "",
        "## Coverage by PN532 RF Interface",
        "",
        "| PN532 RF Mode | Files |",
        "| :--- | ---: |",
    ]
    for rf, cnt in sorted(by_rf.items(), key=lambda kv: (-kv[1], kv[0])):
        readme_lines.append(f"| `{rf}` | {cnt:,} |")
    readme_lines.extend(
        [
            "",
            "## Coverage by Parser Route",
            "",
            "| Route | Files |",
            "| :--- | ---: |",
        ]
    )
    for rt, cnt in sorted(by_route.items(), key=lambda kv: (-kv[1], kv[0])):
        readme_lines.append(f"| `{rt}` | {cnt:,} |")
    (out_root / "README_CORPUS.md").write_text("\n".join(readme_lines) + "\n", encoding="utf-8")
    return manifest_path


def bundle_corpus_zip(out_root: Path) -> Path:
    zip_path = out_root.with_suffix(".zip")
    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for file_path in sorted(out_root.rglob("*")):
            if file_path.is_file():
                zf.write(file_path, arcname=file_path.relative_to(out_root.parent))
    return zip_path


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Build a complete PN532-capable 13.56 MHz NFC/RFID test corpus for Field532."
    )
    parser.add_argument(
        "-o",
        "--output-dir",
        type=Path,
        default=Path("nfc_corpus"),
        help="Destination folder for the NFC test corpus (default: ./nfc_corpus)",
    )
    parser.add_argument(
        "--list-sources",
        action="store_true",
        help="List all configured public GitHub NFC dump sources and exit",
    )
    parser.add_argument(
        "--sources",
        type=str,
        default="",
        help="Comma-separated subset of remote source keys to harvest",
    )
    parser.add_argument(
        "--include-non-pn532",
        action="store_true",
        help="Also harvest non-PN532 ISO 15693 bulk repositories (e.g. flipper_tonies_slix)",
    )
    parser.add_argument(
        "--max-per-source",
        type=int,
        default=0,
        help="Cap files fetched per remote repository (0 = unlimited)",
    )
    parser.add_argument(
        "--quick",
        action="store_true",
        help="Fast smoke-test harvest (caps remote downloads to 35 files per repo)",
    )
    parser.add_argument(
        "--workers",
        type=int,
        default=4,
        help="Concurrent GitHub download workers (default: 4)",
    )
    parser.add_argument(
        "--dedupe",
        action="store_true",
        help="Deduplicate byte-identical remote files by SHA-256",
    )
    parser.add_argument(
        "--reclassify",
        action="store_true",
        help="Offline upgrade: re-classify existing on-disk remote/ files and regenerate converted/ + synthetic/ + manifest.json",
    )
    parser.add_argument(
        "--skip-remote",
        action="store_true",
        help="Offline mode: generate only local synthetic protocol & fuzzing vectors",
    )
    parser.add_argument(
        "--skip-conversions",
        action="store_true",
        help="Skip cross-compiling downloaded Proxmark3/Metrodroid/MCT/Flipper dumps",
    )
    parser.add_argument(
        "--skip-synthetic",
        action="store_true",
        help="Skip generating synthetic spec-complete & fuzzing vectors",
    )
    parser.add_argument(
        "--skip-extended",
        action="store_true",
        help="Skip generating extended auxiliary protocol vectors",
    )
    parser.add_argument(
        "--skip-fuzz",
        action="store_true",
        help="Omit malformed/adversarial fuzzing vectors under synthetic/fuzz_malformed/",
    )
    parser.add_argument(
        "--zip",
        action="store_true",
        help="Also bundle the finished corpus directory into <output-dir>.zip",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    if args.list_sources:
        print_sources_table()
        return 0

    out_root: Path = args.output_dir.resolve()
    out_root.mkdir(parents=True, exist_ok=True)
    manifest = CorpusManifest(dedupe=args.dedupe)

    max_per_source = args.max_per_source
    if args.quick and max_per_source == 0:
        max_per_source = 35

    downloaded_paths: list[Path] = []
    if args.reclassify:
        for stale_dir in (out_root / "converted", out_root / "synthetic"):
            if stale_dir.exists():
                shutil.rmtree(stale_dir)
        downloaded_paths = reclassify_existing_remote_files(out_root, manifest)
    elif not args.skip_remote:
        source_by_key = {s.key: s for s in REMOTE_SOURCES}
        if args.sources.strip():
            wanted = [k.strip() for k in args.sources.split(",") if k.strip()]
            unknown = [k for k in wanted if k not in source_by_key]
            if unknown:
                print(
                    f"[ERROR] Unknown --sources key(s): {', '.join(unknown)}. "
                    "Run with --list-sources to inspect valid keys.",
                    file=sys.stderr,
                )
                return 2
            selected = [source_by_key[k] for k in wanted]
        else:
            selected = [
                s for s in REMOTE_SOURCES if s.pn532_capable or args.include_non_pn532
            ]

        downloaded_paths = harvest_remote_sources(
            out_root,
            manifest,
            selected,
            max_per_source=max_per_source,
            workers=max(1, args.workers),
        )

    if downloaded_paths and not args.skip_conversions:
        convert_downloaded_dumps(out_root, manifest, downloaded_paths)

    if not args.skip_synthetic:
        generate_synthetic_corpus(
            out_root,
            manifest,
            include_extended=not args.skip_extended,
            include_fuzz=not args.skip_fuzz,
        )

    pruned = prune_unindexed_corpus_files(out_root, manifest)
    if pruned:
        print(f"  [CLEAN] Pruned {pruned} stale unindexed file(s) from prior corpus runs.")
    manifest_path = write_manifest_and_summary(out_root, manifest)
    total_mib = sum(int(f["bytes"]) for f in manifest.files) / (1024 * 1024)

    status_counts: dict[str, int] = {}
    route_counts: dict[str, int] = {}
    for f in manifest.files:
        st = str(f.get("support_status", "supported"))
        status_counts[st] = status_counts.get(st, 0) + 1
        rt = str(f["expected_parser"])
        route_counts[rt] = route_counts.get(rt, 0) + 1

    print("\n" + "=" * 72)
    print(f"Field532 PN532 NFC Corpus Ready: {out_root}")
    print(f"Total files  : {len(manifest.files):,} ({total_mib:.2f} MiB)")
    print(
        "Support tiers: "
        + ", ".join(f"{k}={v}" for k, v in sorted(status_counts.items(), key=lambda kv: -kv[1]))
    )
    print("By route     :")
    for rt, cnt in sorted(route_counts.items(), key=lambda kv: -kv[1]):
        print(f"  - {rt:<40} : {cnt:>5,}")
    if manifest.errors:
        print(f"Warnings     : {len(manifest.errors)} remote source(s) had errors (recorded in manifest.json)")
    print(f"Manifest     : {manifest_path}")

    if args.zip:
        zpath = bundle_corpus_zip(out_root)
        print(f"ZIP Archive  : {zpath} ({zpath.stat().st_size / (1024 * 1024):.2f} MiB)")
    print("=" * 72)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())