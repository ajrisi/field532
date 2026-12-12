// Complete User-Facing NDEF Record & Field Documentation (All 32 Record Types)
// Used for modal descriptions and per-field hover tooltips in Field532.

export const COMMON_FIELD_DOCS = {
  id: 'Optional NDEF Record ID (sets the IL flag in the NDEF header). Accepts any short ASCII/UTF-8 string (up to 255 bytes). Used to reference this record from another record such as Connection Handover (ac) or URI cross-references. Leave blank for normal tags.',
};

export const RECORD_DOCS = {
  text: {
    summary: 'Stores human-readable plain text with a language tag (NFC Forum Well-Known RTD "T"). Use for labels, asset IDs, instructions, serial notes, or multi-language messages.',
    fields: {
      text: 'The plain text message stored on the tag. Accepts any Unicode characters (UTF-8 or UTF-16). Keep concise on smaller tags like NTAG213 (144 bytes total).',
      lang: 'IANA / ISO 639-1 language code (e.g. "en", "en-US", "fr", "de", "es", "ja"). Up to 63 ASCII characters. Tells the reader which language this text is written in.',
      encoding: 'Character encoding flag stored in bit 7 of the Text status byte. UTF-8 (0) is compact and recommended for Latin text; UTF-16 (1) uses 2 bytes per character and can be smaller for CJK scripts.',
    },
  },
  uri: {
    summary: 'Stores a clickable link or action URI using compact prefix compression (NFC Forum Well-Known RTD "U"). Use for websites, deep links, app shortcuts, or custom URI schemes.',
    fields: {
      prefix: 'One of the 36 standard NFC Forum URI prefix codes (0x00 to 0x23) compressed into a single byte to save tag space. Choose "(none / custom scheme)" (0x00) for schemes not in the list such as shortcuts:// or homeassistant://.',
      uri: 'The remainder of the URI after the selected prefix (e.g. "example.com/page" when prefix is "https://"). If you paste a full URL that already starts with the selected prefix, Field532 avoids duplicating it.',
    },
  },
  smart_poster: {
    summary: 'Bundles a URL with a display title, optional action hint, linked resource size, MIME type, and an embedded icon image (NFC Forum Well-Known RTD "Sp"). Use for rich posters, kiosk signage, or branded links.',
    fields: {
      uri: 'Required target URL (nested RTD "U" record), e.g. "https://example.com". Opens when the user taps the Smart Poster.',
      title: 'Human-readable display title shown alongside the link (nested RTD "T" record), e.g. "Visit Museum Guide".',
      lang: 'ISO 639-1 language code for the title (e.g. "en", "fr", "es"). Up to 63 ASCII characters.',
      action: 'Optional recommended action (nested "act" record): 0 = Do the action (open URL/call/SMS), 1 = Save for later (bookmark), 2 = Open for editing. Leave Default to omit the action record.',
      size: 'Optional 32-bit unsigned integer (nested "s" record) stating the size in bytes of the linked object (e.g. a file download). Helps a phone warn the user before downloading over cellular.',
      mime_type: 'Optional MIME type of the linked resource (nested "t" record), e.g. "text/html", "application/pdf", or "audio/mpeg". Tells the reader what kind of content the URL points to.',
      icon: 'Optional embedded image icon (nested MIME record such as image/png, image/gif, or image/svg+xml). Keep icons very small (under 300-700 bytes) so they fit inside NTAG215/216 capacity.',
    },
  },
  wifi: {
    summary: 'Stores Wi-Fi credentials in Wi-Fi Simple Configuration (WSC) format (MIME "application/vnd.wfa.wsc"). Tap an Android phone (or compatible reader) to join a Wi-Fi network without typing the password.',
    fields: {
      ssid: 'Exact Wi-Fi network name (SSID), case-sensitive (1 to 32 UTF-8 bytes, WSC attribute 0x1045).',
      password: 'Wi-Fi passphrase / network key (WSC attribute 0x1027). Leave empty for Open networks. Note: stored unencrypted on the NFC tag.',
      auth: 'Authentication type (WSC attribute 0x1003): WPA2-Personal (0x0020, most common), WPA/WPA2-Personal (0x0022), WPA-Personal (0x0002), Open (0x0001), or WPA2-Enterprise (0x0010).',
      encryption: 'Cipher suite (WSC attribute 0x100F): AES (0x0008, recommended for WPA2), AES/TKIP (0x000C), TKIP (0x0004), WEP (0x0002), or None (0x0001 for Open networks).',
      mac: 'Optional 6-byte access point MAC address (WSC attribute 0x1020), formatted as AA:BB:CC:DD:EE:FF. Leave blank to default to wildcard FF:FF:FF:FF:FF:FF.',
    },
  },
  vcard: {
    summary: 'Stores a digital business card in vCard 3.0 format (MIME "text/vcard"). Tap a phone to save contact details directly into the address book.',
    fields: {
      name: 'Full formatted contact name (vCard FN and N fields), e.g. "Ada Lovelace".',
      org: 'Company or organization name (vCard ORG field), e.g. "Acme Labs".',
      title: 'Job title or role (vCard TITLE field), e.g. "Hardware Engineer".',
      phone: 'Primary telephone number (vCard TEL field). International E.164 format like "+15551234567" works best across regions.',
      email: 'Primary email address (vCard EMAIL field), e.g. "ada@example.com".',
      url: 'Website or profile URL (vCard URL field), including scheme like "https://example.com".',
      address: 'Street/mailing address (vCard ADR field), e.g. "123 Main St, San Francisco, CA".',
      note: 'Free-form note attached to the contact (vCard NOTE field). Keep short to save tag memory.',
    },
  },
  calendar: {
    summary: 'Stores a calendar event in iCalendar VEVENT format (MIME "text/calendar"). Use on event badges, posters, or handouts so tapping adds the event to a calendar.',
    fields: {
      title: 'Event title / summary (iCalendar SUMMARY field), e.g. "Hardware Meetup".',
      start: 'Event start timestamp in basic ISO 8601 UTC format (DTSTART): YYYYMMDDTHHMMSSZ (e.g. "20261207T180000Z"). Hyphens and colons are stripped automatically.',
      end: 'Event end timestamp in basic ISO 8601 UTC format (DTEND): YYYYMMDDTHHMMSSZ (e.g. "20261207T193000Z").',
      location: 'Venue, room name, or address (iCalendar LOCATION field).',
      description: 'Short event notes or agenda (iCalendar DESCRIPTION field).',
    },
  },
  email: {
    summary: 'Creates a mailto: URI record (RTD "U" prefix 0x06) that opens the user\'s email composer pre-filled with recipient, subject, and body.',
    fields: {
      to: 'Recipient email address, e.g. "support@example.com". Multiple addresses can be comma-separated.',
      subject: 'Optional pre-filled email subject line (URL-encoded into ?subject=).',
      body: 'Optional pre-filled email message body (URL-encoded into &body=).',
    },
  },
  tel: {
    summary: 'Creates a tel: URI record (RTD "U" prefix 0x05) that prompts the phone to dial a phone number on tap. Use for emergency contacts, business cards, or signage.',
    fields: {
      number: 'Phone number to dial. International format with leading "+" (e.g. "+15551234567") is recommended so it works from any country.',
    },
  },
  sms: {
    summary: 'Creates an sms: URI record (RTD "U") that opens the SMS/Messages app with a recipient number and optional pre-filled text.',
    fields: {
      number: 'Recipient mobile number (e.g. "+15551234567").',
      body: 'Optional pre-filled SMS text message (URL-encoded as ?body=).',
    },
  },
  geo: {
    summary: 'Creates a geo: URI record (RTD "U") containing GPS coordinates that opens a maps app to that location. Use for trail markers, venues, or asset locations.',
    fields: {
      lat: 'Decimal latitude in degrees (-90.0 to +90.0), e.g. "37.7749". Positive = North, negative = South.',
      lon: 'Decimal longitude in degrees (-180.0 to +180.0), e.g. "-122.4194". Positive = East, negative = West.',
      query: 'Optional place name or search label (URL-encoded as ?q=), e.g. "Golden Gate Bridge".',
    },
  },
  bluetooth: {
    summary: 'Stores Bluetooth Out-of-Band (OOB) pairing data (MIME "application/vnd.bluetooth.ep.oob"). Tap a compatible device to pair with a Bluetooth speaker, headset, or sensor.',
    fields: {
      mac: '6-byte Bluetooth device MAC address (e.g. "AA:BB:CC:DD:EE:FF"). Automatically byte-reversed to little-endian as required by the Bluetooth OOB specification.',
      name: 'Optional human-readable Bluetooth Complete Local Name (EIR type 0x09), e.g. "Lab Speaker".',
      cod: 'Optional 3-byte (6 hex char) Bluetooth Class of Device (EIR type 0x0D), e.g. "240404" for a wearable headset or "200414" for a loudspeaker.',
    },
  },
  aar: {
    summary: 'Android Application Record (External Type "android.com:pkg"). Forces Android to launch a specific installed app (or open its Play Store page if not installed) when the tag is tapped.',
    fields: {
      package: 'Exact Android application package ID in reverse-domain notation (e.g. "com.spotify.music", "io.homeassistant.companion.android"). Ignored by iOS.',
    },
  },
  mime: {
    summary: 'Stores arbitrary typed data using an RFC 2046 MIME media type (NDEF TNF 0x02). Use for custom JSON configs, binary blobs, certificates, or small files read by your own app.',
    fields: {
      mime_type: 'Standard MIME type string in type/subtype format (e.g. "application/json", "text/plain", "application/octet-stream").',
      payload: 'The record body, either as UTF-8 text or as hex bytes (when "Interpret as hex bytes" is checked). You can also load a small file directly from disk.',
      as_hex: 'When checked, parses the Payload box as hexadecimal byte pairs (e.g. "DE AD BE EF") instead of UTF-8 text.',
    },
  },
  external: {
    summary: 'Stores application-specific data under a custom NFC Forum External Type name (NDEF TNF 0x04). Use when defining your own proprietary protocol or app-scoped payload.',
    fields: {
      ext_type: 'Reverse-domain external type in "domain:typename" format (e.g. "example.com:sensor" or "myorg.io:badge"). Must be lowercase ASCII with a colon.',
      payload: 'Application-defined payload as UTF-8 text or raw hex bytes.',
      as_hex: 'When checked, interprets the Payload box as hexadecimal bytes rather than UTF-8 text.',
    },
  },
  absolute_uri: {
    summary: 'Stores a full URI directly in the NDEF Type field (NDEF TNF 0x03) without prefix compression. Use when a protocol identifies a resource schema by URI (e.g. XML namespaces or URN schemas) with optional payload data.',
    fields: {
      uri: 'Full RFC 3986 URI stored verbatim as the record Type (e.g. "https://example.com/schema/v1" or "urn:example:item"). Unlike RTD "U", this is not prefix-compressed.',
      payload_hex: 'Optional raw hex payload bytes associated with this Absolute URI record (leave empty if the URI itself is the entire record).',
    },
  },
  ble_oob: {
    summary: 'Stores Bluetooth Low Energy (BLE) Out-of-Band pairing credentials (MIME "application/vnd.bluetooth.le.oob") using Bluetooth SIG Advertising Data (AD) structures for tap-to-pair BLE peripherals.',
    fields: {
      mac: '6-byte BLE device address formatted as AA:BB:CC:DD:EE:FF (encoded little-endian in AD Type 0x1B).',
      addr_type: 'BLE address type byte in AD Type 0x1B: Public (0x00, IEEE OUI) or Random (0x01, static/private random address).',
      le_role: 'BLE Role capability (AD Type 0x1C): Peripheral Only (0x00), Central Only (0x01), Peripheral Preferred (0x02), or Central Preferred (0x03).',
      name: 'Optional Complete Local Name (AD Type 0x09) shown during BLE pairing.',
      tk_hex: 'Optional 16-byte (32 hex char) Security Manager Temporary Key (AD Type 0x10) for Legacy OOB pairing.',
    },
  },
  social: {
    summary: 'Builds a standard NFC Forum URI ("U") profile link for popular social platforms by combining a platform prefix with your username or handle.',
    fields: {
      platform: 'Target social platform (GitHub, Instagram, X, LinkedIn, YouTube, TikTok, Bluesky, Facebook, Telegram, Reddit, Discord).',
      handle: 'Username, handle (leading @ is stripped automatically), or full profile URL.',
    },
  },
  facetime: {
    summary: 'Creates a FaceTime video (facetime://) or audio (facetime-audio://) URI record that prompts Apple devices to start a FaceTime call on tap.',
    fields: {
      mode: 'Choose Video (facetime://) or Audio Only (facetime-audio://).',
      target: 'Recipient phone number (+15551234567) or Apple ID email address.',
    },
  },
  shortcut: {
    summary: 'Creates an Apple Shortcuts trigger URI (shortcuts://run-shortcut?name=...) that runs a named Shortcut on iOS/iPadOS/macOS with optional text input.',
    fields: {
      name: 'Exact name of the Apple Shortcut to execute (case-sensitive).',
      input: 'Optional text input passed to the Shortcut via &input=text&text=...',
    },
  },
  address: {
    summary: 'Encodes a physical street address into a geo:0,0?q=... URI record so scanning phones open the address directly in their maps application.',
    fields: {
      address: 'Street address or place name (e.g. "1600 Amphitheatre Parkway, Mountain View, CA").',
    },
  },
  crypto_uri: {
    summary: 'Creates a standard cryptocurrency payment request URI (BIP-21 / EIP-681 / Solana Pay) for Bitcoin, Ethereum, Solana, or Litecoin.',
    fields: {
      network: 'Target cryptocurrency network: Bitcoin (BTC), Ethereum (ETH), Solana (SOL), or Litecoin (LTC).',
      address: 'Destination wallet address for the selected network.',
      amount: 'Optional requested payment amount (encoded as amount= for BTC/SOL/LTC, value= for ETH).',
      label: 'Optional recipient or invoice label.',
    },
  },
  search: {
    summary: 'Creates a pre-filled web search URI record for Google, DuckDuckGo, Bing, Wikipedia, or YouTube.',
    fields: {
      engine: 'Search engine to query when tapped.',
      query: 'Search query text (URL-encoded automatically).',
    },
  },
  windows_launch: {
    summary: 'Microsoft Windows LaunchApp record (External Type "windows.com:LaunchApp") that launches a Windows Store / Desktop app with optional arguments.',
    fields: {
      platform: 'Target platform string (typically "Windows" or "WindowsPhone").',
      app_id: 'Windows Package Family Name (PFN) or App GUID.',
      args: 'Optional launch arguments string passed to the app.',
    },
  },
  matter: {
    summary: 'CSA Matter Smart Home onboarding payload URI (MT:...) used for tap-to-commission Matter IoT devices.',
    fields: {
      payload: 'Base38 Matter onboarding code (e.g. "MT:Y.K9042C00KA0648G00"). The "MT:" prefix is added automatically if omitted.',
    },
  },
  wifi_dpp: {
    summary: 'Wi-Fi Alliance Easy Connect / Device Provisioning Protocol (DPP) bootstrapping URI (DPP:...) for public-key Wi-Fi onboarding.',
    fields: {
      channel: 'Optional operating class/channel list (C:, e.g. "81/1").',
      mac: 'Optional 6-byte device MAC address (M:, hex without colons).',
      info: 'Optional device information string (I:).',
      pubkey: 'Base64 ASN.1 DER bootstrapping public key (K:).',
    },
  },
  ndpp: {
    summary: 'NFC Digital Product Passport (MIME "text/ndpp") storing structured JSON sustainability, serial, material, and compliance metadata on product tags.',
    fields: {
      product: 'Product name or model identifier.',
      gtin: 'Global Trade Item Number (GTIN / EAN / UPC).',
      serial: 'Unit serial or batch number.',
      materials: 'Material composition / recycling summary.',
      url: 'Optional link to full cloud Digital Product Passport.',
      notes: 'Optional compliance or repairability notes.',
    },
  },
  handover: {
    summary: 'NFC Forum Connection Handover Select (RTD "Hs") or Request ("Hr") record referencing one or more carrier records (such as Bluetooth or Wi-Fi OOB) by their Record IDs.',
    fields: {
      handover_type: 'RTD type: "Hs" (Static Handover Select, most common on tags) or "Hr" (Handover Request).',
      version: 'Connection Handover specification version (e.g. "1.3" or "1.5").',
      carrier_refs: 'Comma-separated Record IDs of the Alternative Carrier records in the same NDEF message (e.g. "0" or "bt0,wifi0").',
      cps: 'Carrier Power State: 0 = Inactive, 1 = Active, 2 = Activating, 3 = Unknown.',
    },
  },
  signature: {
    summary: 'NFC Forum RTD Signature ("Sig") record that binds a digital signature over preceding NDEF records in the message.',
    fields: {
      version: 'NFC Forum Signature RTD version (1 = v1.0, 2 = v2.0).',
      sig_type_id: 'Signature algorithm code (e.g. 10 = ECDSA-P256, 5 = RSASSA-PSS-2048).',
      sig_hex: 'Signature bytes in hexadecimal.',
    },
  },
  totp: {
    summary: 'Standard otpauth://totp/... URI record for backing up or provisioning RFC 6238 2FA authenticator seeds onto an NFC tag.',
    fields: {
      issuer: 'Service or issuer name (e.g. "GitHub", "LabVPN").',
      account: 'Account name or email (e.g. "adam@example.com").',
      secret: 'Base32-encoded TOTP shared secret (spaces stripped automatically).',
      digits: 'OTP code length (6 or 8 digits; default 6).',
      period: 'Time step in seconds (default 30).',
    },
  },
  f532_crypto: {
    summary: 'Field532 Crypto Card record (NFC Forum External Type "field532:crypto"). Cleanly stores a Private Key, Public Key, Encrypted Data, Signed Data, or Key-Sealed Data payload alongside any other NDEF records on the same tag.',
    fields: {
      card_type: 'Role of this Field532 crypto record: Private Key, Public Key, Encrypted Data (Pub -> Priv), Signed Data, or Key-Sealed Data (Priv -> Pub).',
      alg: 'Cryptographic algorithm: Ed25519, ECDSA/ECDH P-256, ECDSA/ECDH P-384, X25519, RSA-2048, or AES-256-GCM.',
      key_id: '8-byte (16 hex char) key fingerprint (first 8 bytes of SHA-256 of canonical public key) used to match keypairs and signatures across cards.',
      label: 'Optional UTF-8 label or SSH comment (e.g. "adam@workstation").',
      data_hex: 'Variable-length binary payload in hexadecimal (managed automatically by Lab #20 Asymmetric Keypair Lab, or editable manually here).',
    },
  },
  filament: {
    summary: '3D Printer Filament Spool metadata record for NDEF spool standards: OpenSpool (MIME "application/json") and OpenTag3D (MIME "application/opentag3d"). Non-NDEF raw/MIFARE formats (Bambu Lab RFID, Anycubic ACE Pro, Creality CFS) are written from Clone & Other (#4 3D Printer Filament Spool Writer).',
    fields: {
      format: 'Target 3D printer filament tag specification. OpenSpool and OpenTag3D are standard NDEF MIME records written on NTAG215/216; Bambu Lab RFID, Anycubic ACE Pro, and Creality CFS use raw MIFARE Classic / Type 2 page layouts in Clone & Other (#4 3D Printer Filament Spool Writer).',
      preset: 'Quick-fill standard nozzle, bed, drying, diameter, and density values for common 3D printing polymers (PLA, PETG, ABS, ASA, TPU, PA-CF).',
      brand: 'Filament manufacturer or brand name (e.g. "Bambu Lab", "Polymaker", "Prusament", "Generic").',
      material: 'Base polymer type (e.g. "PLA", "PETG", "ABS", "ASA", "TPU", "PA", "PC").',
      detailed_material: 'Specific material subtype or finish (e.g. "PLA Basic", "PLA Matte", "PETG HF", "PAHT-CF").',
      color_hex: 'Primary filament color in 6-digit RGB hex format (e.g. "#FF5500"). Encoded as RGBA/ABGR/hex depending on the target spool standard.',
      min_temp_c: 'Minimum recommended hotend / nozzle printing temperature in degrees Celsius (e.g. 190 for PLA).',
      max_temp_c: 'Maximum recommended hotend / nozzle printing temperature in degrees Celsius (e.g. 230 for PLA).',
      bed_temp_c: 'Recommended heated build-plate temperature in degrees Celsius (e.g. 55 for PLA, 70 for PETG, 100 for ABS).',
      drying_temp_c: 'Recommended filament dryer temperature in degrees Celsius (e.g. 45 for PLA, 65 for PETG/TPU, 80 for ABS/PA).',
      drying_time_h: 'Recommended filament drying duration in hours (e.g. 8 hours).',
      spool_weight_g: 'Net filament weight on a full spool in grams (e.g. 1000 for a standard 1 kg spool).',
      filament_length_m: 'Approximate total filament length on a full spool in meters (e.g. 330 m for 1 kg of 1.75 mm PLA).',
      diameter_mm: 'Nominal filament diameter in millimeters (typically 1.75 mm or 2.85 mm).',
      nozzle_diameter_mm: 'Recommended printer nozzle diameter in millimeters (e.g. 0.4 mm, or 0.6 mm for fiber-filled filaments).',
      color_name: 'Human-readable color name stored in OpenTag3D and Anycubic ACE Pro metadata (e.g. "Galaxy Black", "Signal Orange").',
      sku: 'Manufacturer SKU, product code, or batch identifier (e.g. "AHPLA-101" for Anycubic ACE Pro or "G00-A01" for OpenTag3D).',
      material_id: 'Bambu Lab filament material identifier stored in Block 1 bytes 8-15 (e.g. "GFA00" for PLA Basic, "GFG00" for PETG Basic).',
      variant_id: 'Bambu Lab filament variant/color code stored in Block 1 bytes 0-7 (e.g. "A00-K0").',
      creality_code: '6-digit Creality CFS material code stored in MIFARE Classic Sector 1 (Blocks 4-6) identifying the Creality filament profile (e.g. "100001" for Hyper PLA).',
      mifare_key_hex: 'Optional 6-byte (12 hex char) MIFARE Classic Key A for authenticating target sectors on Creality CFS or Bambu Lab tags (defaults to FFFFFFFFFFFF; Bambu UID-derived HKDF keys are also tried automatically).',
    },
  },
  raw: {
    summary: 'Low-level NDEF record builder for arbitrary TNF values (0x00 Empty through 0x06 Unchanged), custom Type bytes, and raw hex payloads. Use for protocol testing or non-standard records.',
    fields: {
      tnf: '3-bit Type Name Format (0-6): 0 = Empty, 1 = Well-Known RTD, 2 = MIME Media, 3 = Absolute URI, 4 = External, 5 = Unknown, 6 = Unchanged (chunked continuation).',
      type_str: 'Raw Type field string (leave blank for TNF 0 Empty, TNF 5 Unknown, or TNF 6 Unchanged).',
      payload_hex: 'Exact payload bytes in hexadecimal (spaces optional, even number of hex digits, e.g. "DE AD BE EF").',
    },
  },
};

export const TNF_DOCS = {
  0: 'TNF 0x00 (Empty): Empty NDEF record with no type, ID, or payload. Used as a placeholder on formatted blank tags.',
  1: 'TNF 0x01 (NFC Forum Well-Known Type): Standardized short RTD type names defined by the NFC Forum ("T" Text, "U" URI, "Sp" Smart Poster, "Hs"/"Hr"/"Hc" Handover, "Sig" Signature).',
  2: 'TNF 0x02 (Media Type / MIME): RFC 2046 MIME type string (e.g. text/vcard, application/vnd.wfa.wsc, application/json).',
  3: 'TNF 0x03 (Absolute URI): RFC 3986 URI stored directly in the Type field; payload is application-defined.',
  4: 'TNF 0x04 (NFC Forum External Type): Reverse-domain custom type name ("domain.com:typename", e.g. "android.com:pkg" for Android AAR).',
  5: 'TNF 0x05 (Unknown): Payload with unspecified type; Type Length must be 0.',
  6: 'TNF 0x06 (Unchanged / Chunk): Middle or final chunk of a multi-record chunked NDEF payload.',
};

export const CHIP_DOCS = {
  'NTAG 223 DNA': 'NXP NTAG 223 DNA (NT2H2331G0, Type 2, 60 pages / 144B user memory): Hardware AES-128 SUN-CMAC dynamic URL mirroring (38B: 14-hex UID x 6-hex 24-bit Counter x 16-hex odd-byte CMAC), 32-bit PWD_AUTH (0x1B) with 10-bit AUTH_LIM, NFC_CNT_LIM counter ceiling, and 48-byte ECDSA secp192r1 READ_SIG originality signature.',
  'NTAG 223 DNA StatusDetect': 'NXP NTAG 223 DNA StatusDetect (NT2H2331S0, Type 2, 60 pages / 144B user memory): Hardware AES-128 SUN-CMAC dynamic URL mirroring with physical tamper telemetry (49B: UID x Counter x 10-char StatusDetect x CMAC), conductive loop (RTT) & capacitive (CTT pF) READ_TT_STATUS (0xA4), PWD_AUTH (0x1B), and 48-byte ECDSA secp192r1 signature.',
  'NTAG 224 DNA': 'NXP NTAG 224 DNA (NT2H2421G0, Type 2, 76 pages / 208B user memory): Hardware AES-128 SUN-CMAC dynamic URL mirroring (38B: UID x 24-bit Counter x CMAC), 3-pass AES-128-CBC (IV=0) mutual authentication (0x1A 0x00 + 0xAF) for memory/config protection, separate AES_KEY & SUNCMAC_KEY slots, and 48-byte ECDSA secp192r1 signature.',
  'NTAG 224 DNA StatusDetect': 'NXP NTAG 224 DNA StatusDetect (NT2H2421S0, Type 2, 76 pages / 208B user memory): Full Type 2 cryptographic anti-cloning + physical tamper tag with 49B SUN-CMAC mirroring, 5-byte READ_TT_STATUS (0xA4) conductive/capacitive pF sensing + STORE_TT_STATUS permanent open latch, 3-pass AES-128 mutual auth (0x1A), and 48-byte ECDSA secp192r1 signature.',
  'NTAG 424 DNA': 'NXP NTAG 424 DNA (NT4H2421Gx, ISO 14443-4A Type 4): 416B across 3 files (E103 32B CC, E104 256B NDEF, E105 128B protected data), 5 AES-128 keys (K0-K4), AuthenticateEV2First (0x71), CommMode.Full ChangeFileSettings (0x5F), ChangeKey (0xC4), GetCardUID (0x51), and encrypted PICCData + AES-CMAC SUN URL mirroring.',
};

export const TAG_FAMILY_DOCS = {
  type2: 'NFC Forum Type 2 (ISO 14443-A, 106 kbps, 4-byte pages): NTAG21x, NTAG 223/224 DNA (and StatusDetect), NTAG I2C Plus, and MIFARE Ultralight / EV1 / C. Supports NDEF R/W, single-page edit, PWD/PACK, 3DES, or NTAG 224 AES-128 mutual auth (0x1A), plain or SUN-CMAC ASCII mirroring, StatusDetect (0xA4), counters, NXP ECDSA secp128r1/secp192r1 originality check, and OTP write lock.',
  mifare_classic: 'MIFARE Classic 1K/4K (ISO 14443-A, 16-byte blocks, Crypto1): 16 or 40 sectors with Key A/B and C1/C2/C3 access bits. Supports custom key dictionaries, MAD1 NDEF formatting, Value Blocks, raw block writes, and Gen1a/Gen2 Magic Block 0 cloning.',
  desfire: 'MIFARE DESFire EV1/EV2/EV3 & NTAG 424 DNA (ISO 14443-4A): Hardware AES-128 smartcard architecture. NTAG 424 DNA provides 416B across 3 ISO/DESFire files (E103 32B CC, E104 256B NDEF, E105 128B protected data), 5 AES-128 keys (K0-K4), AuthenticateEV2First (0x71), CommMode.Full ChangeFileSettings (0x5F), ChangeKey (0xC4), GetCardUID (0x51), and dynamic per-tap SUN PICCData + AES-CMAC URL mirroring.',
  type4: 'NFC Forum Type 4A/4B (ISO 14443-4 / ISO 7816-4 APDUs): File-based smart card architecture using SELECT (0xA4), READ BINARY (0xB0), and UPDATE BINARY (0xD6). Also covers contactless EMV payment cards (PPSE).',
  type1: 'NFC Forum Type 1 (Jewel / Topaz, ISO 14443-A): 96-byte or 512-byte memory accessed via RALL (0x00) and WRITE-E (0x53) byte writes with 4-byte Capability Container at bytes 10-13.',
  type3: 'NFC Forum Type 3 (Sony FeliCa, JIS X 6319-4, 212/424 kbps): 16-byte blocks addressed by 8-byte IDm and 2-byte Service Codes (0x000B/0x0009 for NDEF, 0x090F for transit history). Supports RequestSystemCode (0x0C) and full IDm/PMm emulation.',
  type5: 'NFC Forum Type 5 (ISO/IEC 15693 Vicinity, 13.56 MHz, e.g. NXP ICODE SLIX / ST25TV): Imported dump inspection supported; live RF polling is unavailable on PN532 silicon (requires PN5180 / ST25R3916).',
  ndef: 'Imported Raw NDEF File: Standalone NDEF message bytes without tag-specific memory pages; ready to inspect, edit in Write tab, or emulate as a Type 4 Tag.',
};
