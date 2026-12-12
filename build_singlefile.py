#!/usr/bin/env python3
"""Bundle index.html + css/studio.css + js/*.js into a single standalone dist/index.html.
Also converts key_dicts/merged_all.dic (or --dict <path>) into js/mifare_tier4.js
so air-gapped security research builds ship with the Tier 4 offline dictionary baked in.
"""

import argparse
import base64
import json
import os
import re

ROOT = os.path.dirname(os.path.abspath(__file__))
DEFAULT_TIER4_DICT = os.path.join(ROOT, "key_dicts", "merged_all.dic")
TIER4_JS_PATH = os.path.join(ROOT, "js", "mifare_tier4.js")

MODULES = [
    "js/constants.js",
    "js/crypto_extra.js",
    "js/amiibo_crypto.js",
    "js/keypair_lab.js",
    "js/logger.js",
    "js/pn532.js",
    "js/transports.js",
    "js/ndef.js",
    "js/des3.js",
    "js/mifare_tier4.js",
    "js/mifare_tools.js",
    "js/desfire.js",
    "js/ntag22x.js",
    "js/iso7816.js",
    "js/security_cards.js",
    "js/ciuhacks.js",
    "js/thru_drivers.js",
    "js/selftest.js",
    "js/labs.js",
    "js/labs_strange.js",
    "js/labs_radio.js",
    "js/gaming_forensics.js",
    "js/p2p_link.js",
    "js/tags.js",
    "js/key_vault.js",
    "js/filament_tags.js",
    "js/forensics.js",
    "js/forensics_lab.js",
    "js/sequencer.js",
    "js/rf_profiler.js",
    "js/emulator.js",
    "js/reader_honeypot.js",
    "js/memdocs.js",
    "js/markdown.js",
    "js/ndefdocs.js",
    "js/app.js",
]


def parse_key_dict_file(dict_path: str) -> list[str]:
    """Parse a .dic / .keys / .nfc file into deduplicated uppercase 12-hex MIFARE Classic keys."""
    seen: set[str] = set()
    keys: list[str] = []
    with open(dict_path, encoding="utf-8", errors="ignore") as f:
        for raw in f:
            line = raw.split("#", 1)[0].strip().replace(" ", "").replace("\t", "").upper()
            if re.fullmatch(r"[0-9A-F]{12}", line) and line not in seen:
                seen.add(line)
                keys.append(line)
    return keys


def write_tier4_module(keys: list[str], source_label: str, out_path: str = TIER4_JS_PATH) -> int:
    """Write packed js/mifare_tier4.js ES6 module (works in PWA, file:// SPA, and executables)."""
    packed = "".join(keys)
    if packed:
        chunks = [packed[i:i + 120] for i in range(0, len(packed), 120)]
        packed_expr = "\n  " + " +\n  ".join(f"'{c}'" for c in chunks)
    else:
        packed_expr = " ''"

    content = f"""// Field532 Offline Tier 4 MIFARE Classic Key Dictionary (generated from {source_label})
// {len(keys)} unique 6-byte (12-hex) keys packed for zero-network SPA & PWA offline operation.

export const MIFARE_TIER4_KEY_COUNT = {len(keys)};
export const MIFARE_TIER4_KEYS_PACKED ={packed_expr};

let _tier4Cache = null;

export function getMifareTier4Keys() {{
  if (_tier4Cache) return _tier4Cache;
  const out = [];
  for (let i = 0; i + 12 <= MIFARE_TIER4_KEYS_PACKED.length; i += 12) {{
    out.push(MIFARE_TIER4_KEYS_PACKED.slice(i, i + 12));
  }}
  _tier4Cache = out;
  return out;
}}
"""
    os.makedirs(os.path.dirname(out_path), exist_ok=True)
    with open(out_path, "w", encoding="utf-8") as f:
        f.write(content)
    return len(keys)


def generate_tier4_js(dict_path: str | None = None, no_tier4: bool = False) -> int:
    """Convert key_dicts/merged_all.dic (or custom dict_path) into js/mifare_tier4.js."""
    if no_tier4:
        write_tier4_module([], "empty (--no-tier4)")
        print(f"Wrote empty Tier 4 stub: {TIER4_JS_PATH} (0 keys)")
        return 0

    src = dict_path or DEFAULT_TIER4_DICT
    if os.path.isfile(src):
        keys = parse_key_dict_file(src)
        rel = os.path.relpath(src, ROOT) if os.path.commonpath([ROOT, os.path.abspath(src)]) == ROOT else os.path.basename(src)
        write_tier4_module(keys, rel)
        print(f"Generated {TIER4_JS_PATH} from {rel}: {len(keys):,} unique keys ({os.path.getsize(TIER4_JS_PATH):,} bytes)")
        return len(keys)

    if dict_path:
        raise FileNotFoundError(f"Requested Tier 4 dictionary not found: {dict_path}")

    if os.path.isfile(TIER4_JS_PATH):
        print(f"Using existing {TIER4_JS_PATH} (no {os.path.relpath(src, ROOT)} found)")
        return -1

    write_tier4_module([], "none (empty stub)")
    print(f"Wrote empty Tier 4 stub: {TIER4_JS_PATH} (0 keys)")
    return 0


def strip_module_syntax(code: str) -> str:
    # Remove import statements (single and multi-line)
    code = re.sub(r"^\s*import\s+[\s\S]*?from\s+['\"][^'\"]+['\"];?\s*$", "", code, flags=re.MULTILINE)
    # Remove export { ... }; re-export lists
    code = re.sub(r"^\s*export\s*\{[^}]*\};?\s*$", "", code, flags=re.MULTILINE)
    # Remove leading `export ` keywords
    code = re.sub(r"^\s*export\s+(?=(?:async\s+)?(?:function|class|const|let|var)\b)", "", code, flags=re.MULTILINE)
    return code


def build_bundle() -> str:
    with open(os.path.join(ROOT, "index.html"), encoding="utf-8") as f:
        html = f.read()
    with open(os.path.join(ROOT, "css/studio.css"), encoding="utf-8") as f:
        css = f.read()
    with open(os.path.join(ROOT, "README.md"), encoding="utf-8") as f:
        readme_md = f.read()

    bundle_parts = [f"window.__FIELD532_README__ = {json.dumps(readme_md)};"]
    for mod in MODULES:
        with open(os.path.join(ROOT, mod), encoding="utf-8") as f:
            bundle_parts.append(f"// === {mod} ===\n" + strip_module_syntax(f.read()))
    js_bundle = "\n\n".join(bundle_parts)

    with open(os.path.join(ROOT, "icons/icon.svg"), "rb") as f:
        svg_b64 = base64.b64encode(f.read()).decode("ascii")
    data_svg = f"data:image/svg+xml;base64,{svg_b64}"

    with open(os.path.join(ROOT, "js/vendor/alpine.min.js"), encoding="utf-8") as f:
        alpine_js = f.read()

    html = html.replace('<link rel="stylesheet" href="css/studio.css">', f"<style>\n{css}\n</style>")
    html = html.replace('src="icons/icon.svg"', f'src="{data_svg}"')
    html = html.replace('href="icons/icon.svg"', f'href="{data_svg}"')
    html = html.replace('<script type="module" src="js/app.js"></script>', f"<script>\n(() => {{\n{js_bundle}\n}})();\n</script>")
    html = html.replace('<script defer src="js/vendor/alpine.min.js"></script>', f"<script>\n{alpine_js}\n</script>")

    out_dir = os.path.join(ROOT, "dist")
    os.makedirs(out_dir, exist_ok=True)
    out_path = os.path.join(out_dir, "index.html")
    with open(out_path, "w", encoding="utf-8") as f:
        f.write(html)
    print(f"Wrote standalone bundle: {out_path} ({len(html):,} bytes)")
    return out_path


def main() -> None:
    parser = argparse.ArgumentParser(description="Build standalone offline Field532 SPA and generate Tier 4 key dictionary JS.")
    parser.add_argument("--dict", dest="dict_path", default=None, help="Path to a .dic/.keys/.nfc file to bake into js/mifare_tier4.js (defaults to key_dicts/merged_all.dic if present).")
    parser.add_argument("--no-tier4", action="store_true", help="Write an empty 0-key js/mifare_tier4.js stub (no Tier 4 keys baked in).")
    parser.add_argument("--tier4-only", action="store_true", help="Only regenerate js/mifare_tier4.js without building dist/index.html.")
    args = parser.parse_args()

    generate_tier4_js(dict_path=args.dict_path, no_tier4=args.no_tier4)
    if not args.tier4_only:
        build_bundle()


if __name__ == "__main__":
    main()
