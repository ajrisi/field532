#!/usr/bin/env python3
"""Bundle index.html + css/studio.css + js/*.js into a single standalone dist/index.html."""

import os
import re

ROOT = os.path.dirname(os.path.abspath(__file__))
MODULES = [
    "js/constants.js",
    "js/logger.js",
    "js/pn532.js",
    "js/transports.js",
    "js/ndef.js",
    "js/des3.js",
    "js/crypto_extra.js",
    "js/mifare_tools.js",
    "js/desfire.js",
    "js/iso7816.js",
    "js/security_cards.js",
    "js/ciuhacks.js",
    "js/selftest.js",
    "js/labs.js",
    "js/labs_strange.js",
    "js/labs_radio.js",
    "js/tags.js",
    "js/forensics.js",
    "js/p2p_link.js",
    "js/emulator.js",
    "js/memdocs.js",
    "js/markdown.js",
    "js/ndefdocs.js",
    "js/app.js",
]


def strip_module_syntax(code: str) -> str:
    # Remove import statements (single and multi-line)
    code = re.sub(r"^\s*import\s+[\s\S]*?from\s+['\"][^'\"]+['\"];?\s*$", "", code, flags=re.MULTILINE)
    # Remove export { ... }; re-export lists
    code = re.sub(r"^\s*export\s*\{[^}]*\};?\s*$", "", code, flags=re.MULTILINE)
    # Remove leading `export ` keywords
    code = re.sub(r"^\s*export\s+(?=(?:async\s+)?(?:function|class|const|let|var)\b)", "", code, flags=re.MULTILINE)
    return code


def main() -> None:
    with open(os.path.join(ROOT, "index.html"), encoding="utf-8") as f:
        html = f.read()
    with open(os.path.join(ROOT, "css/studio.css"), encoding="utf-8") as f:
        css = f.read()
    with open(os.path.join(ROOT, "README.md"), encoding="utf-8") as f:
        readme_md = f.read()

    import json
    bundle_parts = [f"window.__FIELD532_README__ = {json.dumps(readme_md)};"]
    for mod in MODULES:
        with open(os.path.join(ROOT, mod), encoding="utf-8") as f:
            bundle_parts.append(f"// === {mod} ===\n" + strip_module_syntax(f.read()))
    js_bundle = "\n\n".join(bundle_parts)

    import base64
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


if __name__ == "__main__":
    main()
