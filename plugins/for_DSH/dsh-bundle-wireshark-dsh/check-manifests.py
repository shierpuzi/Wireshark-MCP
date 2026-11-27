"""Parse the bundle's YAML and JSON manifests and print what was parsed.

Dev-only, like `selfcheck.mjs`; not listed in `package.json` `files`, so it does
not ship in a packed bundle.

    python check-manifests.py

Exit code 0 means every document parsed and every declared detail path exists.
"""

import json
import sys
import yaml
from pathlib import Path

ROOT = Path(__file__).resolve().parent
failures = 0


def report(label, ok, detail=""):
    global failures
    print(f"{'ok  ' if ok else 'FAIL'} {label}{'' if detail == '' else ': ' + detail}")
    if not ok:
        failures += 1


print("== YAML: cordis.patch.yml ==")
try:
    documents = list(yaml.safe_load_all((ROOT / "cordis.patch.yml").read_text(encoding="utf-8")))
    report("parsed", True, f"{len(documents)} document(s)")
except yaml.YAMLError as error:
    report("parsed", False, str(error))
    documents = []

for document in documents:
    report("top-level node is a list", isinstance(document, list), type(document).__name__)
    for entry in document if isinstance(document, list) else []:
        report("entry has exactly the `insert` op", sorted(entry) == ["insert"], str(sorted(entry)))
        for row in entry.get("insert", []):
            report("row id/name", row.get("id") == "wireshark-dsh" and row.get("name") == "@dsh-wireshark/plugin",
                   f"id={row.get('id')!r} name={row.get('name')!r}")
            config = row.get("config", {})
            report("config.serverName", config.get("serverName") == "wireshark", repr(config.get("serverName")))
            roots = config.get("allowedRoots")
            report("config.allowedRoots is a 2-string list",
                   isinstance(roots, list) and len(roots) == 2 and all(isinstance(r, str) for r in roots), repr(roots))
            report("config.indexDir ends with \\index", str(config.get("indexDir", "")).endswith("\\index"),
                   repr(config.get("indexDir")))
            report("config.relativeTo", isinstance(config.get("relativeTo"), str), repr(config.get("relativeTo")))
            report("config.writeGuardEnabled is bool true", config.get("writeGuardEnabled") is True,
                   repr(config.get("writeGuardEnabled")))
            report("config.hideBrokenTools is bool true", config.get("hideBrokenTools") is True,
                   repr(config.get("hideBrokenTools")))
            hidden = config.get("hiddenTools")
            expected_hidden = [
                "wireshark_read_packets",
                "wireshark_flow_graph",
                "wireshark_decrypt_wpa",
                "wireshark_geoip_enrich",
                "wireshark_yara_scan",
            ]
            report("config.hiddenTools is the 5 recorded raw names", hidden == expected_hidden, repr(hidden))
            report("config.hiddenTools carries no mcp__ prefix",
                   isinstance(hidden, list) and not any(str(n).startswith("mcp__") for n in hidden), repr(hidden))

print()
print("== JSON: package.json ==")
try:
    manifest = json.loads((ROOT / "package.json").read_text(encoding="utf-8"))
    report("parsed", True)
except json.JSONDecodeError as error:
    report("parsed", False, str(error))
    manifest = {}

report("name is @dsh-wireshark/plugin", manifest.get("name") == "@dsh-wireshark/plugin", repr(manifest.get("name")))
report("version is 1.0.0", manifest.get("version") == "1.0.0", repr(manifest.get("version")))
report("private is true", manifest.get("private") is True, repr(manifest.get("private")))
report("type is module", manifest.get("type") == "module", repr(manifest.get("type")))
exports = manifest.get("exports", {})
for key in (".", "./locale/*.json", "./icon"):
    report(f"exports has {key}", key in exports, repr(exports.get(key)))
report("exports['.'] is ./index.js", exports.get(".") == "./index.js", repr(exports.get(".")))
report("dsh.bundle.patch is ./cordis.patch.yml",
       manifest.get("dsh", {}).get("bundle", {}).get("patch") == "./cordis.patch.yml",
       repr(manifest.get("dsh", {}).get("bundle", {}).get("patch")))
files = manifest.get("files", [])
report("files lists index.js, patch, locales, docs, icon",
       all(entry in files for entry in ("index.js", "cordis.patch.yml", "locale/*.json", "docs", "icon.svg")), repr(files))

print()
print("== JSON: locale/en.json, locale/zh.json ==")
for name in ("locale/en.json", "locale/zh.json"):
    try:
        meta = json.loads((ROOT / "locale" / Path(name).name).read_text(encoding="utf-8"))["meta"]
        report(f"{name} parsed", True)
    except (json.JSONDecodeError, KeyError) as error:
        report(f"{name} parsed", False, str(error))
        continue
    for key in ("title", "description", "detail"):
        report(f"  meta.{key} is a non-empty string", isinstance(meta.get(key), str) and meta.get(key).strip() != "")
    detail = meta.get("detail")
    report("  meta.detail is docs/DETAIL.md", detail == "docs/DETAIL.md", repr(detail))
    report("  declared detail file exists", detail is not None and (ROOT / detail).is_file(), repr(detail))

print()
print(f"== {failures} failing assertion(s) ==")
sys.exit(1 if failures else 0)
