"""Offline engineering checks; Python 3.11+, standard library only."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import re
import sys
from urllib.parse import unquote, urlsplit
import xml.etree.ElementTree as ET
import zipfile

ROOT = Path(__file__).resolve().parents[1]
ANDROID = "{http://schemas.android.com/apk/res/android}"
errors = []
warnings = []


def require(condition, message):
    if not condition:
        errors.append(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def placeholders(value):
    result = []
    implicit = 0
    for match in re.finditer(r"%(?:(\d+)\$)?[-#+ 0,(]*\d*(?:\.\d+)?([a-zA-Z%])", value):
        index, kind = match.groups()
        if kind in ("%", "n"):
            continue
        implicit += 1
        result.append((int(index) if index else implicit, kind.lower()))
    return Counter(result)


def check_resources():
    resources = ROOT / "app/src/main/res"
    tables = {}
    for path in sorted(resources.glob("values*/strings.xml")):
        table = {}
        for node in ET.parse(path).getroot():
            if node.tag != "string":
                continue
            name = node.attrib["name"]
            require(name not in table, f"{path.relative_to(ROOT)}: duplicate {name}")
            table[name] = "".join(node.itertext())
        tables[path.parent.name] = table
    base = tables["values"]
    for locale, table in tables.items():
        if locale == "values":
            continue
        missing = sorted(set(base) - set(table))
        if missing:
            warnings.append(f"{locale}: {len(missing)} keys use default fallback: {', '.join(missing)}")
        for name, value in table.items():
            require(name in base, f"{locale}: unknown key {name}")
            if name in base:
                require(placeholders(value) == placeholders(base[name]), f"{locale}/{name}: format arguments differ")
    print(f"Resources: {len(tables)} locale tables, {len(base)} base strings")


def check_docs():
    files = [ROOT / name for name in ("README.md", "README.zh-CN.md", "CONTRIBUTING.md", "CHANGELOG.md", "介绍文章.md")]
    files += sorted((ROOT / "docs").glob("*.md"))
    links = 0
    for path in files:
        text = path.read_text(encoding="utf-8")
        targets = re.findall(r"!?\[[^\]]*\]\(([^)\s]+)(?:\s+[^)]*)?\)", text)
        targets += re.findall(r'(?:src|href)="([^"]+)"', text)
        for target in targets:
            parsed = urlsplit(target)
            if parsed.scheme or parsed.netloc or not parsed.path:
                continue
            resolved = (path.parent / unquote(parsed.path)).resolve()
            require(resolved.is_relative_to(ROOT), f"{path.name}: link escapes public source: {target}")
            require(resolved.exists(), f"{path.name}: missing target {target}")
            links += 1
    print(f"Documentation: {len(files)} files, {links} local targets")


def check_upstream():
    lock = json.loads((ROOT / "tools/upstream-lock.json").read_text(encoding="utf-8"))
    native = ROOT / "app/src/main/cpp/veracrypt"
    actual = {p.relative_to(native).as_posix() for p in native.rglob("*") if p.is_file()}
    require(actual == set(lock["files"]), "Upstream source file set differs from lock")
    for name, entry in lock["files"].items():
        path = native / name
        if path.is_file():
            data = path.read_bytes()
            canonical = data.replace(b"\r\n", b"\n")
            require(sha(data) == entry["sha256"] or sha(canonical) == entry["canonical_sha256"],
                    f"Upstream source changed: {name}")
    for name, expected in lock["licenses"].items():
        path = ROOT / "app/src/main/assets/licenses" / name
        require(path.is_file() and sha(path.read_bytes()) == expected, f"Packaged license drift: {name}")
    build = (ROOT / "app/build.gradle.kts").read_text(encoding="utf-8")
    require(lock["commit"] in build and lock["version"] in build, "BuildConfig and upstream lock differ")
    print(f"Upstream: {len(actual)} files, commit {lock['commit']}")


def check_manifest():
    properties = (ROOT / "gradle.properties").read_text(encoding="utf-8")
    require(not re.search(r"(?m)^org\.gradle\.java\.home=", properties),
            "Shared Gradle properties contain a machine-specific JDK path")
    tree = ET.parse(ROOT / "app/src/main/AndroidManifest.xml")
    for provider in tree.findall("application/provider"):
        authority = provider.get(ANDROID + "authorities", "")
        require(authority.startswith("${applicationId}."), f"Provider authority must follow applicationId: {authority}")
    build = (ROOT / "app/build.gradle.kts").read_text(encoding="utf-8")
    require('?: signingConfigs.getByName("debug")' not in build, "Release falls back to a debug certificate")
    require("hasReleaseSigning" in build, "Release signing must validate all credential fields")
    version = re.search(r'versionName\s*=\s*"([^"]+)"', build).group(1)
    code = re.search(r"versionCode\s*=\s*(\d+)", build).group(1)
    print(f"Runtime version source: {version} ({code})")


def check_apk(path):
    manifest = json.loads((ROOT / "tools/release-manifest.json").read_text(encoding="utf-8"))["apk"]
    with zipfile.ZipFile(path) as archive:
        require(archive.testzip() is None, "APK CRC error")
        names = set(archive.namelist())
        require(len(names) == len(archive.namelist()), "Duplicate APK entries")
        for name in manifest["required"]:
            require(name in names, f"APK missing {name}")
        abis = {n.split("/")[1] for n in names if n.startswith("lib/") and n.endswith(".so")}
        require(abis == set(manifest["abis"]), f"APK ABI set differs: {sorted(abis)}")
        for abi in manifest["abis"]:
            for lib in manifest["nativeLibraries"]:
                require(f"lib/{abi}/{lib}" in names, f"APK missing {abi}/{lib}")
        for source in (ROOT / "app/src/main/assets/licenses").glob("*.txt"):
            target = "assets/licenses/" + source.name
            require(target in names and archive.read(target) == source.read_bytes(), f"APK license mismatch: {source.name}")
    print(f"APK: {path.name}, {path.stat().st_size} bytes, SHA256={sha(path.read_bytes())}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--apk", type=Path)
    args = parser.parse_args()
    for check in (check_manifest, check_resources, check_docs, check_upstream):
        try:
            check()
        except (OSError, ValueError, ET.ParseError, KeyError) as exc:
            errors.append(f"{check.__name__}: {exc}")
    if args.apk:
        try:
            check_apk(args.apk)
        except (OSError, zipfile.BadZipFile, KeyError) as exc:
            errors.append(f"APK: {exc}")
    for warning in warnings:
        print("WARNING: " + warning)
    for error in errors:
        print("ERROR: " + error)
    print(f"Result: {len(errors)} errors, {len(warnings)} warnings; device and desktop interoperability are separate checks.")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
