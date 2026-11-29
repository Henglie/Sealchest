"""Export only release-manifest.json source entries; never overwrite an output."""
import argparse
import fnmatch
import hashlib
import json
from pathlib import Path
import shutil
import zipfile

ROOT = Path(__file__).resolve().parents[1]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    output = args.output.resolve()
    if output.exists():
        parser.error("Output must be a new directory")
    manifest_path = ROOT / "tools/release-manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))["source"]
    selected = {}
    for pattern in manifest["include"]:
        for path in ROOT.glob(pattern):
            if not path.is_file():
                continue
            relative = path.relative_to(ROOT).as_posix()
            if path.is_symlink() or not path.resolve().is_relative_to(ROOT):
                parser.error(f"Linked source is not allowed: {relative}")
            if any(fnmatch.fnmatchcase(relative, rule) or fnmatch.fnmatchcase(path.name, rule)
                   for rule in manifest["forbidden"]):
                continue
            selected[relative] = path
    missing = sorted(set(manifest["required"]) - set(selected))
    if missing:
        parser.error(f"Required sources missing: {missing}")
    # Select before creating output so archives cannot select themselves.
    stage = output / "source"
    stage.mkdir(parents=True)
    files = {}
    for relative, source in sorted(selected.items()):
        target = stage / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source, target)
        data = target.read_bytes()
        if data != source.read_bytes():
            raise RuntimeError(f"Source changed during export: {relative}")
        files[relative] = hashlib.sha256(data).hexdigest()
    archive_path = output / "source.zip"
    with zipfile.ZipFile(archive_path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for relative in files:
            archive.write(stage / relative, relative)
    with zipfile.ZipFile(archive_path) as archive:
        if archive.testzip() is not None or set(archive.namelist()) != set(files) or len(archive.namelist()) != len(files):
            raise RuntimeError("Archive integrity or path set mismatch")
        for name, expected in files.items():
            if hashlib.sha256(archive.read(name)).hexdigest() != expected:
                raise RuntimeError(f"Archive content mismatch: {name}")
    record = {"manifest_sha256": hashlib.sha256(manifest_path.read_bytes()).hexdigest(),
              "archive_sha256": hashlib.sha256(archive_path.read_bytes()).hexdigest(),
              "files": files}
    (output / "files.json").write_text(json.dumps(record, indent=2, ensure_ascii=False) + "\n",
                                     encoding="utf-8", newline="\n")
    print(f"Verified {len(files)} files in {archive_path}")
    print(f"SHA256={record['archive_sha256']}")
    print("This verifies exported bytes; clean-source build and device testing are separate.")


if __name__ == "__main__":
    main()
